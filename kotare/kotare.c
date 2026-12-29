/*
 * Copyright (c) 2026 Joe Abley
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * Where any part of this software is not protected by copyright, the
 * author claims no rights in it, and anyone may use, copy, modify and
 * distribute it for any purpose without restriction. The disclaimer
 * above applies to it too.
 */

#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <time.h>
#include <unistd.h>

#include <openssl/sha.h>

#include "kotare.h"

#define PARSER_TIMEOUT	30	/* seconds of real time for the child */
#define PARSER_CPU	30	/* seconds of CPU */
#define CHILD_OUT_MAX	(256UL * 1024 * 1024)

struct message {
	char		*p;		/* at most limit message bytes */
	size_t		 len;
	unsigned long long size;	/* bytes read in all */
	char		 copy[17];	/* copy identifier */
	struct buf	 msgid;
	struct buf	 from;
};

static void
usage(void)
{
	fprintf(stderr, "usage: kotare [-n] [-f file]\n"
	    "       kotare -t [-f file] [-k keyfile] [-T time]\n");
	/* In delivery mode, anything but 0 or 75 would bounce. */
	exit(EX_TEMPFAIL);
}

/* Read standard input to the end, keeping at most limit message bytes. */
static void
read_message(struct message *m)
{
	struct buf	b = { 0 };
	char		chunk[65536];
	ssize_t		n;

	for (;;) {
		if ((n = read(STDIN_FILENO, chunk, sizeof(chunk))) == -1) {
			if (errno == EINTR)
				continue;
			fatal("read");
		}
		if (n == 0)
			break;
		m->size += n;
		if (b.len < conf.limit_message)
			buf_add(&b, chunk,
			    (size_t)n < conf.limit_message - b.len ?
			    (size_t)n : conf.limit_message - b.len);
	}
	m->p = b.p;
	m->len = b.len;
}

/*
 * Drop what emit() would cut from a field that goes into every parsefail
 * line, before it is encoded for each.  The byte or two over FIELD_MAX
 * are what tell emit() that it is cut.
 */
static void
shorten(struct buf *b)
{
	if (b->len > FIELD_MAX + 2)
		b->len = FIELD_MAX + 2;
}

/*
 * The copy identifier is the first 16 hex digits of the SHA-256 of
 * the Message-ID field body, or of the whole message if it has none.
 * The Message-ID and From fields are found here too, for parsefail and
 * rejected lines; that is the only reading of the message the parent
 * does.
 */
static void
identify(struct message *m)
{
	unsigned char	 md[SHA256_DIGEST_LENGTH];
	size_t		 hl, body, i;
	char		*lt, *gt;

	hl = header_end(m->p, m->len, &body);
	if (header_get(m->p, hl, "Message-ID", &m->msgid))
		SHA256((unsigned char *)m->msgid.p, m->msgid.len, md);
	else
		SHA256((unsigned char *)m->p, m->len, md);
	for (i = 0; i < 8; i++)
		snprintf(m->copy + 2 * i, 3, "%02x", md[i]);
	shorten(&m->msgid);

	if (header_get(m->p, hl, "From", &m->from)) {
		buf_addc(&m->from, '\0');
		lt = strrchr(m->from.p, '<');
		if (lt != NULL && (gt = strchr(lt, '>')) != NULL) {
			memmove(m->from.p, lt + 1, gt - lt - 1);
			m->from.len = gt - lt - 1;
		} else
			m->from.len--;
		shorten(&m->from);
	}
}

static void
write_all(int fd, const char *p, size_t n)
{
	ssize_t	w;

	while (n > 0) {
		if ((w = write(fd, p, n)) == -1) {
			if (errno == EINTR)
				continue;
			_exit(1);
		}
		p += w;
		n -= w;
	}
}

/* What a parser child is to do, set before it is forked. */
enum stage {
	KEYNAMES,	/* list the key records the signatures need */
	PARSE		/* check the signatures and read the reports */
};

static void
child(struct message *m, enum stage stage, const struct keys *keys,
    time_t now, int fd)
{
	struct results	r = { 0 };
	struct rlimit	rl;

	rl.rlim_cur = rl.rlim_max = PARSER_CPU;
	if (setrlimit(RLIMIT_CPU, &rl) == -1)
		_exit(1);
	rl.rlim_cur = rl.rlim_max = 4 * conf.limit_part +
	    4 * conf.limit_message;
	if (setrlimit(RLIMIT_DATA, &rl) == -1)
		_exit(1);
#ifdef __OpenBSD__
	if (pledge("stdio", NULL) == -1)
		_exit(1);
#endif
#ifdef KOTARE_REGRESS
	if (stage == PARSE && regress_fault("crash"))
		abort();
	if (stage == PARSE && regress_fault("hang"))
		for (;;)
			pause();
#endif
	if (stage == KEYNAMES)
		dkim_keynames(m->p, m->len, &r.out);
	else {
		dkim_verify(m->p, m->len, keys, now, &r);
		buf_adds(&r.out, "verdict\t");
		buf_adds(&r.out, r.verdict);
		buf_addc(&r.out, '\n');
		if (strcmp(r.verdict, "fail") == 0) {
			/* Nothing from the message but this line. */
			buf_adds(&r.out, "rejected");
			field_adds(&r.out, "dkim-fail");
			field_adds(&r.out, r.sdomain);
			buf_addc(&r.out, '\n');
		} else
			mime_parse(m->p, m->len, &r);
	}
	write_all(fd, r.out.p, r.out.len);
	write_all(fd, r.fails.p, r.fails.len);
	_exit(0);
}

/*
 * Run the parser child over the message and collect what it writes.
 * Returns -1 and sets *why if it died or ran out of time.
 */
static int
run_child(struct message *m, enum stage stage, const struct keys *keys,
    time_t now, struct buf *got, const char **why)
{
	struct pollfd	 pfd;
	char		 chunk[65536];
	time_t		 deadline;
	ssize_t		 n;
	pid_t		 pid;
	int		 fds[2], status, left, timedout = 0, toobig = 0;
#ifdef KOTARE_REGRESS
	const char	*e;
#endif

	if (pipe(fds) == -1)
		fatal("pipe");
	if ((pid = fork()) == -1)
		fatal("fork");
	if (pid == 0) {
		close(fds[0]);
		child(m, stage, keys, now, fds[1]);
	}
	close(fds[1]);
	deadline = time(NULL) + PARSER_TIMEOUT;
#ifdef KOTARE_REGRESS
	if ((e = getenv("KOTARE_PARSER_TIMEOUT")) != NULL)
		deadline = time(NULL) + atoi(e);
#endif
	pfd.fd = fds[0];
	pfd.events = POLLIN;
	for (;;) {
		left = deadline - time(NULL);
		if (left <= 0) {
			timedout = 1;
			break;
		}
		if (poll(&pfd, 1, left * 1000) == -1) {
			if (errno == EINTR)
				continue;
			fatal("poll");
		}
		if (pfd.revents == 0)
			continue;
		if ((n = read(fds[0], chunk, sizeof(chunk))) == -1) {
			if (errno == EINTR)
				continue;
			fatal("read");
		}
		if (n == 0)
			break;
		if (got->len + n > CHILD_OUT_MAX) {
			toobig = 1;
			break;
		}
		buf_add(got, chunk, n);
	}
	close(fds[0]);
	if (timedout || toobig)
		kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR)
			fatal("waitpid");
	if (timedout) {
		*why = "parser-timeout";
		return -1;
	}
	if (toobig || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		*why = "parser-died";
		return -1;
	}
	return 0;
}

static int
count_tabs(const char *p, size_t n)
{
	size_t	i;
	int	t = 0;

	for (i = 0; i < n; i++)
		if (p[i] == '\t')
			t++;
	return t;
}

/*
 * Check the child's output: known line types with the right number
 * of fields, printable ASCII only, and each report followed by as
 * many records as it says.
 */
static int
validate(struct buf *got, const char **verdict)
{
	static const char *verdicts[] = { "pass", "fail", "temperror",
	    "permerror", "none", NULL };
	const char	*p = got->p, *end = got->p + got->len, *eol, *f;
	unsigned long	 want = 0;
	int		 tls = 0;
	size_t		 i, n, v;

	/* First the verdict, which is taken off. */
	if (got->len == 0 || (eol = memchr(p, '\n', end - p)) == NULL ||
	    eol - p < 8 || memcmp(p, "verdict\t", 8) != 0)
		return -1;
	for (v = 0; verdicts[v] != NULL; v++)
		if ((size_t)(eol - p - 8) == strlen(verdicts[v]) &&
		    memcmp(p + 8, verdicts[v], eol - p - 8) == 0)
			break;
	if (verdicts[v] == NULL)
		return -1;
	n = eol + 1 - p;
	memmove(got->p, eol + 1, got->len - n);
	got->len -= n;
	end = got->p + got->len;

	for (p = got->p; p < end; p = eol + 1) {
		if ((eol = memchr(p, '\n', end - p)) == NULL)
			return -1;
		for (i = 0; p + i < eol; i++)
			if (p[i] != '\t' && (p[i] < ' ' || p[i] > '~'))
				return -1;
		if (want > 0 && !tls) {
			if (eol - p < 7 || memcmp(p, "record\t", 7) != 0 ||
			    count_tabs(p, eol - p) != 15)
				return -1;
			want--;
		} else if (want > 0) {
			if (!(eol - p >= 4 && memcmp(p, "tls\t", 4) == 0 &&
			    count_tabs(p, eol - p) == 10) &&
			    !(eol - p >= 8 && memcmp(p, "tlsfail\t", 8) == 0 &&
			    count_tabs(p, eol - p) == 11))
				return -1;
			want--;
		} else if (eol - p >= 7 && memcmp(p, "report\t", 7) == 0) {
			if (count_tabs(p, eol - p) != 15)
				return -1;
			if (eol - p >= 14 && memcmp(p + 7, "dmarc\t", 6) == 0)
				tls = 0;
			else if (eol - p >= 15 &&
			    memcmp(p + 7, "tlsrpt\t", 7) == 0)
				tls = 1;
			else
				return -1;
			for (f = p, i = 0; i < 13; i++)
				f = memchr(f, '\t', eol - f) + 1;
			want = strtoul(f, NULL, 10);
		} else if (eol - p >= 10 && memcmp(p, "parsefail\t", 10) == 0) {
			if (count_tabs(p, eol - p) != 2)
				return -1;
		} else if (eol - p >= 9 && memcmp(p, "rejected\t", 9) == 0) {
			/* A rejected line stands alone. */
			if (count_tabs(p, eol - p) != 2 || p != got->p ||
			    eol + 1 != end)
				return -1;
		} else
			return -1;
	}
	if (want != 0)
		return -1;
	*verdict = verdicts[v];
	return 0;
}

/* Length of the vis(3) sequence starting at p, which has n bytes. */
static size_t
token_len(const char *p, size_t n)
{
	size_t	i;

	if (p[0] != '\\' || n < 2)
		return 1;
	if (p[1] < '0' || p[1] > '7')
		return 2;
	for (i = 1; i < 4 && i < n && p[i] >= '0' && p[i] <= '7'; i++)
		;
	return i;
}

/* Cut an encoded field to at most cap bytes, ending in "...". */
static size_t
cut(const char *p, size_t n, size_t cap)
{
	size_t	i = 0, t;

	if (n <= cap)
		return n;
	if (cap < 3)
		return 0;
	while (i < n && i + (t = token_len(p + i, n - i)) <= cap - 3)
		i += t;
	return i;
}

#define MAXF	32

/*
 * Write one finished line to out, applying the length caps: no field
 * over FIELD_MAX, no line over LINE_MAX_K.  If a line is still too
 * long, the list fields are cut first, then the longest of the rest.
 * Fields are numbered from 1, the kotare/1 field.
 */
static void
emit(struct buf *out, const char *line, size_t n, int list1, int list2)
{
	const char	*f[MAXF];
	size_t		 len[MAXF], keep[MAXF], total, over, cur, i, big;
	size_t		 nf = 0;
	const char	*p = line, *end = line + n, *tab;
	int		 pass;

	while (nf < MAXF) {
		tab = memchr(p, '\t', end - p);
		f[nf] = p;
		len[nf] = (tab == NULL ? end : tab) - p;
		nf++;
		if (tab == NULL)
			break;
		p = tab + 1;
	}
	total = nf;		/* the tabs and the newline */
	for (i = 0; i < nf; i++) {
		keep[i] = cut(f[i], len[i], FIELD_MAX);
		total += keep[i] + (keep[i] < len[i] ? 3 : 0);
	}
	for (pass = 0; total > LINE_MAX_K && pass < 2;) {
		big = nf;
		for (i = 4; i < nf; i++) {
			if (pass == 0 && (int)i + 1 != list1 &&
			    (int)i + 1 != list2)
				continue;
			/* A whole field of 3 bytes or fewer gets no shorter. */
			if (keep[i] == 0 || (keep[i] <= 3 && keep[i] == len[i]))
				continue;
			if (big == nf || keep[i] > keep[big])
				big = i;
		}
		if (big == nf) {
			pass++;
			continue;
		}
		over = total - LINE_MAX_K;
		cur = keep[big] + (keep[big] < len[big] ? 3 : 0);
		total -= cur;
		keep[big] = cut(f[big], len[big],
		    cur > over + 3 ? cur - over : 3);
		total += keep[big] + (keep[big] < len[big] ? 3 : 0);
	}
	for (i = 0; i < nf; i++) {
		if (i > 0)
			buf_addc(out, '\t');
		buf_add(out, f[i], keep[i]);
		if (keep[i] < len[i])
			buf_adds(out, "...");
	}
	buf_addc(out, '\n');
}

static int
iso_time(const char *s, char *out, size_t osz, time_t *tp)
{
	struct tm	tm;
	time_t		t;

	memset(&tm, 0, sizeof(tm));
	if (s == NULL) {
		t = time(NULL);
		gmtime_r(&t, &tm);
	} else {
		if (strlen(s) != 20 || sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2dZ",
		    &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour,
		    &tm.tm_min, &tm.tm_sec) != 6)
			return -1;
		tm.tm_year -= 1900;
		tm.tm_mon--;
		if ((t = timegm(&tm)) == -1 || gmtime_r(&t, &tm) == NULL)
			return -1;
	}
	strftime(out, osz, "%Y-%m-%dT%H:%M:%SZ", &tm);
	if (s != NULL && strcmp(out, s) != 0)
		return -1;
	*tp = t;
	return 0;
}

/* Whether the address in the n bytes at p lies within a source entry. */
static int
own_source(const char *p, size_t n)
{
	unsigned char	 a[16];
	char		 s[INET6_ADDRSTRLEN];
	const struct source *src;
	size_t		 i;
	int		 af, bytes, bits;

	if (n >= sizeof(s))
		return 0;
	memcpy(s, p, n);
	s[n] = '\0';
	if (inet_pton(AF_INET, s, a) == 1)
		af = AF_INET;
	else if (inet_pton(AF_INET6, s, a) == 1)
		af = AF_INET6;
	else
		return 0;
	for (i = 0; i < conf.nsources; i++) {
		src = &conf.sources[i];
		if (src->af != af)
			continue;
		bytes = src->plen / 8;
		bits = src->plen % 8;
		if (memcmp(a, src->addr, bytes) != 0)
			continue;
		if (bits == 0 || ((a[bytes] ^ src->addr[bytes]) &
		    (0xff << (8 - bits)) & 0xff) == 0)
			return 1;
	}
	return 0;
}

/*
 * Whether the DKIM results in the n bytes at p, comma-separated
 * domain/selector/result items, hold a pass for a dkim entry.
 */
static int
own_signature(const char *p, size_t n)
{
	const char	*end = p + n, *item, *s1, *s2;
	size_t		 i, dl, sl;

	for (item = p; item < end; item = s2 + 1) {
		if ((s2 = memchr(item, ',', end - item)) == NULL)
			s2 = end;
		if ((s1 = memchr(item, '/', s2 - item)) == NULL)
			continue;
		dl = s1 - item;
		p = s1 + 1;
		if ((s1 = memchr(p, '/', s2 - p)) == NULL)
			continue;
		sl = s1 - p;
		if (s2 - s1 - 1 != 4 || memcmp(s1 + 1, "pass", 4) != 0)
			continue;
		for (i = 0; i < conf.ndkims; i++)
			if (strlen(conf.dkims[i].domain) == dl &&
			    strncasecmp(conf.dkims[i].domain, item, dl) == 0 &&
			    strlen(conf.dkims[i].selector) == sl &&
			    strncasecmp(conf.dkims[i].selector, p, sl) == 0)
				return 1;
	}
	return 0;
}

/*
 * The class of a record, from its fields 5 to 19 in the n bytes at p:
 * own, forwarded or foreign.
 */
static const char *
classify(const char *p, size_t n)
{
	const char	*f[15], *end = p + n, *tab;
	size_t		 len[15], nf;

	for (nf = 0; nf < 15; nf++) {
		f[nf] = p;
		tab = memchr(p, '\t', end - p);
		len[nf] = (tab == NULL ? end : tab) - p;
		if (tab == NULL)
			break;
		p = tab + 1;
	}
	if (nf < 14)
		return "foreign";
	if (own_source(f[10 - 5], len[10 - 5]))
		return "own";
	if (own_signature(f[18 - 5], len[18 - 5]))
		return "forwarded";
	return "foreign";
}

/* Turn the child's lines into kotare/1 lines. */
static int
assemble(struct message *m, const char *now, const struct buf *got,
    const char *qpath, struct buf *out)
{
	struct buf	 line = { 0 };
	const char	*p, *end = got->p + got->len, *eol, *tab;
	char		 size[24];
	int		 fails = 0;

	snprintf(size, sizeof(size), "%llu", m->size);
	for (p = got->p; p != NULL && p < end; p = eol + 1) {
		eol = memchr(p, '\n', end - p);
		tab = memchr(p, '\t', eol - p);
		line.len = 0;
		buf_adds(&line, "kotare/1\t");
		buf_adds(&line, now);
		buf_addc(&line, '\t');
		buf_add(&line, p, tab - p);
		buf_addc(&line, '\t');
		buf_adds(&line, m->copy);
		buf_add(&line, tab, eol - tab);
		if (tab - p == 6 && memcmp(p, "record", 6) == 0) {
			field_adds(&line, classify(tab + 1, eol - tab - 1));
			emit(out, line.p, line.len, 18, 19);
			continue;
		}
		if (tab - p == 3 && memcmp(p, "tls", 3) == 0) {
			emit(out, line.p, line.len, 12, 0);
			continue;
		}
		if (tab - p == 9 && memcmp(p, "parsefail", 9) == 0) {
			field_adds(&line, size);
			field_add(&line, m->msgid.p, m->msgid.len);
			field_add(&line, m->from.p, m->from.len);
			field_adds(&line, qpath);
			fails++;
		} else if (tab - p == 8 && memcmp(p, "rejected", 8) == 0) {
			field_adds(&line, size);
			field_add(&line, m->msgid.p, m->msgid.len);
			field_add(&line, m->from.p, m->from.len);
		}
		emit(out, line.p, line.len, 0, 0);
	}
	buf_free(&line);
	return fails;
}

/*
 * Check the first stage's key lines and fetch each record they name.
 * Names are DNS names with a _domainkey label, at most DKIM_MAX.
 */
static int
fetch_keys(const struct buf *got, struct keys *keys)
{
	const char	*p = got->p, *end = got->p + got->len, *eol;
	struct key	*k;
	size_t		 n, i;
	int		 j, dup;

	for (; p < end; p = eol + 1) {
		if ((eol = memchr(p, '\n', end - p)) == NULL ||
		    eol - p < 5 || memcmp(p, "key\t", 4) != 0)
			return -1;
		n = eol - p - 4;
		if (n >= NAME_MAX_K || keys->n >= DKIM_MAX)
			return -1;
		for (i = 4; p + i < eol; i++)
			if (!(p[i] >= 'a' && p[i] <= 'z') &&
			    !(p[i] >= '0' && p[i] <= '9') && p[i] != '-' &&
			    p[i] != '_' && p[i] != '.')
				return -1;
		k = &keys->k[keys->n];
		memcpy(k->name, p + 4, n);
		k->name[n] = '\0';
		if (strstr(k->name, "._domainkey.") == NULL)
			return -1;
		for (j = 0, dup = 0; j < keys->n; j++)
			if (strcmp(keys->k[j].name, k->name) == 0)
				dup = 1;
		if (dup)
			continue;
		key_fetch(k);
		keys->n++;
	}
	return 0;
}

/*
 * Whether the child's lines hold a parsefail with this reason, or,
 * with NULL, one that calls for a quarantined copy: any but no-report
 * and too-large, where the copy would be cut short.
 */
static int
has_parsefail(const struct buf *got, const char *reason)
{
	const char	*p, *end = got->p + got->len, *eol, *r, *tab;
	size_t		 n;

	for (p = got->p; p < end; p = eol + 1) {
		if ((eol = memchr(p, '\n', end - p)) == NULL)
			eol = end;
		if (eol - p < 10 || memcmp(p, "parsefail\t", 10) != 0)
			continue;
		r = p + 10;
		tab = memchr(r, '\t', eol - r);
		n = (tab == NULL ? eol : tab) - r;
		if (reason != NULL) {
			if (n == strlen(reason) && memcmp(r, reason, n) == 0)
				return 1;
		} else if (!(n == 9 && memcmp(r, "no-report", 9) == 0) &&
		    !(n == 9 && memcmp(r, "too-large", 9) == 0))
			return 1;
	}
	return 0;
}

static int
count_reports(const struct buf *out)
{
	const char	*p, *end = out->p + out->len, *eol;
	int		 n = 0;

	for (p = out->p; p < end; p = eol + 1) {
		if ((eol = memchr(p, '\n', end - p)) == NULL)
			eol = end;
		if (eol - p > 32 && memmem(p, eol - p, "\treport\t", 8) != NULL)
			n++;
	}
	return n;
}

/* Pass on mail with no report, marked with a leading header field. */
static void
forward(const struct message *m)
{
	struct buf	 b = { 0 };
	const char	*to;
	const char	*nl;

	to = conf.forward_to != NULL ? conf.forward_to : conf.alert_to;
	nl = memchr(m->p, '\n', m->len);
	buf_adds(&b, "X-Kotare: no-report");
	buf_adds(&b, nl != NULL && nl > m->p && nl[-1] == '\r' ?
	    "\r\n" : "\n");
	buf_add(&b, m->p, m->len);
	if (deliver_mail(to, b.p, b.len) == -1)
		fatalx("forwarding to %s failed", to);
	buf_free(&b);
}

/*
 * The alert: one mail for the message, then one alert line, written
 * separately.  A failed mail is noted in the line, never in the exit
 * status.
 */
static void
alert(const struct message *m, const char *now, const char *verdict,
    const struct buf *out, int tflag)
{
	struct buf	 names = { 0 }, summary = { 0 }, body = { 0 };
	struct buf	 mail = { 0 }, line = { 0 }, done = { 0 };
	int		 sent = 1;

	if (!alert_check(out, verdict, &names, &summary, &body))
		return;
	buf_addc(&names, '\0');
	buf_addc(&summary, '\0');
	if (!tflag) {
		buf_adds(&mail, "To: ");
		buf_adds(&mail, conf.alert_to);
		buf_adds(&mail, "\nSubject: kotare: ");
		buf_adds(&mail, summary.p);
		buf_adds(&mail, "\nAuto-Submitted: auto-generated\n"
		    "Content-Type: text/plain; charset=us-ascii\n\n");
		buf_add(&mail, body.p, body.len);
		sent = deliver_mail(conf.alert_to, mail.p, mail.len) == 0;
	}
	buf_adds(&line, "kotare/1\t");
	buf_adds(&line, now);
	buf_adds(&line, "\talert\t");
	buf_adds(&line, m->copy);
	field_add(&line, names.p, strlen(names.p));
	field_adds(&line, conf.alert_to);
	if (sent)
		field_add(&line, summary.p, strlen(summary.p));
	else
		field_adds(&line, "send-failed");
	emit(&done, line.p, line.len, 0, 0);
	if (tflag) {
		if (fwrite(done.p, 1, done.len, stdout) != done.len)
			fatal("write");
	} else
		deliver_log(&done);
	buf_free(&names);
	buf_free(&summary);
	buf_free(&body);
	buf_free(&mail);
	buf_free(&line);
	buf_free(&done);
}

/* Narrow what delivery mode may do once the log is open. */
static void
sandbox(void)
{
#ifdef __OpenBSD__
	const char	*ping;

	if (unveil(deliver_sendmail_path(), "x") == -1)
		fatal("unveil %s", deliver_sendmail_path());
	if ((ping = deliver_ping_path()) != NULL &&
	    unveil(ping, "x") == -1)
		fatal("unveil %s", ping);
	if (conf.quarantine != NULL && unveil(conf.quarantine, "wc") == -1)
		fatal("unveil %s", conf.quarantine);
#ifdef KOTARE_REGRESS
	/* The stubs are shell scripts. */
	if (unveil("/bin/sh", "x") == -1)
		fatal("unveil /bin/sh");
#endif
	if (unveil(NULL, NULL) == -1)
		fatal("unveil");
	if (pledge(conf.quarantine != NULL ?
	    "stdio proc exec flock dns wpath cpath" :
	    "stdio proc exec flock dns", NULL) == -1)
		fatal("pledge");
#endif
}

#ifdef KOTARE_REGRESS
/* Fault hooks for the regress suite, chosen by KOTARE_FAULT. */
int
regress_fault(const char *name)
{
	const char	*f = getenv("KOTARE_FAULT");

	return f != NULL && strcmp(f, name) == 0;
}
#endif

static void
parser_failed(struct buf *got, const char *why)
{
	got->len = 0;
	buf_adds(got, "parsefail");
	field_adds(got, why != NULL ? why : "parser-died");
	field_adds(got, NULL);
	buf_addc(got, '\n');
}

int
main(int argc, char *argv[])
{
	struct message	 m = { 0 };
	struct keys	 keys = { 0 };
	struct buf	 got = { 0 }, out = { 0 };
	const char	*when = NULL, *why = NULL, *keyfile = NULL;
	const char	*file = CONF_FILE, *verdict = "none";
	char		 now[32], *qpath = NULL;
	time_t		 t;
	int		 ch, nflag = 0, tflag = 0, fails;

	while ((ch = getopt(argc, argv, "f:k:ntT:")) != -1) {
		switch (ch) {
		case 'f':
			file = optarg;
			break;
		case 'k':
			keyfile = optarg;
			break;
		case 'n':
			nflag = 1;
			break;
		case 't':
			tflag = 1;
			break;
		case 'T':
			when = optarg;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	if (argc != 0 || (nflag && tflag))
		usage();
#ifndef KOTARE_REGRESS
	/* Regress builds take keys and a fixed time in delivery mode too. */
	if ((keyfile != NULL || when != NULL) && !tflag)
		usage();
#endif
	if (nflag) {
		if (conf_read(file) == -1)
			return 1;
		puts("configuration OK");
		return 0;
	}

	log_init(!tflag);
	if (conf_read(file) == -1)
		fatalx("%s: configuration not valid", file);
	if (keyfile != NULL && keyfile_read(keyfile) == -1)
		return EX_TEMPFAIL;
	if (iso_time(when, now, sizeof(now), &t) == -1)
		fatalx("bad time: %s", when);
	if (!tflag) {
		deliver_open();
		sandbox();
	}
#ifdef __OpenBSD__
	else if (pledge(keyfile != NULL ? "stdio proc" : "stdio proc dns",
	    NULL) == -1)
		fatal("pledge");
#endif
	signal(SIGPIPE, SIG_IGN);

	read_message(&m);
	identify(&m);
	if (m.size > conf.limit_message)
		buf_adds(&got, "parsefail\ttoo-large\tmessage\n");
	else if (run_child(&m, KEYNAMES, NULL, t, &got, &why) == -1 ||
	    fetch_keys(&got, &keys) == -1)
		parser_failed(&got, why);
	else {
		got.len = 0;
		if (run_child(&m, PARSE, &keys, t, &got, &why) == -1 ||
		    validate(&got, &verdict) == -1)
			parser_failed(&got, why);
	}

	if (!tflag && !conf.noforward && has_parsefail(&got, "no-report"))
		forward(&m);
	if (!tflag && conf.quarantine != NULL && has_parsefail(&got, NULL))
		qpath = deliver_quarantine(now, m.copy, m.p, m.len);
	fails = assemble(&m, now, &got, qpath, &out);
	if (tflag) {
		if (fwrite(out.p, 1, out.len, stdout) != out.len)
			fatal("write");
	} else
		deliver_log(&out);
	alert(&m, now, verdict, &out, tflag);
	if (tflag && fflush(stdout) != 0)
		fatal("write");
	if (!tflag && conf.ping != NULL && count_reports(&out) > 0)
		deliver_ping();

	free(m.p);
	free(qpath);
	buf_free(&m.msgid);
	buf_free(&m.from);
	buf_free(&got);
	buf_free(&out);
	if (tflag)
		return fails > 0;
	return 0;
}
