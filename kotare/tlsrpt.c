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

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kotare.h"

/*
 * SMTP TLS reports (RFC 8460).  The document is held whole, parsed as
 * JSON (RFC 8259) into a tree, and the fixed set of members below is
 * mapped to report, tls and tlsfail lines.  Everything else is ignored.
 * A TLS report is a few kilobytes; the part limit bounds the rest.
 */

#define JSON_DEPTH	32	/* nested arrays and objects */
#define JSON_VALUES	(1024 * 1024)

enum jtype { J_NULL, J_FALSE, J_TRUE, J_NUM, J_STR, J_ARR, J_OBJ };

struct jv {
	enum jtype	 type;
	char		*s;		/* string or number text, NUL-ended */
	size_t		 len;
	char		*key;		/* member name, in an object */
	size_t		 klen;
	struct jv	*kid;		/* first element or member */
	struct jv	*next;
};

struct tlsrpt {
	struct fail	*f;
	struct buf	 doc;
};

struct jparse {
	const char	*p;
	const char	*start;
	const char	*end;
	int		 depth;
	size_t		 values;
	struct fail	*f;
};

static struct jv	*jvalue(struct jparse *);

static void
jfree(struct jv *v)
{
	struct jv	*k, *next;

	if (v == NULL)
		return;
	for (k = v->kid; k != NULL; k = next) {
		next = k->next;
		jfree(k);
	}
	free(v->s);
	free(v->key);
	free(v);
}

static void *
jfail(struct jparse *j, const char *what)
{
	failf(j->f, "bad-json", "%s at byte %zu", what,
	    (size_t)(j->p - j->start));
	return NULL;
}

static void
jspace(struct jparse *j)
{
	while (j->p < j->end && (*j->p == ' ' || *j->p == '\t' ||
	    *j->p == '\n' || *j->p == '\r'))
		j->p++;
}

static int
hex4(const char *p, unsigned int *out)
{
	unsigned int	v = 0;
	int		i;

	for (i = 0; i < 4; i++) {
		v <<= 4;
		if (p[i] >= '0' && p[i] <= '9')
			v |= p[i] - '0';
		else if (p[i] >= 'a' && p[i] <= 'f')
			v |= p[i] - 'a' + 10;
		else if (p[i] >= 'A' && p[i] <= 'F')
			v |= p[i] - 'A' + 10;
		else
			return -1;
	}
	*out = v;
	return 0;
}

static size_t
utf8(unsigned int c, char *out)
{
	if (c < 0x80) {
		out[0] = c;
		return 1;
	}
	if (c < 0x800) {
		out[0] = 0xc0 | (c >> 6);
		out[1] = 0x80 | (c & 0x3f);
		return 2;
	}
	if (c < 0x10000) {
		out[0] = 0xe0 | (c >> 12);
		out[1] = 0x80 | ((c >> 6) & 0x3f);
		out[2] = 0x80 | (c & 0x3f);
		return 3;
	}
	out[0] = 0xf0 | (c >> 18);
	out[1] = 0x80 | ((c >> 12) & 0x3f);
	out[2] = 0x80 | ((c >> 6) & 0x3f);
	out[3] = 0x80 | (c & 0x3f);
	return 4;
}

/*
 * A string, at the opening quote, decoded into a new NUL-ended buffer.
 * Decoding never makes it longer than it was.
 */
static char *
jstring(struct jparse *j, size_t *lenp)
{
	const char	*p;
	char		*s;
	size_t		 n = 0;
	unsigned int	 c, lo;

	j->p++;
	for (p = j->p; p < j->end && *p != '"'; p++)
		if (*p == '\\' && p + 1 < j->end)
			p++;
	if (p >= j->end)
		return jfail(j, "unterminated string");
	s = xmalloc(p - j->p + 1);
	while (*j->p != '"') {
		c = (unsigned char)*j->p;
		if (c < 0x20) {
			free(s);
			return jfail(j, "control character in string");
		}
		if (c != '\\') {
			s[n++] = c;
			j->p++;
			continue;
		}
		j->p++;
		switch (*j->p) {
		case '"':
		case '\\':
		case '/':
			s[n++] = *j->p;
			break;
		case 'b':
			s[n++] = '\b';
			break;
		case 'f':
			s[n++] = '\f';
			break;
		case 'n':
			s[n++] = '\n';
			break;
		case 'r':
			s[n++] = '\r';
			break;
		case 't':
			s[n++] = '\t';
			break;
		case 'u':
			if (j->end - j->p < 5 || hex4(j->p + 1, &c) == -1) {
				free(s);
				return jfail(j, "bad \\u escape");
			}
			j->p += 4;
			if (c >= 0xd800 && c <= 0xdbff && j->end - j->p >= 7 &&
			    j->p[1] == '\\' && j->p[2] == 'u' &&
			    hex4(j->p + 3, &lo) == 0 &&
			    lo >= 0xdc00 && lo <= 0xdfff) {
				c = 0x10000 + ((c - 0xd800) << 10) +
				    (lo - 0xdc00);
				j->p += 6;
			} else if (c >= 0xd800 && c <= 0xdfff)
				c = 0xfffd;	/* a lone surrogate */
			n += utf8(c, s + n);
			break;
		default:
			free(s);
			return jfail(j, "bad escape");
		}
		j->p++;
	}
	j->p++;
	s[n] = '\0';
	*lenp = n;
	return s;
}

static struct jv *
jnew(struct jparse *j, enum jtype type)
{
	struct jv	*v;

	if (++j->values > JSON_VALUES) {
		failf(j->f, "too-large", "json values");
		return NULL;
	}
	v = xmalloc(sizeof(*v));
	memset(v, 0, sizeof(*v));
	v->type = type;
	return v;
}

static struct jv *
jnumber(struct jparse *j)
{
	const char	*s = j->p;
	struct jv	*v;

	if (j->p < j->end && *j->p == '-')
		j->p++;
	if (j->p < j->end && *j->p == '0')
		j->p++;
	else if (j->p < j->end && *j->p >= '1' && *j->p <= '9')
		while (j->p < j->end && isdigit((unsigned char)*j->p))
			j->p++;
	else
		return jfail(j, "bad number");
	if (j->p < j->end && *j->p == '.') {
		j->p++;
		if (j->p >= j->end || !isdigit((unsigned char)*j->p))
			return jfail(j, "bad number");
		while (j->p < j->end && isdigit((unsigned char)*j->p))
			j->p++;
	}
	if (j->p < j->end && (*j->p == 'e' || *j->p == 'E')) {
		j->p++;
		if (j->p < j->end && (*j->p == '+' || *j->p == '-'))
			j->p++;
		if (j->p >= j->end || !isdigit((unsigned char)*j->p))
			return jfail(j, "bad number");
		while (j->p < j->end && isdigit((unsigned char)*j->p))
			j->p++;
	}
	if ((v = jnew(j, J_NUM)) == NULL)
		return NULL;
	v->len = j->p - s;
	v->s = xmalloc(v->len + 1);
	memcpy(v->s, s, v->len);
	v->s[v->len] = '\0';
	return v;
}

static struct jv *
jword(struct jparse *j, const char *w, enum jtype type)
{
	size_t	n = strlen(w);

	if ((size_t)(j->end - j->p) < n || memcmp(j->p, w, n) != 0)
		return jfail(j, "unexpected character");
	j->p += n;
	return jnew(j, type);
}

/* An array or object, at its opening bracket. */
static struct jv *
jcontainer(struct jparse *j, enum jtype type)
{
	struct jv	*v, *k, **tail;
	char		 close = type == J_ARR ? ']' : '}';
	char		*key = NULL;
	size_t		 klen = 0;

	if (++j->depth > JSON_DEPTH)
		return jfail(j, "nested too deeply");
	if ((v = jnew(j, type)) == NULL)
		return NULL;
	tail = &v->kid;
	j->p++;
	jspace(j);
	if (j->p < j->end && *j->p == close) {
		j->p++;
		j->depth--;
		return v;
	}
	for (;;) {
		if (type == J_OBJ) {
			jspace(j);
			if (j->p >= j->end || *j->p != '"') {
				jfail(j, "expected a member name");
				goto bad;
			}
			if ((key = jstring(j, &klen)) == NULL)
				goto bad;
			jspace(j);
			if (j->p >= j->end || *j->p != ':') {
				jfail(j, "expected :");
				goto bad;
			}
			j->p++;
		}
		if ((k = jvalue(j)) == NULL)
			goto bad;
		k->key = key;
		k->klen = klen;
		key = NULL;
		*tail = k;
		tail = &k->next;
		jspace(j);
		if (j->p < j->end && *j->p == ',') {
			j->p++;
			continue;
		}
		if (j->p < j->end && *j->p == close) {
			j->p++;
			break;
		}
		jfail(j, type == J_ARR ? "expected , or ]" :
		    "expected , or }");
		goto bad;
	}
	j->depth--;
	return v;
bad:
	free(key);
	jfree(v);
	return NULL;
}

static struct jv *
jvalue(struct jparse *j)
{
	struct jv	*v;
	char		*s;
	size_t		 n;

	jspace(j);
	if (j->p >= j->end)
		return jfail(j, "unexpected end");
	switch (*j->p) {
	case '{':
		return jcontainer(j, J_OBJ);
	case '[':
		return jcontainer(j, J_ARR);
	case '"':
		if ((s = jstring(j, &n)) == NULL)
			return NULL;
		if ((v = jnew(j, J_STR)) == NULL) {
			free(s);
			return NULL;
		}
		v->s = s;
		v->len = n;
		return v;
	case 't':
		return jword(j, "true", J_TRUE);
	case 'f':
		return jword(j, "false", J_FALSE);
	case 'n':
		return jword(j, "null", J_NULL);
	case '-':
		return jnumber(j);
	default:
		if (isdigit((unsigned char)*j->p))
			return jnumber(j);
		return jfail(j, "unexpected character");
	}
}

/* The first member of object o named name, or NULL. */
static const struct jv *
jget(const struct jv *o, const char *name)
{
	const struct jv	*k;
	size_t		 n = strlen(name);

	if (o == NULL || o->type != J_OBJ)
		return NULL;
	for (k = o->kid; k != NULL; k = k->next)
		if (k->klen == n && memcmp(k->key, name, n) == 0)
			return k;
	return NULL;
}

/*
 * A string member: NULL if absent or null, which is missing-field if
 * it is needed; anything but a string is bad-value.  The value is cut
 * at VALUE_MAX bytes and, with lower set, lowercased.
 */
static const char *
jstr(struct tlsrpt *t, const struct jv *o, const char *name,
    const char *path, int needed, int lower, size_t *lenp)
{
	const struct jv	*v = jget(o, name);
	size_t		 i;

	*lenp = 0;
	if (v == NULL || v->type == J_NULL ||
	    (v->type == J_STR && v->len == 0)) {
		if (needed)
			failf(t->f, "missing-field", "%s", path);
		return NULL;
	}
	if (v->type != J_STR) {
		failf(t->f, "bad-value", "%s", path);
		return NULL;
	}
	if (lower)
		for (i = 0; i < v->len; i++)
			v->s[i] = tolower((unsigned char)v->s[i]);
	*lenp = v->len > VALUE_MAX ? VALUE_MAX : v->len;
	return v->s;
}

/* A count: a JSON integer from 0 to 2^63 - 1, written out again. */
static int
jcount(struct tlsrpt *t, const struct jv *o, const char *name,
    const char *path, int needed, char *out, size_t osz)
{
	const struct jv	*v = jget(o, name);
	const char	*s;
	uint64_t	 n = 0;

	if (v == NULL || v->type == J_NULL) {
		if (needed) {
			failf(t->f, "missing-field", "%s", path);
			return -1;
		}
		out[0] = '\0';
		return 0;
	}
	if (v->type != J_NUM)
		goto bad;
	for (s = v->s; *s != '\0'; s++) {
		if (*s < '0' || *s > '9')
			goto bad;
		if (n > (INT64_MAX - (uint64_t)(*s - '0')) / 10)
			goto bad;
		n = n * 10 + (*s - '0');
	}
	snprintf(out, osz, "%llu", (unsigned long long)n);
	return 0;
bad:
	failf(t->f, "bad-value", "%s", path);
	return -1;
}

/* An address, written as inet_ntop(3) writes it; absent is "". */
static int
jaddr(struct tlsrpt *t, const struct jv *o, const char *name,
    const char *path, char *out, size_t osz)
{
	struct in6_addr	 a6;
	struct in_addr	 a4;
	const char	*s;
	size_t		 n;

	out[0] = '\0';
	if ((s = jstr(t, o, name, path, 0, 0, &n)) == NULL)
		return t->f->reason == NULL ? 0 : -1;
	if (inet_pton(AF_INET, s, &a4) == 1)
		inet_ntop(AF_INET, &a4, out, osz);
	else if (inet_pton(AF_INET6, s, &a6) == 1)
		inet_ntop(AF_INET6, &a6, out, osz);
	else {
		failf(t->f, "bad-value", "%s", path);
		return -1;
	}
	return 0;
}

static int
digits(const char *s, int n, int *out)
{
	int	i;

	*out = 0;
	for (i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		*out = *out * 10 + (s[i] - '0');
	}
	return 0;
}

/* Days from 1970-01-01 to the given date (Hinnant's algorithm). */
static int64_t
civil(int64_t y, int m, int d)
{
	int64_t	era, yoe, doy;

	y -= m <= 2;
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = y - era * 400;
	doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
	return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

/*
 * An RFC 3339 date-time, as YYYY-MM-DDThh:mm:ssZ in UTC.  Fractions of
 * a second are dropped; a leap second is taken as the second before.
 */
static int
jtime(struct tlsrpt *t, const struct jv *o, const char *name,
    const char *path, char *out, size_t osz)
{
	static const int mdays[] = { 31, 29, 31, 30, 31, 30, 31, 31, 30,
	    31, 30, 31 };
	const char	*s;
	size_t		 n;
	int		 y, mo, d, h, mi, se, oh = 0, om = 0, sign = 0;
	int64_t		 e, days, sod;

	if ((s = jstr(t, o, name, path, 1, 0, &n)) == NULL)
		return -1;
	if (n < 20 || digits(s, 4, &y) == -1 || s[4] != '-' ||
	    digits(s + 5, 2, &mo) == -1 || s[7] != '-' ||
	    digits(s + 8, 2, &d) == -1 ||
	    (s[10] != 'T' && s[10] != 't' && s[10] != ' ') ||
	    digits(s + 11, 2, &h) == -1 || s[13] != ':' ||
	    digits(s + 14, 2, &mi) == -1 || s[16] != ':' ||
	    digits(s + 17, 2, &se) == -1)
		goto bad;
	s += 19;
	n -= 19;
	if (*s == '.') {
		do {
			s++;
			n--;
		} while (n > 0 && *s >= '0' && *s <= '9');
	}
	if (n == 1 && (*s == 'Z' || *s == 'z'))
		;
	else if (n == 6 && (*s == '+' || *s == '-') &&
	    digits(s + 1, 2, &oh) == 0 && s[3] == ':' &&
	    digits(s + 4, 2, &om) == 0 && oh <= 23 && om <= 59)
		sign = *s == '+' ? 1 : -1;
	else
		goto bad;
	if (mo < 1 || mo > 12 || d < 1 || d > mdays[mo - 1] ||
	    (mo == 2 && d == 29 && (y % 4 != 0 ||
	    (y % 100 == 0 && y % 400 != 0))) ||
	    h > 23 || mi > 59 || se > 60)
		goto bad;
	if (se == 60)
		se = 59;
	e = civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se -
	    sign * (oh * 3600 + om * 60);
	if (e < 0 || e > 253402300799LL)
		goto bad;
	days = e / 86400;
	sod = e % 86400;
	/* Back to a date, by the inverse of civil(). */
	{
		int64_t	z = days + 719468, era, doe, yoe, doy, mp;

		era = z / 146097;
		doe = z - era * 146097;
		yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
		doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
		mp = (5 * doy + 2) / 153;
		d = doy - (153 * mp + 2) / 5 + 1;
		mo = mp < 10 ? mp + 3 : mp - 9;
		y = yoe + era * 400 + (mo <= 2);
	}
	snprintf(out, osz, "%04d-%02d-%02dT%02d:%02d:%02dZ", y, mo, d,
	    (int)(sod / 3600), (int)(sod % 3600 / 60), (int)(sod % 60));
	return 0;
bad:
	failf(t->f, "bad-value", "%s", path);
	return -1;
}

/* mx-host: a string, or an array of them, comma-joined. */
static int
jmx(struct tlsrpt *t, const struct jv *o, struct buf *out)
{
	const char	*path = "policies/policy/mx-host";
	const struct jv	*v = jget(o, "mx-host"), *k;
	size_t		 i;

	if (v == NULL || v->type == J_NULL)
		return 0;
	if (v->type == J_STR) {
		buf_add(out, v->s, v->len > VALUE_MAX ? VALUE_MAX : v->len);
	} else if (v->type == J_ARR) {
		for (k = v->kid; k != NULL; k = k->next) {
			if (k->type != J_STR) {
				failf(t->f, "bad-value", "%s", path);
				return -1;
			}
			if (k != v->kid)
				buf_addc(out, ',');
			buf_add(out, k->s,
			    k->len > VALUE_MAX ? VALUE_MAX : k->len);
		}
	} else {
		failf(t->f, "bad-value", "%s", path);
		return -1;
	}
	for (i = 0; i < out->len; i++)
		out->p[i] = tolower((unsigned char)out->p[i]);
	return 0;
}

/* One policy: its tls line, then a tlsfail line per failure detail. */
static int
policy(struct tlsrpt *t, const struct jv *pv, const struct buf *common,
    struct buf *lines, size_t *nlines)
{
	const struct jv	*pol, *sum, *fd, *k;
	const char	*type, *dom, *rt, *mxname;
	size_t		 tlen, dlen, rlen, mlen;
	struct buf	 mx = { 0 };
	char		 ok[24], failed[24], n[24];
	char		 sip[INET6_ADDRSTRLEN], rip[INET6_ADDRSTRLEN];

	if (lines->len > conf.limit_log) {
		failf(t->f, "too-large", "log");
		return -1;
	}
	if (pv->type != J_OBJ) {
		failf(t->f, "bad-value", "policies");
		return -1;
	}
	pol = jget(pv, "policy");
	sum = jget(pv, "summary");
	if (pol == NULL || pol->type != J_OBJ) {
		failf(t->f, pol == NULL ? "missing-field" : "bad-value",
		    "policies/policy");
		return -1;
	}
	if (sum == NULL || sum->type != J_OBJ) {
		failf(t->f, sum == NULL ? "missing-field" : "bad-value",
		    "policies/summary");
		return -1;
	}
	if ((type = jstr(t, pol, "policy-type", "policies/policy/policy-type",
	    1, 1, &tlen)) == NULL ||
	    (dom = jstr(t, pol, "policy-domain",
	    "policies/policy/policy-domain", 1, 1, &dlen)) == NULL ||
	    jmx(t, pol, &mx) == -1 ||
	    jcount(t, sum, "total-successful-session-count",
	    "policies/summary/total-successful-session-count", 1, ok,
	    sizeof(ok)) == -1 ||
	    jcount(t, sum, "total-failure-session-count",
	    "policies/summary/total-failure-session-count", 1, failed,
	    sizeof(failed)) == -1) {
		buf_free(&mx);
		return -1;
	}
	buf_adds(lines, "tls");
	buf_add(lines, common->p, common->len);
	field_add(lines, type, tlen);
	field_add(lines, dom, dlen);
	field_add(lines, mx.p, mx.len);
	field_adds(lines, ok);
	field_adds(lines, failed);
	buf_addc(lines, '\n');
	buf_free(&mx);
	(*nlines)++;

	fd = jget(pv, "failure-details");
	if (fd == NULL || fd->type == J_NULL)
		return 0;
	if (fd->type != J_ARR) {
		failf(t->f, "bad-value", "policies/failure-details");
		return -1;
	}
	for (k = fd->kid; k != NULL; k = k->next) {
		if (lines->len > conf.limit_log) {
			failf(t->f, "too-large", "log");
			return -1;
		}
		if (k->type != J_OBJ) {
			failf(t->f, "bad-value", "policies/failure-details");
			return -1;
		}
		rt = jstr(t, k, "result-type",
		    "policies/failure-details/result-type", 0, 1, &rlen);
		mxname = jstr(t, k, "receiving-mx-hostname",
		    "policies/failure-details/receiving-mx-hostname", 0, 1,
		    &mlen);
		if (t->f->reason != NULL ||
		    jaddr(t, k, "sending-mta-ip",
		    "policies/failure-details/sending-mta-ip", sip,
		    sizeof(sip)) == -1 ||
		    jaddr(t, k, "receiving-ip",
		    "policies/failure-details/receiving-ip", rip,
		    sizeof(rip)) == -1 ||
		    jcount(t, k, "failed-session-count",
		    "policies/failure-details/failed-session-count", 0, n,
		    sizeof(n)) == -1)
			return -1;
		buf_adds(lines, "tlsfail");
		buf_add(lines, common->p, common->len);
		field_add(lines, dom, dlen);
		field_add(lines, rt, rlen);
		field_adds(lines, sip);
		field_add(lines, mxname, mlen);
		field_adds(lines, rip);
		field_adds(lines, n);
		buf_addc(lines, '\n');
		(*nlines)++;
	}
	return 0;
}

struct tlsrpt *
tlsrpt_new(struct fail *f)
{
	struct tlsrpt	*t;

	t = xmalloc(sizeof(*t));
	memset(t, 0, sizeof(*t));
	t->f = f;
	return t;
}

int
tlsrpt_feed(struct tlsrpt *t, const char *p, size_t n)
{
	buf_add(&t->doc, p, n);
	return 0;
}

/*
 * Parse the document and, if it is a complete report, append its
 * report line and then its tls and tlsfail lines to r's output.
 */
int
tlsrpt_end(struct tlsrpt *t, struct results *r)
{
	struct jparse	 j;
	struct jv	*root;
	const struct jv	*dr, *pols, *k;
	struct buf	 common = { 0 }, lines = { 0 }, none = { 0 };
	const char	*org, *id, *contact;
	size_t		 olen, ilen, clen, nlines = 0;
	char		 begin[80], end[80], n[24];
	int		 ret = -1;

	memset(&j, 0, sizeof(j));
	j.start = j.p = t->doc.p;
	j.end = t->doc.p + t->doc.len;
	j.f = t->f;
	if ((root = jvalue(&j)) == NULL)
		return -1;
	jspace(&j);
	if (j.p != j.end) {
		jfail(&j, "data after the document");
		goto done;
	}
	if (root->type != J_OBJ) {
		failf(t->f, "bad-json", "not an object");
		goto done;
	}
	if ((org = jstr(t, root, "organization-name", "organization-name",
	    1, 0, &olen)) == NULL ||
	    (id = jstr(t, root, "report-id", "report-id", 1, 0,
	    &ilen)) == NULL)
		goto done;
	contact = jstr(t, root, "contact-info", "contact-info", 0, 0, &clen);
	if (t->f->reason != NULL)
		goto done;
	dr = jget(root, "date-range");
	if (dr == NULL || dr->type != J_OBJ) {
		failf(t->f, dr == NULL ? "missing-field" : "bad-value",
		    "date-range");
		goto done;
	}
	if (jtime(t, dr, "start-datetime", "date-range/start-datetime",
	    begin, sizeof(begin)) == -1 ||
	    jtime(t, dr, "end-datetime", "date-range/end-datetime", end,
	    sizeof(end)) == -1)
		goto done;
	pols = jget(root, "policies");
	if (pols == NULL || pols->type != J_ARR) {
		failf(t->f, pols == NULL ? "missing-field" : "bad-value",
		    "policies");
		goto done;
	}

	field_adds(&common, "tlsrpt");
	field_add(&common, org, olen);
	field_add(&common, id, ilen);
	field_adds(&common, begin);
	field_adds(&common, end);
	for (k = pols->kid; k != NULL; k = k->next)
		if (policy(t, k, &common, &lines, &nlines) == -1)
			goto done;
	if (!log_room(r, &none, nlines, lines.len)) {
		failf(t->f, "too-large", "log");
		goto done;
	}

	buf_adds(&r->out, "report");
	buf_add(&r->out, common.p, common.len);
	field_add(&r->out, contact, clen);
	field_adds(&r->out, NULL);	/* policy domain */
	field_adds(&r->out, NULL);	/* p */
	field_adds(&r->out, NULL);	/* sp */
	field_adds(&r->out, NULL);	/* np */
	field_adds(&r->out, NULL);	/* adkim */
	field_adds(&r->out, NULL);	/* aspf */
	snprintf(n, sizeof(n), "%zu", nlines);
	field_adds(&r->out, n);
	field_adds(&r->out, r->verdict);
	field_adds(&r->out, r->sdomain);
	buf_addc(&r->out, '\n');
	buf_add(&r->out, lines.p, lines.len);
	ret = 0;
done:
	buf_free(&common);
	buf_free(&lines);
	jfree(root);
	return ret;
}

void
tlsrpt_free(struct tlsrpt *t)
{
	buf_free(&t->doc);
	free(t);
}
