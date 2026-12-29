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
#include <expat.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "kotare.h"

#define PATH_LEN	256
#define DEPTH_MAX	32

/*
 * DMARC aggregate reports (RFC 7489 appendix C and RFC 9990).
 * Elements are matched by local name, so namespaces make no
 * difference.  Paths below are relative to the feedback root.
 */
enum {
	F_ORG, F_EMAIL, F_ID, F_BEGIN, F_END,
	F_DOMAIN, F_P, F_SP, F_NP, F_ADKIM, F_ASPF,
	R_IP, R_COUNT, R_DISP, R_DKIM, R_SPF, R_HFROM, R_EFROM, R_ETO,
	A_DOMAIN, A_SELECTOR, A_SCOPE, A_RESULT,
	NFIELDS
};

#define LOWER	1	/* a domain or keyword: lowercased */
#define NEEDED	2	/* missing-field if absent */

static const struct {
	const char	*path;
	int		 field;
	int		 flags;
} paths[] = {
	{ "report_metadata/org_name", F_ORG, NEEDED },
	{ "report_metadata/email", F_EMAIL, 0 },
	{ "report_metadata/report_id", F_ID, NEEDED },
	{ "report_metadata/date_range/begin", F_BEGIN, NEEDED },
	{ "report_metadata/date_range/end", F_END, NEEDED },
	{ "policy_published/domain", F_DOMAIN, LOWER | NEEDED },
	{ "policy_published/p", F_P, LOWER | NEEDED },
	{ "policy_published/sp", F_SP, LOWER },
	{ "policy_published/np", F_NP, LOWER },
	{ "policy_published/adkim", F_ADKIM, LOWER },
	{ "policy_published/aspf", F_ASPF, LOWER },
	{ "record/row/source_ip", R_IP, NEEDED },
	{ "record/row/count", R_COUNT, NEEDED },
	{ "record/row/policy_evaluated/disposition", R_DISP, LOWER | NEEDED },
	{ "record/row/policy_evaluated/dkim", R_DKIM, LOWER },
	{ "record/row/policy_evaluated/spf", R_SPF, LOWER },
	{ "record/identifiers/header_from", R_HFROM, LOWER | NEEDED },
	{ "record/identifiers/envelope_from", R_EFROM, LOWER },
	{ "record/identifiers/envelope_to", R_ETO, LOWER },
	{ "record/auth_results/dkim/domain", A_DOMAIN, LOWER },
	{ "record/auth_results/dkim/selector", A_SELECTOR, LOWER },
	{ "record/auth_results/dkim/result", A_RESULT, LOWER },
	{ "record/auth_results/spf/domain", A_DOMAIN, LOWER },
	{ "record/auth_results/spf/scope", A_SCOPE, LOWER },
	{ "record/auth_results/spf/result", A_RESULT, LOWER },
	{ NULL, 0, 0 }
};

struct dmarc {
	XML_Parser	 xp;
	struct fail	*f;
	char		 path[PATH_LEN];
	size_t		 plen[DEPTH_MAX];
	int		 depth;
	int		 want;		/* index into paths, or -1 */
	struct buf	 text;		/* character data of want */
	struct buf	 v[NFIELDS];
	int		 set[NFIELDS];
	struct buf	 dkim;		/* this record's DKIM results */
	struct buf	 spf;		/* and its SPF results */
	struct buf	 recs;		/* records done, fields 10 on */
	size_t		 nrecs;
};

static void
stop(struct dmarc *d, const char *reason, const char *what)
{
	failf(d->f, reason, "%s", what);
	XML_StopParser(d->xp, XML_FALSE);
}

static int
field_index(const char *path)
{
	int	i;

	for (i = 0; paths[i].path != NULL; i++)
		if (strcmp(paths[i].path, path) == 0)
			return i;
	return -1;
}

static const char *
field_path(int field)
{
	int	i;

	for (i = 0; paths[i].path != NULL; i++)
		if (paths[i].field == field)
			return paths[i].path;
	return "?";
}

static void
clear(struct dmarc *d, int from, int to)
{
	int	i;

	for (i = from; i <= to; i++) {
		d->v[i].len = 0;
		d->set[i] = 0;
	}
}

/* Add one domain/selector/result item to a list. */
static void
item_add(struct dmarc *d, struct buf *list, int middle)
{
	const int	part[3] = { A_DOMAIN, middle, A_RESULT };
	int		i;

	if (list->len > 0)
		buf_addc(list, ',');
	for (i = 0; i < 3; i++) {
		if (i > 0)
			buf_addc(list, '/');
		if (d->set[part[i]] && d->v[part[i]].len > 0)
			buf_add(list, d->v[part[i]].p, d->v[part[i]].len);
		else
			buf_addc(list, '-');
	}
	clear(d, A_DOMAIN, A_RESULT);
}

static int
need(struct dmarc *d, int field)
{
	if (!d->set[field] || d->v[field].len == 0) {
		stop(d, "missing-field", field_path(field));
		return -1;
	}
	return 0;
}

/* Field value as a NUL-terminated string; v[field] has room. */
static const char *
cstr(struct dmarc *d, int field)
{
	buf_addc(&d->v[field], '\0');
	d->v[field].len--;
	return d->v[field].p;
}

static int
parse_u63(const char *s, uint64_t *out)
{
	uint64_t	v = 0;

	if (*s == '\0')
		return -1;
	for (; *s != '\0'; s++) {
		if (*s < '0' || *s > '9')
			return -1;
		if (v > (INT64_MAX - (uint64_t)(*s - '0')) / 10)
			return -1;
		v = v * 10 + (*s - '0');
	}
	*out = v;
	return 0;
}

static void
record_end(struct dmarc *d)
{
	struct in6_addr	 a6;
	struct in_addr	 a4;
	char		 ip[INET6_ADDRSTRLEN], n[24];
	const char	*s;
	uint64_t	 count;
	int		 i;

	if (need(d, R_IP) == -1 || need(d, R_COUNT) == -1 ||
	    need(d, R_DISP) == -1 || need(d, R_HFROM) == -1)
		return;
	s = cstr(d, R_IP);
	if (inet_pton(AF_INET, s, &a4) == 1)
		inet_ntop(AF_INET, &a4, ip, sizeof(ip));
	else if (inet_pton(AF_INET6, s, &a6) == 1)
		inet_ntop(AF_INET6, &a6, ip, sizeof(ip));
	else {
		stop(d, "bad-value", field_path(R_IP));
		return;
	}
	if (parse_u63(cstr(d, R_COUNT), &count) == -1) {
		stop(d, "bad-value", field_path(R_COUNT));
		return;
	}
	snprintf(n, sizeof(n), "%llu", (unsigned long long)count);

	buf_adds(&d->recs, "record");
	field_adds(&d->recs, ip);
	field_adds(&d->recs, n);
	for (i = R_DISP; i <= R_ETO; i++)
		field_add(&d->recs, d->v[i].p, d->set[i] ? d->v[i].len : 0);
	field_add(&d->recs, d->dkim.p, d->dkim.len);
	field_add(&d->recs, d->spf.p, d->spf.len);
	buf_addc(&d->recs, '\n');
	d->nrecs++;
	if (d->recs.len > conf.limit_log)
		stop(d, "too-large", "log");
}

static void
trim_store(struct dmarc *d, int idx)
{
	struct buf	*t = &d->text, *v;
	size_t		 s, e, i;
	int		 field = paths[idx].field;

	if (d->set[field])
		return;		/* the first copy of an element wins */
	for (s = 0; s < t->len && isspace((unsigned char)t->p[s]); s++)
		;
	for (e = t->len; e > s && isspace((unsigned char)t->p[e - 1]); e--)
		;
	v = &d->v[field];
	v->len = 0;
	if (e > s)
		buf_add(v, t->p + s, e - s);
	if (paths[idx].flags & LOWER)
		for (i = 0; i < v->len; i++)
			v->p[i] = tolower((unsigned char)v->p[i]);
	d->set[field] = 1;
}

static const char *
local_name(const char *name)
{
	const char	*s;

	if ((s = strrchr(name, ' ')) != NULL)
		return s + 1;
	return name;
}

static void
el_start(void *arg, const XML_Char *name, const XML_Char **attr)
{
	struct dmarc	*d = arg;
	const char	*ln = local_name(name);
	size_t		 len, nl = strlen(ln);

	(void)attr;
	d->want = -1;
	if (d->depth == 0) {
		if (strcmp(ln, "feedback") != 0) {
			stop(d, "not-dmarc", ln);
			return;
		}
		d->plen[0] = 0;
		d->depth = 1;
		return;
	}
	if (d->depth >= DEPTH_MAX) {
		d->depth++;
		return;
	}
	len = d->plen[d->depth - 1];
	if (len > 0 && len < PATH_LEN)
		d->path[len++] = '/';
	if (len + nl < PATH_LEN) {
		memcpy(d->path + len, ln, nl);
		len += nl;
		d->path[len] = '\0';
	} else
		len = PATH_LEN;
	d->plen[d->depth++] = len;
	if (len >= PATH_LEN)
		return;
	if (strcmp(d->path, "record") == 0) {
		clear(d, R_IP, A_RESULT);
		d->dkim.len = d->spf.len = 0;
	}
	if ((d->want = field_index(d->path)) != -1)
		d->text.len = 0;
}

static void
el_end(void *arg, const XML_Char *name)
{
	struct dmarc	*d = arg;
	size_t		 len;

	(void)name;
	if (d->depth > DEPTH_MAX) {
		d->depth--;
		return;
	}
	if (d->depth <= 1) {
		d->depth = 0;
		return;
	}
	len = d->plen[d->depth - 1];
	if (len < PATH_LEN) {
		d->path[len] = '\0';
		if (d->want != -1)
			trim_store(d, d->want);
		if (strcmp(d->path, "record/auth_results/dkim") == 0)
			item_add(d, &d->dkim, A_SELECTOR);
		else if (strcmp(d->path, "record/auth_results/spf") == 0)
			item_add(d, &d->spf, A_SCOPE);
		else if (strcmp(d->path, "record") == 0)
			record_end(d);
	}
	d->want = -1;
	d->depth--;
	len = d->plen[d->depth - 1];
	if (len < PATH_LEN)
		d->path[len] = '\0';
}

static void
chardata(void *arg, const XML_Char *s, int len)
{
	struct dmarc	*d = arg;
	size_t		 n = len;

	if (d->want == -1 || d->text.len >= VALUE_MAX)
		return;
	if (n > VALUE_MAX - d->text.len)
		n = VALUE_MAX - d->text.len;
	buf_add(&d->text, s, n);
}

static void
doctype(void *arg, const XML_Char *name, const XML_Char *sysid,
    const XML_Char *pubid, int internal)
{
	(void)name;
	(void)sysid;
	(void)pubid;
	(void)internal;
	stop(arg, "bad-xml", "doctype");
}

struct dmarc *
dmarc_new(struct fail *f)
{
	struct dmarc	*d;

	d = xmalloc(sizeof(*d));
	memset(d, 0, sizeof(*d));
	d->f = f;
	d->want = -1;
	if ((d->xp = XML_ParserCreateNS(NULL, ' ')) == NULL)
		fatalx("XML_ParserCreateNS failed");
	XML_SetUserData(d->xp, d);
	XML_SetElementHandler(d->xp, el_start, el_end);
	XML_SetCharacterDataHandler(d->xp, chardata);
	XML_SetStartDoctypeDeclHandler(d->xp, doctype);
	return d;
}

static int
xml_failed(struct dmarc *d)
{
	if (d->f->reason == NULL)
		failf(d->f, "bad-xml", "line %lu: %s",
		    (unsigned long)XML_GetCurrentLineNumber(d->xp),
		    XML_ErrorString(XML_GetErrorCode(d->xp)));
	return -1;
}

int
dmarc_feed(struct dmarc *d, const char *p, size_t n)
{
	int	chunk;

	while (n > 0) {
		chunk = n > INT32_MAX ? INT32_MAX : (int)n;
		if (XML_Parse(d->xp, p, chunk, 0) != XML_STATUS_OK)
			return xml_failed(d);
		p += chunk;
		n -= chunk;
	}
	return 0;
}

static int
epoch(struct dmarc *d, int field, char *out, size_t osz)
{
	struct tm	tm;
	uint64_t	v;
	time_t		t;

	if (parse_u63(cstr(d, field), &v) == -1 ||
	    v > (uint64_t)253402300799LL) {
		failf(d->f, "bad-value", "%s", field_path(field));
		return -1;
	}
	t = (time_t)v;
	if (gmtime_r(&t, &tm) == NULL ||
	    strftime(out, osz, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) {
		failf(d->f, "bad-value", "%s", field_path(field));
		return -1;
	}
	return 0;
}

/*
 * Finish the document and, if it is a complete report, append its
 * report line and then its records to r's output.
 */
int
dmarc_end(struct dmarc *d, struct results *r)
{
	struct buf	*out = &r->out;
	struct buf	 common = { 0 };
	char		 begin[32], end[32], n[24];
	const char	*p, *eol;
	int		 i, f;

	if (XML_Parse(d->xp, "", 0, 1) != XML_STATUS_OK)
		return xml_failed(d);
	if (d->f->reason != NULL)
		return -1;
	for (i = 0; paths[i].path != NULL && paths[i].field < R_IP; i++) {
		f = paths[i].field;
		if ((paths[i].flags & NEEDED) &&
		    (!d->set[f] || d->v[f].len == 0)) {
			failf(d->f, "missing-field", "%s", paths[i].path);
			return -1;
		}
	}
	if (epoch(d, F_BEGIN, begin, sizeof(begin)) == -1 ||
	    epoch(d, F_END, end, sizeof(end)) == -1)
		return -1;

	field_adds(&common, "dmarc");
	field_add(&common, d->v[F_ORG].p, d->v[F_ORG].len);
	field_add(&common, d->v[F_ID].p, d->v[F_ID].len);
	field_adds(&common, begin);
	field_adds(&common, end);
	if (!log_room(r, &common, d->nrecs, d->recs.len)) {
		failf(d->f, "too-large", "log");
		buf_free(&common);
		return -1;
	}

	buf_adds(out, "report");
	buf_add(out, common.p, common.len);
	for (i = F_EMAIL; i <= F_ASPF; i++) {
		if (i == F_ID || i == F_BEGIN || i == F_END)
			continue;
		field_add(out, d->v[i].p, d->set[i] ? d->v[i].len : 0);
	}
	snprintf(n, sizeof(n), "%zu", d->nrecs);
	field_adds(out, n);
	field_adds(out, r->verdict);
	field_adds(out, r->sdomain);
	buf_addc(out, '\n');

	for (p = d->recs.p; p != NULL && p < d->recs.p + d->recs.len;
	    p = eol + 1) {
		eol = memchr(p, '\n', d->recs.p + d->recs.len - p);
		buf_adds(out, "record");
		buf_add(out, common.p, common.len);
		buf_add(out, p + 6, eol - p - 6);
		buf_addc(out, '\n');
	}
	buf_free(&common);
	return 0;
}

void
dmarc_free(struct dmarc *d)
{
	int	i;

	XML_ParserFree(d->xp);
	for (i = 0; i < NFIELDS; i++)
		buf_free(&d->v[i]);
	buf_free(&d->text);
	buf_free(&d->dkim);
	buf_free(&d->spf);
	buf_free(&d->recs);
	free(d);
}
