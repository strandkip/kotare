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

#include <ctype.h>
#include <string.h>
#include <strings.h>

#include "kotare.h"

struct ctype {
	char	type[64];	/* type/subtype, lowercased */
	char	boundary[256];
	char	name[256];	/* file name from either field */
};

static const char *report_types[] = {
	"application/gzip",
	"application/x-gzip",
	"application/zip",
	"application/x-zip-compressed",
	"text/xml",
	"application/xml",
	"application/tlsrpt+json",
	"application/tlsrpt+gzip",
	NULL
};

static const char *report_names[] = {
	".xml", ".gz", ".zip", ".json", NULL
};

static void
copy_lower(char *dst, size_t dsz, const char *s, size_t n)
{
	size_t	i;

	if (n >= dsz)
		n = dsz - 1;
	for (i = 0; i < n; i++)
		dst[i] = tolower((unsigned char)s[i]);
	dst[n] = '\0';
}

/*
 * Find parameter attr in a Content-Type or Content-Disposition body
 * and copy its value, unquoted, into dst.  RFC 2231 continuations and
 * comments are not understood; no report seen uses them.
 */
static void
param_get(const struct buf *v, const char *attr, char *dst, size_t dsz)
{
	const char	*p = v->p, *end = v->p + v->len, *a;
	size_t		 al = strlen(attr), n, len;
	int		 match;

	dst[0] = '\0';
	while (p < end && *p != ';')
		p++;
	while (p < end) {
		for (p++; p < end && isspace((unsigned char)*p); p++)
			;
		for (a = p; p < end && *p != '=' && *p != ';' &&
		    !isspace((unsigned char)*p); p++)
			;
		n = p - a;
		while (p < end && isspace((unsigned char)*p))
			p++;
		if (p >= end || *p != '=') {
			while (p < end && *p != ';')
				p++;
			continue;
		}
		for (p++; p < end && isspace((unsigned char)*p); p++)
			;
		match = n == al && strncasecmp(a, attr, al) == 0;
		len = 0;
		if (p < end && *p == '"') {
			for (p++; p < end && *p != '"'; p++) {
				if (*p == '\\' && p + 1 < end)
					p++;
				if (match && len + 1 < dsz)
					dst[len++] = *p;
			}
			if (p < end)
				p++;
		} else {
			for (; p < end && *p != ';' &&
			    !isspace((unsigned char)*p); p++)
				if (match && len + 1 < dsz)
					dst[len++] = *p;
		}
		if (match) {
			dst[len] = '\0';
			return;
		}
		while (p < end && *p != ';')
			p++;
	}
}

static void
ctype_get(const char *h, size_t hl, struct ctype *ct)
{
	struct buf	 v = { 0 };
	size_t		 n;

	memset(ct, 0, sizeof(*ct));
	if (header_get(h, hl, "Content-Type", &v)) {
		for (n = 0; n < v.len && v.p[n] != ';' &&
		    !isspace((unsigned char)v.p[n]); n++)
			;
		copy_lower(ct->type, sizeof(ct->type), v.p, n);
		param_get(&v, "boundary", ct->boundary, sizeof(ct->boundary));
		param_get(&v, "name", ct->name, sizeof(ct->name));
	}
	if (ct->type[0] == '\0')
		strlcpy(ct->type, "text/plain", sizeof(ct->type));
	if (header_get(h, hl, "Content-Disposition", &v)) {
		char	fn[256];

		param_get(&v, "filename", fn, sizeof(fn));
		if (fn[0] != '\0')
			strlcpy(ct->name, fn, sizeof(ct->name));
	}
	buf_free(&v);
}

static int
b64val(int c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

/* Decode base64, skipping anything outside the alphabet. */
static void
decode_b64(const char *p, size_t n, struct buf *out)
{
	unsigned int	acc = 0;
	size_t		i;
	int		bits = 0, v;

	for (i = 0; i < n && p[i] != '='; i++) {
		if ((v = b64val((unsigned char)p[i])) == -1)
			continue;
		acc = (acc << 6) | v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			buf_addc(out, (acc >> bits) & 0xff);
		}
	}
}

static int
hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c = tolower(c);
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

/* Decode quoted-printable; a stray = passes through as it is. */
static void
decode_qp(const char *p, size_t n, struct buf *out)
{
	size_t	i;
	int	hi, lo;

	for (i = 0; i < n; i++) {
		if (p[i] != '=') {
			buf_addc(out, p[i]);
			continue;
		}
		if (i + 1 < n && p[i + 1] == '\n') {
			i++;
			continue;
		}
		if (i + 2 < n && p[i + 1] == '\r' && p[i + 2] == '\n') {
			i += 2;
			continue;
		}
		if (i + 2 < n && (hi = hexval((unsigned char)p[i + 1])) != -1 &&
		    (lo = hexval((unsigned char)p[i + 2])) != -1) {
			buf_addc(out, hi << 4 | lo);
			i += 2;
			continue;
		}
		buf_addc(out, '=');
	}
}

static int
report_like(const struct ctype *ct, const struct buf *d)
{
	const unsigned char	*u = (const unsigned char *)d->p;
	size_t			 i, nl, sl;

	if (d->len >= 2 && u[0] == 0x1f && u[1] == 0x8b)
		return 1;
	if (d->len >= 4 && memcmp(u, "PK\003\004", 4) == 0)
		return 1;
	for (i = 0; report_types[i] != NULL; i++)
		if (strcmp(ct->type, report_types[i]) == 0)
			return 1;
	nl = strlen(ct->name);
	for (i = 0; report_names[i] != NULL; i++) {
		sl = strlen(report_names[i]);
		if (nl > sl &&
		    strcasecmp(ct->name + nl - sl, report_names[i]) == 0)
			return 1;
	}
	return 0;
}

static int
leaf(const char *h, size_t hl, const char *body, size_t bl,
    const struct ctype *ct, struct results *r, struct fail *f)
{
	struct buf	 v = { 0 }, d = { 0 };
	char		 cte[32] = "7bit";

	if (header_get(h, hl, "Content-Transfer-Encoding", &v))
		copy_lower(cte, sizeof(cte), v.p, v.len);
	buf_free(&v);
	if (strcmp(cte, "base64") == 0)
		decode_b64(body, bl, &d);
	else if (strcmp(cte, "quoted-printable") == 0)
		decode_qp(body, bl, &d);
	else if (strcmp(cte, "7bit") == 0 || strcmp(cte, "8bit") == 0 ||
	    strcmp(cte, "binary") == 0)
		buf_add(&d, body, bl);
	else {
		failf(f, "bad-mime", "encoding %s", cte);
		return -1;
	}
	if (report_like(ct, &d)) {
		r->reports++;
		unpack((const unsigned char *)d.p, d.len, r);
	}
	buf_free(&d);
	return 0;
}

static int	walk(const char *, size_t, int, struct results *,
	    struct fail *);

static int
multipart(const char *p, size_t n, const char *bd, int depth,
    struct results *r, struct fail *f)
{
	size_t	bl = strlen(bd), i = 0, start = 0, end, eol;
	int	open = 0, close;

	while (i < n) {
		for (eol = i; eol < n && p[eol] != '\n'; eol++)
			;
		if (eol - i >= bl + 2 && p[i] == '-' && p[i + 1] == '-' &&
		    memcmp(p + i + 2, bd, bl) == 0) {
			close = eol - i >= bl + 4 && p[i + bl + 2] == '-' &&
			    p[i + bl + 3] == '-';
			if (open) {
				end = i;
				if (end > start && p[end - 1] == '\n')
					end--;
				if (end > start && p[end - 1] == '\r')
					end--;
				if (walk(p + start, end - start, depth + 1,
				    r, f) == -1)
					return -1;
			}
			if (close)
				return 0;
			open = 1;
			start = eol < n ? eol + 1 : n;
		}
		i = eol < n ? eol + 1 : n;
	}
	/* No closing delimiter: the last part runs to the end. */
	if (open && start < n)
		return walk(p + start, n - start, depth + 1, r, f);
	return 0;
}

static int
walk(const char *p, size_t n, int depth, struct results *r, struct fail *f)
{
	struct ctype	ct;
	size_t		hl, body;

	hl = header_end(p, n, &body);
	ctype_get(p, hl, &ct);
	if (strncmp(ct.type, "multipart/", 10) == 0) {
		if (depth >= MIME_DEPTH) {
			failf(f, "bad-mime", "nesting deeper than %d",
			    MIME_DEPTH);
			return -1;
		}
		if (ct.boundary[0] == '\0') {
			failf(f, "bad-mime", "no boundary");
			return -1;
		}
		return multipart(p + body, n - body, ct.boundary, depth, r, f);
	}
	return leaf(p, hl, p + body, n - body, &ct, r, f);
}

/*
 * Walk a whole message, unpacking every report-like part into r.
 * MIME errors stop the walk with one parsefail line; reports already
 * found are kept.
 */
void
mime_parse(const char *p, size_t n, struct results *r)
{
	struct fail	f = { 0 };

	if (walk(p, n, 0, r, &f) == -1) {
		buf_adds(&r->fails, "parsefail");
		field_adds(&r->fails, f.reason);
		field_adds(&r->fails, f.detail);
		buf_addc(&r->fails, '\n');
		return;
	}
	if (r->reports == 0) {
		buf_adds(&r->fails, "parsefail");
		field_adds(&r->fails, "no-report");
		field_adds(&r->fails, NULL);
		buf_addc(&r->fails, '\n');
	}
}
