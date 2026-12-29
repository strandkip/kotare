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

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vis.h>

#include "kotare.h"

#define VIS_FLAGS	(VIS_CSTYLE | VIS_TAB | VIS_NL | VIS_OCTAL)

void *
xmalloc(size_t n)
{
	void	*p;

	if ((p = malloc(n)) == NULL)
		fatal(NULL);
	return p;
}

char *
xstrdup(const char *s)
{
	char	*p;

	if ((p = strdup(s)) == NULL)
		fatal(NULL);
	return p;
}

void
buf_add(struct buf *b, const void *p, size_t n)
{
	char	*np;
	size_t	 cap;

	if (n == 0)
		return;
	if (n > b->cap - b->len) {
		cap = b->cap ? b->cap : 256;
		while (n > cap - b->len) {
			if (cap > SIZE_MAX / 2)
				fatalx("buffer too large");
			cap *= 2;
		}
		if ((np = realloc(b->p, cap)) == NULL)
			fatal(NULL);
		b->p = np;
		b->cap = cap;
	}
	memcpy(b->p + b->len, p, n);
	b->len += n;
}

void
buf_addc(struct buf *b, int c)
{
	char	ch = c;

	buf_add(b, &ch, 1);
}

void
buf_adds(struct buf *b, const char *s)
{
	buf_add(b, s, strlen(s));
}

void
buf_free(struct buf *b)
{
	free(b->p);
	b->p = NULL;
	b->len = b->cap = 0;
}

/*
 * Append a tab and one field, encoded with vis(3).  An empty value is
 * written -, and a value that really is - as \055, so the two stay
 * apart.  Length caps are applied later, by the parent.
 */
void
field_add(struct buf *b, const char *s, size_t n)
{
	char	 v[5], *e;
	size_t	 i;

	buf_addc(b, '\t');
	if (n == 0) {
		buf_addc(b, '-');
		return;
	}
	if (n == 1 && s[0] == '-') {
		buf_adds(b, "\\055");
		return;
	}
	for (i = 0; i < n; i++) {
		e = vis(v, (unsigned char)s[i], VIS_FLAGS,
		    i + 1 < n ? (unsigned char)s[i + 1] : '\0');
		buf_add(b, v, e - v);
	}
}

void
field_adds(struct buf *b, const char *s)
{
	field_add(b, s, s == NULL ? 0 : strlen(s));
}

/*
 * Add a parsefail line to r.  After FAILS_MAX of them one more says that
 * the rest are left out, and the callers stop looking for reports.
 */
void
parsefail(struct results *r, const char *reason, const char *detail)
{
	if (r->nfails++ > FAILS_MAX)
		return;
	if (r->nfails > FAILS_MAX) {
		reason = "too-large";
		detail = "parse failures";
	}
	buf_adds(&r->fails, "parsefail");
	field_adds(&r->fails, reason);
	field_adds(&r->fails, detail);
	buf_addc(&r->fails, '\n');
}

/*
 * Whether a report with n lines, len bytes in all without the fields in
 * common that go in each, fits in what is left of limit log; if so, it
 * is taken.  Each line gets some 60 bytes more from the parent, and none
 * is longer than LINE_MAX_K.
 */
int
log_room(struct results *r, const struct buf *common, size_t n, size_t len)
{
	unsigned long long	 want;

	want = len + (unsigned long long)(n + 1) * (common->len + 64);
	if (want > (unsigned long long)(n + 1) * LINE_MAX_K)
		want = (unsigned long long)(n + 1) * LINE_MAX_K;
	if (r->logged > conf.limit_log || want > conf.limit_log - r->logged)
		return 0;
	r->logged += want;
	return 1;
}

void
failf(struct fail *f, const char *reason, const char *fmt, ...)
{
	va_list	ap;

	if (f->reason != NULL)
		return;
	f->reason = reason;
	va_start(ap, fmt);
	vsnprintf(f->detail, sizeof(f->detail), fmt, ap);
	va_end(ap);
}
