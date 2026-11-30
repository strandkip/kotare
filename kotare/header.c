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

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "kotare.h"

/*
 * Find the end of the header block of an entity of n bytes.  Returns
 * the length of the block and sets *body to the offset of the body,
 * just after the empty line.  An entity that starts with an empty line
 * has no header fields; one without an empty line is all header.
 */
size_t
header_end(const char *p, size_t n, size_t *body)
{
	size_t	i = 0, eol;

	while (i < n) {
		for (eol = i; eol < n && p[eol] != '\n'; eol++)
			;
		if (eol == i || (eol == i + 1 && p[i] == '\r')) {
			*body = eol < n ? eol + 1 : n;
			return i;
		}
		i = eol < n ? eol + 1 : n;
	}
	*body = n;
	return n;
}

static int
is_wsp(int c)
{
	return c == ' ' || c == '\t';
}

/*
 * Put the body of the first header field called name into out,
 * unfolded and trimmed of surrounding white space.  Returns 1 if the
 * field is there, 0 if not.
 */
int
header_get(const char *p, size_t n, const char *name, struct buf *out)
{
	size_t	nl = strlen(name), i = 0, eol, s, e;

	out->len = 0;
	while (i < n) {
		if (i + nl < n && p[i + nl] == ':' &&
		    strncasecmp(p + i, name, nl) == 0)
			break;
		while (i < n && p[i] != '\n')
			i++;
		i++;
	}
	if (i >= n)
		return 0;
	i += nl + 1;
	for (;;) {
		for (eol = i; eol < n && p[eol] != '\n'; eol++)
			;
		e = eol;
		if (e > i && p[e - 1] == '\r')
			e--;
		buf_add(out, p + i, e - i);
		if (eol + 1 >= n || !is_wsp(p[eol + 1]))
			break;
		i = eol + 1;
	}
	for (s = 0; s < out->len && is_wsp(out->p[s]); s++)
		;
	for (e = out->len; e > s && is_wsp(out->p[e - 1]); e--)
		;
	if (s > 0)
		memmove(out->p, out->p + s, e - s);
	out->len = e - s;
	return 1;
}

/*
 * Split a header block of n bytes into its fields, in order.  Each
 * field runs from its name to the end of its last continuation line,
 * without the final line break.  Returns the number of fields; *out
 * is to be freed by the caller.
 */
size_t
header_fields(const char *p, size_t n, struct hfield **out)
{
	struct hfield	*f = NULL;
	size_t		 nf = 0, cap = 0, i = 0, start, eol, c;

	while (i < n) {
		start = i;
		for (;;) {
			for (eol = i; eol < n && p[eol] != '\n'; eol++)
				;
			i = eol < n ? eol + 1 : n;
			if (i >= n || !is_wsp(p[i]))
				break;
		}
		if (nf == cap) {
			cap = cap ? cap * 2 : 16;
			f = reallocarray(f, cap, sizeof(*f));
			if (f == NULL)
				fatal(NULL);
		}
		f[nf].p = p + start;
		f[nf].len = eol - start;
		if (f[nf].len > 0 && p[eol - 1] == '\r')
			f[nf].len--;
		for (c = 0; c < f[nf].len && f[nf].p[c] != ':'; c++)
			;
		f[nf].nlen = c < f[nf].len ? c : 0;
		while (f[nf].nlen > 0 && is_wsp(f[nf].p[f[nf].nlen - 1]))
			f[nf].nlen--;
		nf++;
	}
	*out = f;
	return nf;
}
