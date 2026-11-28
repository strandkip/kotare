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
 */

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
