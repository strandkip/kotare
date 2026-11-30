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

/*
 * vis(3) as OpenBSD's lib/libc/gen/vis.c behaves for the flags in
 * vis.h, so that regress output is the same on every system.  Never
 * used in an OpenBSD build.
 */

#include <ctype.h>

#include "vis.h"

#define isoctal(c)	((c) >= '0' && (c) <= '7')

static int
isvisible(int c, int flag)
{
	if (c == '\\')
		return 1;
	if (c >= 0 && c <= 0x7f && isgraph(c))
		return 1;
	if ((flag & VIS_SP) == 0 && c == ' ')
		return 1;
	if ((flag & VIS_TAB) == 0 && c == '\t')
		return 1;
	if ((flag & VIS_NL) == 0 && c == '\n')
		return 1;
	if ((flag & VIS_SAFE) && (c == '\b' || c == '\007' || c == '\r'))
		return 1;
	return 0;
}

char *
vis(char *dst, int c, int flag, int nextc)
{
	c &= 0xff;
	if (isvisible(c, flag)) {
		if (c == '\\' && (flag & VIS_NOSLASH) == 0)
			*dst++ = '\\';
		*dst++ = c;
		*dst = '\0';
		return dst;
	}
	if (flag & VIS_CSTYLE) {
		switch (c) {
		case '\n':
			*dst++ = '\\';
			*dst++ = 'n';
			goto done;
		case '\r':
			*dst++ = '\\';
			*dst++ = 'r';
			goto done;
		case '\b':
			*dst++ = '\\';
			*dst++ = 'b';
			goto done;
		case '\a':
			*dst++ = '\\';
			*dst++ = 'a';
			goto done;
		case '\v':
			*dst++ = '\\';
			*dst++ = 'v';
			goto done;
		case '\t':
			*dst++ = '\\';
			*dst++ = 't';
			goto done;
		case '\f':
			*dst++ = '\\';
			*dst++ = 'f';
			goto done;
		case ' ':
			*dst++ = '\\';
			*dst++ = 's';
			goto done;
		case '\0':
			*dst++ = '\\';
			*dst++ = '0';
			if (isoctal(nextc)) {
				*dst++ = '0';
				*dst++ = '0';
			}
			goto done;
		}
	}
	if ((c & 0177) == ' ' || (flag & VIS_OCTAL)) {
		*dst++ = '\\';
		*dst++ = ((unsigned char)c >> 6 & 07) + '0';
		*dst++ = ((unsigned char)c >> 3 & 07) + '0';
		*dst++ = ((unsigned char)c & 07) + '0';
		goto done;
	}
	if ((flag & VIS_NOSLASH) == 0)
		*dst++ = '\\';
	if (c & 0200) {
		c &= 0177;
		*dst++ = 'M';
	}
	if (iscntrl(c)) {
		*dst++ = '^';
		if (c == 0177)
			*dst++ = '?';
		else
			*dst++ = c + '@';
	} else {
		*dst++ = '-';
		*dst++ = c;
	}
done:
	*dst = '\0';
	return dst;
}
