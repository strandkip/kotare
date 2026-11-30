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

#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <zlib.h>

#include "kotare.h"

#define CHUNK	65536

/*
 * A sink takes the decompressed bytes of one candidate report, works
 * out from the first of them what kind of report it is, and streams
 * the rest into the matching parser, so that memory grows with the
 * records and not with the size of the report.
 */
struct sink {
	struct results	*r;
	struct dmarc	*x;
	struct tlsrpt	*t;
	struct fail	 f;
	size_t		 total;
	int		 required;	/* must be a report */
	int		 bom;		/* bytes of a UTF-8 BOM seen */
	enum {
		SNIFF,
		DMARC,
		TLSRPT,
		IGNORED,
		FAILED
	} state;
};

static void
sink_open(struct sink *s, struct results *r, int required)
{
	memset(s, 0, sizeof(*s));
	s->r = r;
	s->required = required;
	s->state = SNIFF;
}

static void
sink_failf(struct sink *s, const char *reason, const char *detail)
{
	failf(&s->f, reason, "%s", detail);
	s->state = FAILED;
}

/* Returns -1 once nothing more is wanted. */
static int
sink_write(struct sink *s, const unsigned char *p, size_t n)
{
	static const unsigned char	bom[] = { 0xef, 0xbb, 0xbf };

	if (s->state == FAILED || s->state == IGNORED)
		return -1;
	if (n > conf.limit_part - s->total) {
		sink_failf(s, "too-large", "part");
		return -1;
	}
	s->total += n;
	while (s->state == SNIFF && n > 0) {
		if (s->bom < 3 && s->total - n == (size_t)s->bom &&
		    *p == bom[s->bom]) {
			s->bom++;
		} else if (*p == ' ' || *p == '\t' || *p == '\r' ||
		    *p == '\n') {
			s->bom = 3;
		} else if (*p == '<') {
			s->x = dmarc_new(&s->f);
			s->state = DMARC;
			break;
		} else if (*p == '{') {
			s->t = tlsrpt_new(&s->f);
			s->state = TLSRPT;
			break;
		} else {
			if (s->required)
				sink_failf(s, "unknown-format",
				    "not xml or json");
			else
				s->state = IGNORED;
			return -1;
		}
		p++;
		n--;
	}
	if (s->state == DMARC && n > 0 &&
	    dmarc_feed(s->x, (const char *)p, n) == -1) {
		s->state = FAILED;
		return -1;
	}
	if (s->state == TLSRPT && n > 0 &&
	    tlsrpt_feed(s->t, (const char *)p, n) == -1) {
		s->state = FAILED;
		return -1;
	}
	return 0;
}

static void
sink_close(struct sink *s)
{
	struct buf	*b = &s->r->fails;

	if (s->state == SNIFF && s->required)
		sink_failf(s, "unknown-format", "empty");
	if (s->state == DMARC && s->f.reason == NULL &&
	    dmarc_end(s->x, s->r) == -1)
		s->state = FAILED;
	if (s->state == TLSRPT && s->f.reason == NULL &&
	    tlsrpt_end(s->t, s->r) == -1)
		s->state = FAILED;
	if (s->x != NULL)
		dmarc_free(s->x);
	if (s->t != NULL)
		tlsrpt_free(s->t);
	if (s->f.reason != NULL) {
		buf_adds(b, "parsefail");
		field_adds(b, s->f.reason);
		field_adds(b, s->f.detail);
		buf_addc(b, '\n');
	}
}

static void
gunzip(const unsigned char *p, size_t n, struct sink *s)
{
	unsigned char	 out[CHUNK];
	z_stream	 z;
	size_t		 got;
	int		 ret;

	memset(&z, 0, sizeof(z));
	if (inflateInit2(&z, 15 + 16) != Z_OK)
		fatalx("inflateInit2 failed");
	z.next_in = (unsigned char *)p;
	z.avail_in = n;
	for (;;) {
		z.next_out = out;
		z.avail_out = sizeof(out);
		ret = inflate(&z, Z_NO_FLUSH);
		got = sizeof(out) - z.avail_out;
		if (got > 0 && sink_write(s, out, got) == -1)
			break;
		if (ret == Z_STREAM_END) {
			/* RFC 1952 allows several members in a row. */
			if (z.avail_in >= 2 && z.next_in[0] == 0x1f &&
			    z.next_in[1] == 0x8b) {
				inflateReset(&z);
				continue;
			}
			break;
		}
		if (ret == Z_OK)
			continue;
		if (ret == Z_MEM_ERROR)
			fatalx("inflate: out of memory");
		sink_failf(s, "bad-gzip", ret == Z_BUF_ERROR ? "truncated" :
		    z.msg != NULL ? z.msg : "corrupt");
		break;
	}
	inflateEnd(&z);
}

static uint32_t
le16(const unsigned char *p)
{
	return p[0] | p[1] << 8;
}

static uint32_t
le32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	    (uint32_t)p[3] << 24;
}

static int
has_zip64(const unsigned char *x, size_t n)
{
	size_t	i;

	for (i = 0; i + 4 <= n; i += 4 + le16(x + i + 2))
		if (le16(x + i) == 0x0001)
			return 1;
	return 0;
}

static int
named_report(const unsigned char *name, size_t n)
{
	return (n > 4 && strncasecmp((const char *)name + n - 4, ".xml",
	    4) == 0) || (n > 5 && strncasecmp((const char *)name + n - 5,
	    ".json", 5) == 0);
}

/* Inflate or copy one member into s, checking its size and CRC. */
static void
member(const unsigned char *d, uint32_t csize, uint32_t usize, int method,
    uint32_t crc, struct sink *s)
{
	unsigned char	 out[CHUNK];
	z_stream	 z;
	uLong		 c = crc32(0, NULL, 0);
	size_t		 got, total = 0;
	int		 ret;

	if (method == 0) {
		c = crc32(c, d, csize);
		total = csize;
		if (sink_write(s, d, csize) == -1)
			return;
	} else {
		memset(&z, 0, sizeof(z));
		if (inflateInit2(&z, -15) != Z_OK)
			fatalx("inflateInit2 failed");
		z.next_in = (unsigned char *)d;
		z.avail_in = csize;
		for (;;) {
			z.next_out = out;
			z.avail_out = sizeof(out);
			ret = inflate(&z, Z_NO_FLUSH);
			got = sizeof(out) - z.avail_out;
			c = crc32(c, out, got);
			total += got;
			if (got > 0 && sink_write(s, out, got) == -1) {
				inflateEnd(&z);
				return;
			}
			if (ret == Z_STREAM_END)
				break;
			if (ret == Z_OK)
				continue;
			if (ret == Z_MEM_ERROR)
				fatalx("inflate: out of memory");
			sink_failf(s, "bad-zip", ret == Z_BUF_ERROR ?
			    "truncated" : z.msg != NULL ? z.msg : "corrupt");
			inflateEnd(&z);
			return;
		}
		inflateEnd(&z);
	}
	if (total != usize || c != crc)
		sink_failf(s, "bad-zip", "size or CRC mismatch");
}

/*
 * Read a zip archive through its central directory, which has the
 * sizes even for members written with a data descriptor.  Each member
 * named *.xml or *.json, or that turns out to start like a report, is
 * a report of its own.
 */
static void
unzip(const unsigned char *p, size_t n, struct results *r)
{
	struct sink	 s;
	struct fail	 f = { 0 };
	const unsigned char *e = NULL, *c, *l;
	size_t		 i, lo, off, cdoff, cdend, data, found = 0;
	uint32_t	 entries, flags, method, crc, csize, usize, loff, k;
	uint32_t	 nl, xl, cl;

	if (n >= 22) {
		lo = n - 22 > 65535 ? n - 22 - 65535 : 0;
		for (i = n - 22;; i--) {
			if (le32(p + i) == 0x06054b50) {
				e = p + i;
				break;
			}
			if (i == lo)
				break;
		}
	}
	if (e == NULL) {
		failf(&f, "bad-zip", "no central directory");
		goto out;
	}
	entries = le16(e + 10);
	cdoff = le32(e + 16);
	cdend = cdoff + le32(e + 12);
	if (entries == 0xffff || le32(e + 16) == 0xffffffff ||
	    (e - p >= 20 && le32(e - 20) == 0x07064b50)) {
		failf(&f, "bad-zip", "zip64");
		goto out;
	}
	if (cdend > (size_t)(e - p) || cdoff > cdend) {
		failf(&f, "bad-zip", "central directory out of bounds");
		goto out;
	}
	off = cdoff;
	for (k = 0; k < entries; k++) {
		c = p + off;
		if (off + 46 > cdend || le32(c) != 0x02014b50) {
			failf(&f, "bad-zip", "bad central directory entry");
			goto out;
		}
		flags = le16(c + 8);
		method = le16(c + 10);
		crc = le32(c + 16);
		csize = le32(c + 20);
		usize = le32(c + 24);
		nl = le16(c + 28);
		xl = le16(c + 30);
		cl = le16(c + 32);
		loff = le32(c + 42);
		if (off + 46 + nl + xl + cl > cdend) {
			failf(&f, "bad-zip", "bad central directory entry");
			goto out;
		}
		off += 46 + nl + xl + cl;
		if (nl > 0 && c[46 + nl - 1] == '/')
			continue;
		if (csize == 0xffffffff || usize == 0xffffffff ||
		    loff == 0xffffffff || has_zip64(c + 46 + nl, xl)) {
			failf(&f, "bad-zip", "zip64");
			goto out;
		}
		if (flags & 1) {
			failf(&f, "bad-zip", "encrypted");
			goto out;
		}
		if (method != 0 && method != 8) {
			failf(&f, "bad-zip", "method %u", method);
			goto out;
		}
		l = p + loff;
		if ((size_t)loff + 30 > n || le32(l) != 0x04034b50) {
			failf(&f, "bad-zip", "bad local header");
			goto out;
		}
		if (le32(l + 18) == 0xffffffff || le32(l + 22) == 0xffffffff ||
		    ((size_t)loff + 30 + le16(l + 26) + le16(l + 28) <= n &&
		    has_zip64(l + 30 + le16(l + 26), le16(l + 28)))) {
			failf(&f, "bad-zip", "zip64");
			goto out;
		}
		if (le16(l + 6) & 1) {
			failf(&f, "bad-zip", "encrypted");
			goto out;
		}
		data = (size_t)loff + 30 + le16(l + 26) + le16(l + 28);
		if (data > n || csize > n - data) {
			failf(&f, "bad-zip", "member out of bounds");
			goto out;
		}
		sink_open(&s, r, named_report(c + 46, nl));
		member(p + data, csize, usize, method, crc, &s);
		sink_close(&s);
		if (s.state == DMARC || s.state == TLSRPT ||
		    s.state == FAILED)
			found++;
	}
	if (found == 0)
		failf(&f, "unknown-format", "no report in zip");
out:
	if (f.reason != NULL) {
		buf_adds(&r->fails, "parsefail");
		field_adds(&r->fails, f.reason);
		field_adds(&r->fails, f.detail);
		buf_addc(&r->fails, '\n');
	}
}

/* Unpack one report-like MIME part, already decoded. */
void
unpack(const unsigned char *p, size_t n, struct results *r)
{
	struct sink	s;

	if (n >= 4 && memcmp(p, "PK\003\004", 4) == 0) {
		unzip(p, n, r);
		return;
	}
	sink_open(&s, r, 1);
	if (n >= 2 && p[0] == 0x1f && p[1] == 0x8b)
		gunzip(p, n, &s);
	else
		sink_write(&s, p, n);
	sink_close(&s);
}
