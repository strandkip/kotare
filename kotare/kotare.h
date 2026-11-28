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

#include <stddef.h>

/* Default limits; kotare.conf(5) will be able to change them. */
#define LIMIT_MESSAGE	(16UL * 1024 * 1024)
#define LIMIT_PART	(64UL * 1024 * 1024)

#define FIELD_MAX	1024	/* bytes in one encoded field */
#define LINE_MAX_K	4096	/* bytes in one line, newline included */
#define VALUE_MAX	4096	/* raw bytes kept of one XML value */
#define MIME_DEPTH	8

struct buf {
	char	*p;
	size_t	 len;
	size_t	 cap;
};

/* What went wrong with one report part: a parsefail reason and detail. */
struct fail {
	const char	*reason;
	char		 detail[256];
};

/*
 * The parser child's results.  Each line of out is a line type
 * followed by the fields from 5 onwards, every one already encoded;
 * the parent adds fields 1 to 4 and anything only it knows.
 */
struct results {
	struct buf	 out;		/* report and record lines */
	struct buf	 fails;		/* parsefail lines */
	int		 reports;	/* report-like parts seen */
};

/* buf.c */
void	 buf_add(struct buf *, const void *, size_t);
void	 buf_addc(struct buf *, int);
void	 buf_adds(struct buf *, const char *);
void	 buf_free(struct buf *);
void	 field_add(struct buf *, const char *, size_t);
void	 field_adds(struct buf *, const char *);
void	*xmalloc(size_t);
char	*xstrdup(const char *);
void	 failf(struct fail *, const char *, const char *, ...)
	    __attribute__((__format__ (printf, 3, 4)));

/* header.c */
int	 header_get(const char *, size_t, const char *, struct buf *);
size_t	 header_end(const char *, size_t, size_t *);

/* mime.c */
void	 mime_parse(const char *, size_t, struct results *);

/* unpack.c */
void	 unpack(const unsigned char *, size_t, struct results *);

/* dmarc.c */
struct dmarc;
struct dmarc	*dmarc_new(struct fail *);
int		 dmarc_feed(struct dmarc *, const char *, size_t);
int		 dmarc_end(struct dmarc *, struct buf *);
void		 dmarc_free(struct dmarc *);
