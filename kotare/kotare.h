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

#include <stddef.h>
#include <time.h>

/* Default limits, which kotare.conf(5) can change. */
#define LIMIT_MESSAGE	(16UL * 1024 * 1024)
#define LIMIT_PART	(64UL * 1024 * 1024)
#define LIMIT_LOG	(8UL * 1024 * 1024)
#define LIMIT_MAX	(1024UL * 1024 * 1024)

#define CONF_FILE	"/etc/kotare.conf"
#define LOG_FILE	"/var/log/kotare"
#define SENDMAIL	"/usr/sbin/sendmail"

#define SENDMAIL_TIMEOUT 120	/* seconds for sendmail to take a mail */
#define PING_TIMEOUT	30	/* seconds for the ping command */

#define FIELD_MAX	1024	/* bytes in one encoded field */
#define LINE_MAX_K	4096	/* bytes in one line, newline included */
#define VALUE_MAX	4096	/* raw bytes kept of one XML value */
#define MIME_DEPTH	8
#define FAILS_MAX	50	/* parsefail lines from one message */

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
	int		 nfails;	/* parse failures, logged or not */
	size_t		 logged;	/* log bytes taken by out, at most */
	int		 reports;	/* report-like parts seen */
	const char	*verdict;	/* DKIM verdict of the message */
	char		 sdomain[256];	/* its signing domain or "" */
};

#define DKIM_MAX	4	/* signatures checked per message */
#define NAME_MAX_K	256	/* bytes in a key name, NUL included */

/* A DKIM key record, or why there is none. */
struct key {
	char		 name[NAME_MAX_K];
	enum {
		KEY_OK,
		KEY_TEMP,	/* lookup failed for now: temperror */
		KEY_PERM	/* no such record: permerror */
	}		 status;
	char		*data;	/* the TXT record's strings, joined */
};

struct keys {
	struct key	 k[DKIM_MAX];
	int		 n;
};

/* A source entry: an address prefix that the operator's mail uses. */
struct source {
	int		 af;
	unsigned char	 addr[16];
	int		 plen;
};

/* A dkim entry: a signing domain and selector of the operator's. */
struct dkimsel {
	char		*domain;
	char		*selector;
};

/* Alert rules, as bits of conf.noalert. */
#define RULE_OWN_FAIL	0x01
#define RULE_OWN_DKIM	0x02
#define RULE_OWN_SPF	0x04
#define RULE_TLS_FAIL	0x08
#define RULE_PARSEFAIL	0x10

struct conf {
	char		**domains;
	size_t		  ndomains;
	struct source	 *sources;
	size_t		  nsources;
	struct dkimsel	 *dkims;
	size_t		  ndkims;
	char		 *logfile;	/* NULL in syslog mode */
	char		 *facility;
	char		 *tag;
	char		 *alert_to;
	int		  alert_unverified;
	unsigned int	  noalert;
	char		 *forward_to;	/* NULL: the alert to address */
	int		  noforward;
	char		 *quarantine;
	char		 *ping;
	size_t		  limit_message;
	size_t		  limit_part;
	size_t		  limit_log;
};

extern struct conf	 conf;

/* alert.c */
int	 alert_check(const struct buf *, const char *, struct buf *,
	    struct buf *, struct buf *);

/* deliver.c */
void	 deliver_open(void);
void	 deliver_log(const struct buf *);
char	*deliver_quarantine(const char *, const char *, const char *,
	    size_t);
int	 deliver_mail(const char *, const char *, size_t);
void	 deliver_ping(void);
const char *deliver_ping_path(void);
const char *deliver_sendmail_path(void);

/* kotare.c */
#ifdef KOTARE_REGRESS
int	 regress_fault(const char *);
#endif

/* log.c */
void	 log_init(int);
void	 log_plain(const char *);
void	 log_warn(const char *, ...)
	    __attribute__((__format__ (printf, 1, 2)));
void	 log_warnx(const char *, ...)
	    __attribute__((__format__ (printf, 1, 2)));
void	 fatal(const char *, ...)
	    __attribute__((__format__ (printf, 1, 2), __noreturn__));
void	 fatalx(const char *, ...)
	    __attribute__((__format__ (printf, 1, 2), __noreturn__));

/* parse.y */
int	 conf_read(const char *);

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
void	 parsefail(struct results *, const char *, const char *);
int	 log_room(struct results *, const struct buf *, size_t, size_t);

/* One header field: name and body, continuation lines included. */
struct hfield {
	const char	*p;
	size_t		 len;		/* less the last newline */
	size_t		 nlen;		/* name length, 0 if none */
};

/* header.c */
int	 header_get(const char *, size_t, const char *, struct buf *);
size_t	 header_end(const char *, size_t, size_t *);
size_t	 header_fields(const char *, size_t, struct hfield **);

/* mime.c */
void	 mime_parse(const char *, size_t, struct results *);

/* unpack.c */
void	 unpack(const unsigned char *, size_t, struct results *);

/* dkim.c */
void	 dkim_keynames(const char *, size_t, struct buf *);
void	 dkim_verify(const char *, size_t, const struct keys *, time_t,
	    struct results *);

/* keys.c: key records from a -k file, or from DNS */
int	 keyfile_read(const char *);
void	 key_fetch(struct key *);

/* dns.c */
int	 dns_txt(const char *, struct buf *);

/* dmarc.c */
struct dmarc;
struct dmarc	*dmarc_new(struct fail *);
int		 dmarc_feed(struct dmarc *, const char *, size_t);
int		 dmarc_end(struct dmarc *, struct results *);
void		 dmarc_free(struct dmarc *);

/* tlsrpt.c */
struct tlsrpt;
struct tlsrpt	*tlsrpt_new(struct fail *);
int		 tlsrpt_feed(struct tlsrpt *, const char *, size_t);
int		 tlsrpt_end(struct tlsrpt *, struct results *);
void		 tlsrpt_free(struct tlsrpt *);
