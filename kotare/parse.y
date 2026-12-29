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

%{
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "kotare.h"

struct conf	 conf;

static FILE		*fp;
static const char	*path;
static int		 lineno = 1;	/* line the lexer is on */
static int		 stmtline = 1;	/* line of the current statement */
static int		 errors;
static int		 lexerr;	/* line of a lexer error, or 0 */
static int		 midline;	/* tokens since the last '\n' */
static char		*first;		/* a line's first word, if a STRING */
static unsigned int	 seen;		/* settings given so far */

#define SEEN_LOG	0x01
#define SEEN_ALERT_TO	0x02
#define SEEN_FORWARD	0x04
#define SEEN_QUARANTINE	0x08
#define SEEN_PING	0x10
#define SEEN_LIMIT_MSG	0x20
#define SEEN_LIMIT_PART	0x40
#define SEEN_LIMIT_LOG	0x80

int	 yylex(void);
int	 yyparse(void);
void	 yyerror(const char *, ...)
	    __attribute__((__format__ (printf, 1, 2)));
static void	 once(unsigned int, const char *);
static void	 add_domain(char *);
static void	 add_source(char *);
static void	 add_dkim(char *, char *);
static void	 set_limit(size_t *, char *);
static void	 no_alert(char *);
static char	*address(char *);
static char	*abspath(char *);
%}

%union {
	char	*string;
}

%token	ALERT DKIM DOMAIN FACILITY FILE_ FORWARD LIMIT LOG MESSAGE NO PART
%token	PING QUARANTINE SELECTOR SOURCE SYSLOG TAG TO UNVERIFIED
%token	ERROR
%token	<string> STRING

%%

grammar		: /* empty */
		| grammar '\n'
		| grammar statement '\n'
		| grammar error '\n'		{ yyerrok; }
		;

statement	: DOMAIN STRING			{ add_domain($2); }
		| SOURCE STRING			{ add_source($2); }
		| DKIM STRING SELECTOR STRING	{ add_dkim($2, $4); }
		| LOG FILE_ STRING {
			once(SEEN_LOG, "log");
			free(conf.logfile);
			conf.logfile = abspath($3);
		}
		| LOG SYSLOG {
			once(SEEN_LOG, "log");
			free(conf.logfile);
			conf.logfile = NULL;
		} syslogopts
		| ALERT TO STRING {
			once(SEEN_ALERT_TO, "alert to");
			free(conf.alert_to);
			conf.alert_to = address($3);
		}
		| ALERT UNVERIFIED		{ conf.alert_unverified = 1; }
		| NO ALERT STRING		{ no_alert($3); }
		| FORWARD TO STRING {
			once(SEEN_FORWARD, "forward");
			conf.forward_to = address($3);
		}
		| NO FORWARD {
			once(SEEN_FORWARD, "forward");
			conf.noforward = 1;
		}
		| QUARANTINE STRING {
			struct stat	st;

			once(SEEN_QUARANTINE, "quarantine");
			conf.quarantine = abspath($2);
			if (conf.quarantine != NULL &&
			    (stat(conf.quarantine, &st) == -1 ||
			    !S_ISDIR(st.st_mode)))
				yyerror("quarantine directory %s does not "
				    "exist", conf.quarantine);
		}
		| PING STRING {
			struct stat	 st;
			char		*first;
			size_t		 n;

			once(SEEN_PING, "ping");
			conf.ping = $2;
			n = strcspn($2, " \t");
			first = strndup($2, n);
			if (first == NULL)
				fatal(NULL);
			if (first[0] != '/')
				yyerror("ping: %s is not an absolute path",
				    first);
			else if (stat(first, &st) == -1 ||
			    !S_ISREG(st.st_mode) || access(first, X_OK) == -1)
				yyerror("ping: %s is not an executable file",
				    first);
			free(first);
		}
		| LIMIT MESSAGE STRING {
			once(SEEN_LIMIT_MSG, "limit message");
			set_limit(&conf.limit_message, $3);
		}
		| LIMIT PART STRING {
			once(SEEN_LIMIT_PART, "limit part");
			set_limit(&conf.limit_part, $3);
		}
		| LIMIT LOG STRING {
			once(SEEN_LIMIT_LOG, "limit log");
			set_limit(&conf.limit_log, $3);
		}
		;

syslogopts	: /* empty */
		| syslogopts FACILITY STRING {
			static const char *ok[] = { "daemon", "local0",
			    "local1", "local2", "local3", "local4", "local5",
			    "local6", "local7", "mail", "user", NULL };
			int	i;

			for (i = 0; ok[i] != NULL; i++)
				if (strcmp($3, ok[i]) == 0)
					break;
			if (ok[i] == NULL)
				yyerror("unknown facility %s", $3);
			free(conf.facility);
			conf.facility = $3;
		}
		| syslogopts TAG STRING {
			if ($3[0] == '\0')
				yyerror("empty tag");
			free(conf.tag);
			conf.tag = $3;
		}
		;

%%

static const struct {
	const char	*word;
	int		 token;
} keywords[] = {
	{ "alert",	ALERT },
	{ "dkim",	DKIM },
	{ "domain",	DOMAIN },
	{ "facility",	FACILITY },
	{ "file",	FILE_ },
	{ "forward",	FORWARD },
	{ "limit",	LIMIT },
	{ "log",	LOG },
	{ "message",	MESSAGE },
	{ "no",		NO },
	{ "part",	PART },
	{ "ping",	PING },
	{ "quarantine",	QUARANTINE },
	{ "selector",	SELECTOR },
	{ "source",	SOURCE },
	{ "syslog",	SYSLOG },
	{ "tag",	TAG },
	{ "to",		TO },
	{ "unverified",	UNVERIFIED },
	{ NULL,		0 }
};

void
yyerror(const char *fmt, ...)
{
	va_list	ap;
	char	msg[1024];
	int	n;

	if (strcmp(fmt, "syntax error") == 0) {
		/* The lexer has already said what is wrong. */
		if (lexerr == stmtline)
			return;
		if (midline == 1 && yychar == STRING) {
			yyerror("unknown keyword %s", first);
			return;
		}
	}
	errors++;
	n = snprintf(msg, sizeof(msg), "%s:%d: ", path, stmtline);
	if (n < 0 || (size_t)n >= sizeof(msg))
		n = 0;
	va_start(ap, fmt);
	vsnprintf(msg + n, sizeof(msg) - n, fmt, ap);
	va_end(ap);
	log_plain(msg);
}

/*
 * Words are bare or double-quoted; a quoted word is never a keyword.
 * # starts a comment, and each line ends in a '\n' token.
 */
int
yylex(void)
{
	struct buf	 w = { 0 };
	int		 c, i, quoted = 0;

	do {
		c = getc(fp);
	} while (c == ' ' || c == '\t' || c == '\r');
	if (c == '#')
		while ((c = getc(fp)) != '\n' && c != EOF)
			;
	if (c == EOF) {
		/* A last line with no line break still ends a statement. */
		if (midline) {
			midline = 0;
			return '\n';
		}
		return 0;
	}
	if (c == '\n') {
		lineno++;
		midline = 0;
		return '\n';
	}
	stmtline = lineno;
	midline++;
	if (c == '"') {
		quoted = 1;
		while ((c = getc(fp)) != '"') {
			if (c == '\\')
				c = getc(fp);
			if (c == '\n' || c == EOF) {
				yyerror("unterminated quoted word");
				lexerr = stmtline;
				buf_free(&w);
				if (c == '\n')
					ungetc(c, fp);
				return ERROR;
			}
			buf_addc(&w, c);
		}
	} else {
		do {
			buf_addc(&w, c);
			c = getc(fp);
		} while (c != EOF && c != ' ' && c != '\t' && c != '\r' &&
		    c != '\n' && c != '#' && c != '"');
		ungetc(c, fp);
	}
	buf_addc(&w, '\0');
	if (!quoted)
		for (i = 0; keywords[i].word != NULL; i++)
			if (strcmp(w.p, keywords[i].word) == 0) {
				buf_free(&w);
				return keywords[i].token;
			}
	yylval.string = w.p;
	if (midline == 1)
		first = w.p;
	return STRING;
}

static void
once(unsigned int bit, const char *what)
{
	if (seen & bit)
		yyerror("%s given more than once", what);
	seen |= bit;
}

/* A host name: lowercased in place; NULL after an error. */
static char *
hostname(char *s, const char *what)
{
	size_t	i, label = 0, n = strlen(s);

	for (i = 0; i < n; i++)
		s[i] = tolower((unsigned char)s[i]);
	if (n > 0 && s[n - 1] == '.')
		s[--n] = '\0';
	if (n == 0) {
		yyerror("%s: empty host name", what);
		free(s);
		return NULL;
	}
	if (n > 253)
		goto bad;
	for (i = 0; i <= n; i++) {
		if (i == n || s[i] == '.') {
			if (label == 0 || label > 63 || s[i - 1] == '-' ||
			    s[i - label] == '-')
				goto bad;
			label = 0;
		} else if ((s[i] >= 'a' && s[i] <= 'z') ||
		    (s[i] >= '0' && s[i] <= '9') || s[i] == '-')
			label++;
		else
			goto bad;
	}
	return s;
bad:
	yyerror("%s: %s is not a valid host name", what, s);
	free(s);
	return NULL;
}

static void
add_domain(char *s)
{
	if ((s = hostname(s, "domain")) == NULL)
		return;
	conf.domains = reallocarray(conf.domains, conf.ndomains + 1,
	    sizeof(*conf.domains));
	if (conf.domains == NULL)
		fatal(NULL);
	conf.domains[conf.ndomains++] = s;
}

static void
add_source(char *s)
{
	struct source	 src;
	char		*slash, *end;
	long		 l;

	memset(&src, 0, sizeof(src));
	if ((slash = strchr(s, '/')) != NULL)
		*slash++ = '\0';
	if (inet_pton(AF_INET, s, src.addr) == 1) {
		src.af = AF_INET;
		src.plen = 32;
	} else if (inet_pton(AF_INET6, s, src.addr) == 1) {
		src.af = AF_INET6;
		src.plen = 128;
	} else {
		yyerror("source: %s is not an address", s);
		free(s);
		return;
	}
	if (slash != NULL) {
		l = strtol(slash, &end, 10);
		if (*slash == '\0' || *end != '\0' || l < 0 || l > src.plen) {
			yyerror("source: prefix length /%s out of range",
			    slash);
			free(s);
			return;
		}
		src.plen = l;
	}
	free(s);
	conf.sources = reallocarray(conf.sources, conf.nsources + 1,
	    sizeof(*conf.sources));
	if (conf.sources == NULL)
		fatal(NULL);
	conf.sources[conf.nsources++] = src;
}

static void
add_dkim(char *d, char *sel)
{
	size_t	i;

	for (i = 0; sel[i] != '\0'; i++) {
		sel[i] = tolower((unsigned char)sel[i]);
		if (!isalnum((unsigned char)sel[i]) && sel[i] != '-' &&
		    sel[i] != '_' && sel[i] != '.')
			break;
	}
	if (i == 0 || sel[i] != '\0') {
		yyerror("dkim: %s is not a valid selector", sel);
		free(d);
		free(sel);
		return;
	}
	if ((d = hostname(d, "dkim")) == NULL) {
		free(sel);
		return;
	}
	conf.dkims = reallocarray(conf.dkims, conf.ndkims + 1,
	    sizeof(*conf.dkims));
	if (conf.dkims == NULL)
		fatal(NULL);
	conf.dkims[conf.ndkims].domain = d;
	conf.dkims[conf.ndkims].selector = sel;
	conf.ndkims++;
}

/* A size: a number with an optional K, M or G. */
static void
set_limit(size_t *limit, char *s)
{
	unsigned long long	 v, unit = 1;
	char			*end;

	if (!isdigit((unsigned char)s[0]))
		goto bad;
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno != 0)
		goto bad;
	if (*end == 'K' || *end == 'k')
		unit = 1024, end++;
	else if (*end == 'M' || *end == 'm')
		unit = 1024 * 1024, end++;
	else if (*end == 'G' || *end == 'g')
		unit = 1024 * 1024 * 1024, end++;
	if (*end != '\0' || v == 0 || v > LIMIT_MAX / unit)
		goto bad;
	v *= unit;
	*limit = v;
	free(s);
	return;
bad:
	yyerror("limit: %s is not a size from 1 to 1G", s);
	free(s);
}

static void
no_alert(char *s)
{
	static const struct {
		const char	*name;
		unsigned int	 bit;
	} rules[] = {
		{ "own-fail",	RULE_OWN_FAIL },
		{ "own-dkim",	RULE_OWN_DKIM },
		{ "own-spf",	RULE_OWN_SPF },
		{ "tls-fail",	RULE_TLS_FAIL },
		{ "parsefail",	RULE_PARSEFAIL },
		{ NULL,		0 }
	};
	int	i;

	for (i = 0; rules[i].name != NULL; i++)
		if (strcmp(s, rules[i].name) == 0) {
			conf.noalert |= rules[i].bit;
			free(s);
			return;
		}
	yyerror("no alert: unknown rule %s", s);
	free(s);
}

static char *
address(char *s)
{
	size_t	i;

	for (i = 0; s[i] != '\0'; i++)
		if (!isgraph((unsigned char)s[i]))
			break;
	if (i == 0 || s[i] != '\0') {
		yyerror("\"%s\" is not a mail address", s);
		free(s);
		return NULL;
	}
	return s;
}

static char *
abspath(char *s)
{
	if (s[0] != '/') {
		yyerror("%s is not an absolute path", s);
		free(s);
		return NULL;
	}
	return s;
}

/*
 * Read and check the configuration at file into conf.  Every problem
 * is reported on standard error as file:line: message.  Returns -1
 * if there was any.
 */
int
conf_read(const char *file)
{
	memset(&conf, 0, sizeof(conf));
	conf.limit_message = LIMIT_MESSAGE;
	conf.limit_part = LIMIT_PART;
	conf.limit_log = LIMIT_LOG;
	conf.logfile = xstrdup(LOG_FILE);
	conf.facility = xstrdup("local3");
	conf.tag = xstrdup("kotare");
	conf.alert_to = xstrdup("root");
	path = file;
	lineno = stmtline = 1;
	errors = lexerr = midline = 0;
	seen = 0;
	if ((fp = fopen(file, "r")) == NULL) {
		log_warn("%s", file);
		return -1;
	}
	yyparse();
	fclose(fp);
	if (conf.ndomains == 0) {
		/* Reported against the last line. */
		stmtline = lineno > 1 ? lineno - 1 : 1;
		yyerror("no domain given");
	}
	return errors > 0 ? -1 : 0;
}
