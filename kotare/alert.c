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

#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "kotare.h"

/*
 * The alert rules, checked against the finished kotare/1 lines of one
 * message.  Every value in them is already strvis(3)-encoded, so it can
 * go into a mail as it is.
 */

#define NF	24		/* fields kept of a line */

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

struct line {
	const char	*f[NF + 1];	/* f[1] is field 1, the kotare/1 */
	size_t		 len[NF + 1];
	int		 nf;
};

static void
split(const char *p, size_t n, struct line *l)
{
	const char	*end = p + n, *tab;

	memset(l, 0, sizeof(*l));
	while (l->nf < NF) {
		l->nf++;
		l->f[l->nf] = p;
		tab = memchr(p, '\t', end - p);
		l->len[l->nf] = (tab == NULL ? end : tab) - p;
		if (tab == NULL)
			break;
		p = tab + 1;
	}
}

static int
is(const struct line *l, int i, const char *s)
{
	return i <= l->nf && l->len[i] == strlen(s) &&
	    memcmp(l->f[i], s, l->len[i]) == 0;
}

/* Field i, or "-" if the line is short. */
static void
put(struct buf *b, const struct line *l, int i)
{
	if (i <= l->nf)
		buf_add(b, l->f[i], l->len[i]);
	else
		buf_addc(b, '-');
}

/* Whether the n bytes at p are a configured domain or a subdomain. */
static int
relevant(const char *p, size_t n)
{
	size_t	i, dl;

	for (i = 0; i < conf.ndomains; i++) {
		dl = strlen(conf.domains[i]);
		if (n == dl && strncasecmp(p, conf.domains[i], n) == 0)
			return 1;
		if (n > dl && p[n - dl - 1] == '.' &&
		    strncasecmp(p + n - dl, conf.domains[i], dl) == 0)
			return 1;
	}
	return 0;
}

static const char *
rule_name(unsigned int bit)
{
	int	i;

	for (i = 0; rules[i].name != NULL; i++)
		if (rules[i].bit == bit)
			return rules[i].name;
	return "?";
}

static unsigned int
record_rule(const struct line *l)
{
	int	dkim, spf;

	if (!is(l, 20, "own") || l->nf < 15 ||
	    !relevant(l->f[15], l->len[15]))
		return 0;
	dkim = is(l, 13, "pass");
	spf = is(l, 14, "pass");
	if (!dkim && !spf)
		return RULE_OWN_FAIL;
	if (!dkim)
		return RULE_OWN_DKIM;
	if (!spf)
		return RULE_OWN_SPF;
	return 0;
}

/* A tls line: relevant, with failed sessions. */
static unsigned int
tls_rule(const struct line *l)
{
	if (l->nf < 14 || !relevant(l->f[11], l->len[11]) ||
	    is(l, 14, "0") || is(l, 14, "-"))
		return 0;
	return RULE_TLS_FAIL;
}

static void
tls_block(struct buf *b, const struct line *l)
{
	buf_adds(b, "Rule:        tls-fail\nReport:      ");
	put(b, l, 6);
	buf_addc(b, ' ');
	put(b, l, 7);
	buf_adds(b, "\nPeriod:      ");
	put(b, l, 8);
	buf_adds(b, " to ");
	put(b, l, 9);
	buf_adds(b, "\nPolicy:      ");
	put(b, l, 10);
	buf_adds(b, " for ");
	put(b, l, 11);
	buf_adds(b, "\nMX hosts:    ");
	put(b, l, 12);
	buf_adds(b, "\nSessions:    ");
	put(b, l, 13);
	buf_adds(b, " successful, ");
	put(b, l, 14);
	buf_adds(b, " failed\n");
}

/* A tlsfail line under a tls line that matched. */
static void
tlsfail_item(struct buf *b, const struct line *l)
{
	buf_adds(b, "Failure:     ");
	put(b, l, 11);
	buf_adds(b, ", ");
	put(b, l, 15);
	buf_adds(b, is(l, 15, "1") ? " session" : " sessions");
	buf_adds(b, ", from ");
	put(b, l, 12);
	buf_adds(b, " to ");
	put(b, l, 13);
	buf_adds(b, " (");
	put(b, l, 14);
	buf_adds(b, ")\n");
}

static void
record_block(struct buf *b, unsigned int rule, const struct line *l)
{
	buf_adds(b, "Rule:        ");
	buf_adds(b, rule_name(rule));
	buf_adds(b, "\nReport:      ");
	put(b, l, 6);
	buf_addc(b, ' ');
	put(b, l, 7);
	buf_adds(b, "\nPeriod:      ");
	put(b, l, 8);
	buf_adds(b, " to ");
	put(b, l, 9);
	buf_adds(b, "\nHeader From: ");
	put(b, l, 15);
	buf_adds(b, "\nEnvelope:    ");
	if (is(l, 16, "-") && is(l, 17, "-"))
		buf_addc(b, '-');
	else {
		buf_adds(b, "from ");
		put(b, l, 16);
		buf_adds(b, ", to ");
		put(b, l, 17);
	}
	buf_adds(b, "\nSource:      ");
	put(b, l, 10);
	buf_adds(b, ", ");
	put(b, l, 11);
	buf_adds(b, is(l, 11, "1") ? " message" : " messages");
	buf_adds(b, ", disposition ");
	put(b, l, 12);
	buf_adds(b, "\nEvaluated:   DKIM ");
	put(b, l, 13);
	buf_adds(b, ", SPF ");
	put(b, l, 14);
	buf_adds(b, "\nDKIM:        ");
	put(b, l, 18);
	buf_adds(b, "\nSPF:         ");
	put(b, l, 19);
	buf_addc(b, '\n');
}

static void
parsefail_block(struct buf *b, const struct line *l)
{
	buf_adds(b, "Rule:        parsefail\nReason:      ");
	put(b, l, 5);
	buf_adds(b, "\nDetail:      ");
	put(b, l, 6);
	buf_adds(b, "\nSize:        ");
	put(b, l, 7);
	buf_adds(b, " bytes\nMessage-ID:  ");
	put(b, l, 8);
	buf_adds(b, "\nFrom:        ");
	put(b, l, 9);
	buf_adds(b, "\nQuarantine:  ");
	put(b, l, 10);
	buf_addc(b, '\n');
}

/*
 * Check the rules against the lines in out, for a message with the
 * given DKIM verdict.  If any matches, fill in the rules that did,
 * comma-separated, the summary (the subject less "kotare: ") and the
 * body of the alert mail, and return 1.
 */
int
alert_check(const struct buf *out, const char *verdict, struct buf *names,
    struct buf *summary, struct buf *body)
{
	struct line	 l, byrecord, byfail;
	const char	*p, *end = out->p + out->len, *eol;
	unsigned int	 matched = 0, rule;
	int		 i, intls = 0;

	if (strcmp(verdict, "pass") != 0 &&
	    (strcmp(verdict, "fail") == 0 || !conf.alert_unverified))
		return 0;
	memset(&byrecord, 0, sizeof(byrecord));
	memset(&byfail, 0, sizeof(byfail));
	for (p = out->p; p < end; p = eol + 1) {
		if ((eol = memchr(p, '\n', end - p)) == NULL)
			eol = end;
		split(p, eol - p, &l);
		rule = 0;
		if (is(&l, 3, "tlsfail")) {
			if (intls)
				tlsfail_item(body, &l);
			continue;
		}
		intls = 0;
		if (is(&l, 3, "record"))
			rule = record_rule(&l);
		else if (is(&l, 3, "tls"))
			rule = tls_rule(&l);
		else if (is(&l, 3, "parsefail") && !is(&l, 5, "no-report"))
			rule = RULE_PARSEFAIL;
		if (rule == 0 || (rule & conf.noalert))
			continue;
		if (matched != 0)
			buf_addc(body, '\n');
		if (rule == RULE_PARSEFAIL) {
			parsefail_block(body, &l);
			if (!(matched & RULE_PARSEFAIL))
				byfail = l;
		} else if (rule == RULE_TLS_FAIL) {
			tls_block(body, &l);
			intls = 1;
			if (!(matched & ~RULE_PARSEFAIL))
				byrecord = l;
		} else {
			record_block(body, rule, &l);
			if (!(matched & ~RULE_PARSEFAIL))
				byrecord = l;
		}
		matched |= rule;
	}
	if (matched == 0)
		return 0;
	for (i = 0; rules[i].name != NULL; i++)
		if (matched & rules[i].bit) {
			if (names->len > 0)
				buf_addc(names, ',');
			buf_adds(names, rules[i].name);
		}
	/* The subject names the report of the first matching record. */
	if (matched & ~RULE_PARSEFAIL) {
		buf_add(summary, names->p, names->len);
		buf_adds(summary, " in ");
		put(summary, &byrecord, 6);
		buf_adds(summary, " report ");
		put(summary, &byrecord, 7);
	} else {
		buf_adds(summary, "parsefail ");
		put(summary, &byfail, 5);
		buf_adds(summary, " from ");
		put(summary, &byfail, 9);
	}
	return 1;
}
