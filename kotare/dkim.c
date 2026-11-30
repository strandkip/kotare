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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "kotare.h"

/*
 * DKIM verification (RFC 6376), with rsa-sha256 and ed25519-sha256
 * (RFC 8463).  It runs in the parser child, which has the key records
 * the parent fetched for it before it was forked.
 */

enum alg {
	ALG_RSA,
	ALG_ED25519
};

/* What one signature came to. */
enum result {
	R_PASS,
	R_FAIL,
	R_TEMP,
	R_PERM
};

struct sig {
	const struct hfield *f;		/* the DKIM-Signature field */
	enum alg	 alg;
	int		 hsimple;	/* simple header canonicalisation */
	int		 bsimple;	/* simple body canonicalisation */
	char		 d[NAME_MAX_K];
	char		 s[64];
	char		 key[NAME_MAX_K];
	struct buf	 h;		/* the h= list, as written */
	struct buf	 b;		/* signature, decoded */
	struct buf	 bh;		/* body hash, decoded */
	int		 has_l;
	uint64_t	 l;
	int		 has_x;
	uint64_t	 x;
	size_t		 bstart;	/* where b='s value starts in f */
	size_t		 bend;		/* and ends */
};

static int
is_fws(int c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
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

/* Decode base64 with folding white space in it; -1 on anything else. */
static int
b64(const char *p, size_t n, struct buf *out)
{
	unsigned int	acc = 0;
	size_t		i;
	int		bits = 0, v, pad = 0;

	out->len = 0;
	for (i = 0; i < n; i++) {
		if (is_fws((unsigned char)p[i]))
			continue;
		if (p[i] == '=') {
			pad++;
			continue;
		}
		if (pad > 0 || (v = b64val((unsigned char)p[i])) == -1)
			return -1;
		acc = (acc << 6) | v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			buf_addc(out, (acc >> bits) & 0xff);
		}
	}
	return 0;
}

static int
parse_u64(const char *p, size_t n, uint64_t *out)
{
	uint64_t	v = 0;
	size_t		i;

	if (n == 0 || n > 18)
		return -1;
	for (i = 0; i < n; i++) {
		if (p[i] < '0' || p[i] > '9')
			return -1;
		v = v * 10 + (p[i] - '0');
	}
	*out = v;
	return 0;
}

static int
copy_lower(char *dst, size_t dsz, const char *p, size_t n)
{
	size_t	i;

	if (n == 0 || n >= dsz)
		return -1;
	for (i = 0; i < n; i++)
		dst[i] = tolower((unsigned char)p[i]);
	dst[n] = '\0';
	return 0;
}

/*
 * Walk a tag-value list (RFC 6376, section 3.2) from p to end, calling
 * fn with each tag and its value, trimmed.  Returns -1 if the list is
 * malformed or fn returns -1.
 */
static int
tags(const char *p, const char *end, void *arg,
    int (*fn)(void *, const char *, size_t, const char *, size_t))
{
	const char	*t, *v, *ve;
	size_t		 tl;

	while (p < end) {
		while (p < end && is_fws((unsigned char)*p))
			p++;
		if (p >= end)
			break;
		for (t = p; p < end && (isalnum((unsigned char)*p) ||
		    *p == '_'); p++)
			;
		tl = p - t;
		while (p < end && is_fws((unsigned char)*p))
			p++;
		if (tl == 0 || p >= end || *p != '=')
			return -1;
		for (p++; p < end && is_fws((unsigned char)*p); p++)
			;
		for (v = p; p < end && *p != ';'; p++)
			;
		for (ve = p; ve > v && is_fws((unsigned char)ve[-1]); ve--)
			;
		if (fn(arg, t, tl, v, ve - v) == -1)
			return -1;
		if (p < end)
			p++;
	}
	return 0;
}

static int
tag_is(const char *t, size_t tl, const char *name)
{
	return tl == strlen(name) && memcmp(t, name, tl) == 0;
}

struct sigparse {
	struct sig	*sig;
	const char	*base;
	unsigned int	 seen;
	int		 badalg;
};

#define SEEN_V	0x01
#define SEEN_A	0x02
#define SEEN_B	0x04
#define SEEN_BH	0x08
#define SEEN_D	0x10
#define SEEN_H	0x20
#define SEEN_S	0x40
#define SEEN_C	0x80
#define SEEN_L	0x100
#define SEEN_X	0x200
#define NEEDED	(SEEN_V | SEEN_A | SEEN_B | SEEN_BH | SEEN_D | SEEN_H | \
	    SEEN_S)

static int
sig_tag(void *arg, const char *t, size_t tl, const char *v, size_t vl)
{
	struct sigparse	*sp = arg;
	struct sig	*s = sp->sig;
	unsigned int	 bit;
	const char	*slash;
	size_t		 n;

	if (tag_is(t, tl, "v"))
		bit = SEEN_V;
	else if (tag_is(t, tl, "a"))
		bit = SEEN_A;
	else if (tag_is(t, tl, "b"))
		bit = SEEN_B;
	else if (tag_is(t, tl, "bh"))
		bit = SEEN_BH;
	else if (tag_is(t, tl, "d"))
		bit = SEEN_D;
	else if (tag_is(t, tl, "h"))
		bit = SEEN_H;
	else if (tag_is(t, tl, "s"))
		bit = SEEN_S;
	else if (tag_is(t, tl, "c"))
		bit = SEEN_C;
	else if (tag_is(t, tl, "l"))
		bit = SEEN_L;
	else if (tag_is(t, tl, "x"))
		bit = SEEN_X;
	else
		return 0;	/* i, q, t, z and unknown tags */
	if (sp->seen & bit)
		return -1;	/* a tag given twice */
	sp->seen |= bit;

	switch (bit) {
	case SEEN_V:
		return vl == 1 && v[0] == '1' ? 0 : -1;
	case SEEN_A:
		if (vl == 10 && strncasecmp(v, "rsa-sha256", 10) == 0)
			s->alg = ALG_RSA;
		else if (vl == 14 && strncasecmp(v, "ed25519-sha256", 14) == 0)
			s->alg = ALG_ED25519;
		else
			sp->badalg = 1;
		return 0;
	case SEEN_B:
		s->bstart = v - sp->base;
		s->bend = s->bstart + vl;
		return b64(v, vl, &s->b) == -1 || s->b.len == 0 ? -1 : 0;
	case SEEN_BH:
		return b64(v, vl, &s->bh) == -1 || s->bh.len != 32 ? -1 : 0;
	case SEEN_D:
		return copy_lower(s->d, sizeof(s->d), v, vl);
	case SEEN_S:
		return copy_lower(s->s, sizeof(s->s), v, vl);
	case SEEN_H:
		buf_add(&s->h, v, vl);
		return 0;
	case SEEN_C:
		if ((slash = memchr(v, '/', vl)) == NULL)
			slash = v + vl;
		n = slash - v;
		if (n == 6 && strncasecmp(v, "simple", 6) == 0)
			s->hsimple = 1;
		else if (n != 7 || strncasecmp(v, "relaxed", 7) != 0)
			return -1;
		if (slash == v + vl) {
			s->bsimple = 1;
			return 0;
		}
		slash++;
		if (v + vl - slash == 6 && strncasecmp(slash, "simple", 6) == 0)
			s->bsimple = 1;
		else if (v + vl - slash != 7 ||
		    strncasecmp(slash, "relaxed", 7) != 0)
			return -1;
		return 0;
	case SEEN_L:
		s->has_l = 1;
		return parse_u64(v, vl, &s->l);
	case SEEN_X:
		s->has_x = 1;
		return parse_u64(v, vl, &s->x);
	}
	return 0;
}

/* Is name, of n bytes, in the colon-separated list h?  Ignores case. */
static int
in_list(const struct buf *h, const char *name, size_t n)
{
	const char	*p = h->p, *end = h->p + h->len, *e, *s;

	while (p < end) {
		for (e = p; e < end && *e != ':'; e++)
			;
		for (s = p; s < e && is_fws((unsigned char)*s); s++)
			;
		while (e > s && is_fws((unsigned char)e[-1]))
			e--;
		if ((size_t)(e - s) == n && strncasecmp(s, name, n) == 0)
			return 1;
		for (p = e; p < end && *p != ':'; p++)
			;
		p++;
	}
	return 0;
}

static int
valid_name(const char *s)
{
	for (; *s != '\0'; s++)
		if (!isalnum((unsigned char)*s) && *s != '-' && *s != '_' &&
		    *s != '.')
			return 0;
	return 1;
}

/*
 * Parse one DKIM-Signature field.  Returns R_PASS if it is usable,
 * R_PERM if it is malformed or uses an algorithm not supported.
 */
static enum result
sig_parse(const struct hfield *f, struct sig *s)
{
	struct sigparse	 sp = { 0 };
	int		 n;

	memset(s, 0, sizeof(*s));
	s->f = f;
	sp.sig = s;
	sp.base = f->p;
	if (tags(f->p + f->nlen + 1, f->p + f->len, &sp, sig_tag) == -1 ||
	    (sp.seen & NEEDED) != NEEDED || sp.badalg)
		return R_PERM;
	if (!(sp.seen & SEEN_C))
		s->hsimple = s->bsimple = 1;
	if (!in_list(&s->h, "from", 4))
		return R_PERM;
	n = snprintf(s->key, sizeof(s->key), "%s._domainkey.%s", s->s, s->d);
	if (n < 0 || (size_t)n >= sizeof(s->key) || !valid_name(s->key))
		return R_PERM;
	return R_PASS;
}

static void
sig_free(struct sig *s)
{
	buf_free(&s->h);
	buf_free(&s->b);
	buf_free(&s->bh);
}

static int
is_sigfield(const struct hfield *f)
{
	return f->nlen == 14 && strncasecmp(f->p, "DKIM-Signature", 14) == 0;
}

/*
 * The first stage: write one "key" line for each key record the
 * signatures need, so that the parent can fetch them.
 */
void
dkim_keynames(const char *msg, size_t len, struct buf *out)
{
	struct hfield	*f;
	struct sig	 s;
	size_t		 hl, body, nf, i;
	int		 n = 0;

	hl = header_end(msg, len, &body);
	nf = header_fields(msg, hl, &f);
	for (i = 0; i < nf && n < DKIM_MAX; i++) {
		if (!is_sigfield(&f[i]))
			continue;
		n++;
		if (sig_parse(&f[i], &s) == R_PASS) {
			buf_adds(out, "key\t");
			buf_adds(out, s.key);
			buf_addc(out, '\n');
		}
		sig_free(&s);
	}
	free(f);
}

/* Append one header field in relaxed form (section 3.4.2), no CRLF. */
static void
relaxed_field(struct buf *out, const char *p, size_t n, size_t nlen)
{
	size_t	i;
	int	sp = 0, started = 0;

	for (i = 0; i < nlen; i++)
		buf_addc(out, tolower((unsigned char)p[i]));
	buf_addc(out, ':');
	for (i = nlen; i < n && p[i] != ':'; i++)
		;
	for (i++; i < n; i++) {
		if (p[i] == '\r' || p[i] == '\n')
			continue;
		if (p[i] == ' ' || p[i] == '\t') {
			sp = 1;
			continue;
		}
		if (sp && started)
			buf_addc(out, ' ');
		sp = 0;
		started = 1;
		buf_addc(out, p[i]);
	}
}

/* Append one header field as it is, with CRLF line breaks, no CRLF. */
static void
simple_field(struct buf *out, const char *p, size_t n)
{
	size_t	i;

	for (i = 0; i < n; i++) {
		if (p[i] == '\r')
			continue;
		if (p[i] == '\n')
			buf_addc(out, '\r');
		buf_addc(out, p[i]);
	}
}

/*
 * The data the signature covers: the fields named in h=, each taken
 * from the bottom up, then the signature field itself with b= empty.
 */
static void
header_data(const struct sig *s, const struct hfield *f, size_t nf,
    struct buf *out)
{
	const char	*p = s->h.p, *end = s->h.p + s->h.len, *e, *n;
	struct buf	 self = { 0 };
	char		*used;
	size_t		 i, nl;

	used = xmalloc(nf ? nf : 1);
	memset(used, 0, nf ? nf : 1);
	while (p < end) {
		for (e = p; e < end && *e != ':'; e++)
			;
		for (n = p; n < e && is_fws((unsigned char)*n); n++)
			;
		for (nl = e - n; nl > 0 && is_fws((unsigned char)n[nl - 1]);
		    nl--)
			;
		for (i = nf; i-- > 0;) {
			if (used[i] || f[i].nlen != nl || &f[i] == s->f ||
			    strncasecmp(f[i].p, n, nl) != 0)
				continue;
			used[i] = 1;
			if (s->hsimple)
				simple_field(out, f[i].p, f[i].len);
			else
				relaxed_field(out, f[i].p, f[i].len, f[i].nlen);
			buf_add(out, "\r\n", 2);
			break;
		}
		p = e + 1;
	}
	free(used);

	buf_add(&self, s->f->p, s->bstart);
	buf_add(&self, s->f->p + s->bend, s->f->len - s->bend);
	if (s->hsimple)
		simple_field(out, self.p, self.len);
	else
		relaxed_field(out, self.p, self.len, s->f->nlen);
	buf_free(&self);
}

struct bodyhash {
	EVP_MD_CTX	*ctx;
	uint64_t	 left;		/* bytes l= still allows */
	int		 limited;
	uint64_t	 blank;		/* empty lines held back */
	int		 any;		/* anything written */
};

static void
bh_add(struct bodyhash *bh, const char *p, size_t n)
{
	if (bh->limited) {
		if (bh->left == 0)
			return;
		if (n > bh->left)
			n = bh->left;
		bh->left -= n;
	}
	EVP_DigestUpdate(bh->ctx, p, n);
}

/* Hash the body in canonical form (sections 3.4.3 and 3.4.4). */
static void
body_hash(const struct sig *s, const char *p, size_t n, unsigned char *md)
{
	struct bodyhash	 bh = { 0 };
	struct buf	 line = { 0 };
	size_t		 i = 0, eol, j;
	unsigned int	 mdlen;
	int		 sp;

	if ((bh.ctx = EVP_MD_CTX_new()) == NULL ||
	    EVP_DigestInit_ex(bh.ctx, EVP_sha256(), NULL) != 1)
		fatalx("EVP_DigestInit_ex failed");
	bh.limited = s->has_l;
	bh.left = s->l;
	while (i < n) {
		for (eol = i; eol < n && p[eol] != '\n'; eol++)
			;
		line.len = 0;
		if (s->bsimple) {
			buf_add(&line, p + i, eol - i);
			if (line.len > 0 && line.p[line.len - 1] == '\r')
				line.len--;
		} else {
			for (j = i, sp = 0; j < eol; j++) {
				if (p[j] == '\r' && j + 1 == eol)
					continue;
				if (p[j] == ' ' || p[j] == '\t') {
					sp = 1;
					continue;
				}
				if (sp)
					buf_addc(&line, ' ');
				sp = 0;
				buf_addc(&line, p[j]);
			}
		}
		if (line.len == 0)
			bh.blank++;
		else {
			for (; bh.blank > 0; bh.blank--)
				bh_add(&bh, "\r\n", 2);
			bh_add(&bh, line.p, line.len);
			bh_add(&bh, "\r\n", 2);
			bh.any = 1;
		}
		i = eol < n ? eol + 1 : n;
	}
	if (s->bsimple && !bh.any)
		bh_add(&bh, "\r\n", 2);
	EVP_DigestFinal_ex(bh.ctx, md, &mdlen);
	EVP_MD_CTX_free(bh.ctx);
	buf_free(&line);
}

struct keyparse {
	struct buf	 p;
	int		 k;		/* 0 rsa, 1 ed25519, -1 unknown */
	int		 has_p;
	int		 sha256;	/* h= allows sha256 */
	int		 first;
	int		 bad;
};

static int
key_tag(void *arg, const char *t, size_t tl, const char *v, size_t vl)
{
	struct keyparse	*kp = arg;
	int		 first = kp->first;

	kp->first = 0;
	if (tag_is(t, tl, "v"))
		return first && vl == 5 && memcmp(v, "DKIM1", 5) == 0 ? 0 : -1;
	if (tag_is(t, tl, "k")) {
		if (vl == 3 && strncasecmp(v, "rsa", 3) == 0)
			kp->k = 0;
		else if (vl == 7 && strncasecmp(v, "ed25519", 7) == 0)
			kp->k = 1;
		else
			kp->k = -1;
		return 0;
	}
	if (tag_is(t, tl, "h")) {
		struct buf	h = { 0 };

		buf_add(&h, v, vl);
		kp->sha256 = in_list(&h, "sha256", 6);
		buf_free(&h);
		return 0;
	}
	if (tag_is(t, tl, "p")) {
		kp->has_p = 1;
		return b64(v, vl, &kp->p);
	}
	return 0;
}

/* Make a public key from a key record for s; NULL means permerror. */
static EVP_PKEY *
key_parse(const struct sig *s, const char *rec)
{
	struct keyparse	 kp = { 0 };
	const unsigned char *der;
	EVP_PKEY	*pk = NULL;

	kp.sha256 = 1;
	kp.first = 1;
	if (tags(rec, rec + strlen(rec), &kp, key_tag) == -1 || !kp.has_p ||
	    kp.p.len == 0 || !kp.sha256 || kp.k == -1 ||
	    kp.k != (s->alg == ALG_ED25519))
		goto out;
	if (s->alg == ALG_ED25519) {
		if (kp.p.len == 32)
			pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
			    (unsigned char *)kp.p.p, 32);
	} else {
		der = (const unsigned char *)kp.p.p;
		pk = d2i_PUBKEY(NULL, &der, kp.p.len);
		if (pk != NULL && (EVP_PKEY_id(pk) != EVP_PKEY_RSA ||
		    EVP_PKEY_bits(pk) < 1024)) {
			EVP_PKEY_free(pk);
			pk = NULL;
		}
	}
out:
	buf_free(&kp.p);
	return pk;
}

static int
verify(const struct sig *s, EVP_PKEY *pk, const struct buf *data)
{
	EVP_MD_CTX	*ctx;
	unsigned char	 md[EVP_MAX_MD_SIZE];
	unsigned int	 mdlen;
	int		 ok;

	if ((ctx = EVP_MD_CTX_new()) == NULL)
		fatalx("EVP_MD_CTX_new failed");
	if (s->alg == ALG_RSA) {
		ok = EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL,
		    pk) == 1 &&
		    EVP_DigestVerifyUpdate(ctx, data->p, data->len) == 1 &&
		    EVP_DigestVerifyFinal(ctx, (unsigned char *)s->b.p,
		    s->b.len) == 1;
	} else {
		/* RFC 8463: Ed25519 signs the SHA-256 of the data. */
		ok = EVP_Digest(data->p, data->len, md, &mdlen, EVP_sha256(),
		    NULL) == 1 &&
		    EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pk) == 1 &&
		    EVP_DigestVerify(ctx, (unsigned char *)s->b.p, s->b.len,
		    md, mdlen) == 1;
	}
	EVP_MD_CTX_free(ctx);
	return ok;
}

static const struct key *
key_find(const struct keys *keys, const char *name)
{
	int	i;

	for (i = 0; i < keys->n; i++)
		if (strcmp(keys->k[i].name, name) == 0)
			return &keys->k[i];
	return NULL;
}

static enum result
check(struct sig *s, const struct hfield *f, size_t nf, const char *body,
    size_t blen, const struct keys *keys, time_t now)
{
	const struct key *k;
	unsigned char	 md[32];
	struct buf	 data = { 0 };
	EVP_PKEY	*pk;
	enum result	 r;

	if (s->has_x && s->x < (uint64_t)now)
		return R_PERM;
	if ((k = key_find(keys, s->key)) == NULL || k->status == KEY_TEMP)
		return R_TEMP;
	if (k->status == KEY_PERM || (pk = key_parse(s, k->data)) == NULL)
		return R_PERM;
	body_hash(s, body, blen, md);
	r = R_FAIL;
	if (memcmp(md, s->bh.p, 32) == 0) {
		header_data(s, f, nf, &data);
		if (verify(s, pk, &data))
			r = R_PASS;
		buf_free(&data);
	}
	EVP_PKEY_free(pk);
	return r;
}

/* The domain of the From address, lowercased, or "". */
static void
from_domain(const char *msg, size_t hl, char *dst, size_t dsz)
{
	struct buf	 v = { 0 };
	const char	*p, *e, *at;

	dst[0] = '\0';
	if (!header_get(msg, hl, "From", &v) || v.len == 0) {
		buf_free(&v);
		return;
	}
	p = v.p;
	e = v.p + v.len;
	if ((at = memchr(p, '<', v.len)) != NULL) {
		p = at + 1;
		if ((at = memchr(p, '>', e - p)) != NULL)
			e = at;
	}
	for (at = NULL; p < e; p++)
		if (*p == '@')
			at = p;
	if (at != NULL)
		copy_lower(dst, dsz, at + 1, e - at - 1);
	buf_free(&v);
}

/* d= and the From domain are equal, or one is a subdomain of the other. */
static int
aligned(const char *d, const char *from)
{
	size_t	dl = strlen(d), fl = strlen(from);

	if (dl == 0 || fl == 0)
		return 0;
	if (dl == fl)
		return strcmp(d, from) == 0;
	if (dl > fl)
		return d[dl - fl - 1] == '.' && strcmp(d + dl - fl, from) == 0;
	return from[fl - dl - 1] == '.' && strcmp(from + fl - dl, d) == 0;
}

/*
 * Check the message's signatures and set its verdict: pass if one is
 * valid and aligned with From, else fail if one did not verify, else
 * temperror, permerror or none, in that order.
 */
void
dkim_verify(const char *msg, size_t len, const struct keys *keys,
    time_t now, struct results *r)
{
	static const char *names[] = { "pass", "fail", "temperror",
	    "permerror" };
	struct hfield	*f;
	struct sig	 s;
	enum result	 res;
	char		 from[NAME_MAX_K], dom[4][NAME_MAX_K];
	char		 unaligned[NAME_MAX_K];
	size_t		 hl, body, nf, i;
	int		 n = 0, seen[4] = { 0 }, best;

	unaligned[0] = '\0';
	hl = header_end(msg, len, &body);
	from_domain(msg, hl, from, sizeof(from));
	nf = header_fields(msg, hl, &f);
	for (i = 0; i < nf && n < DKIM_MAX; i++) {
		if (!is_sigfield(&f[i]))
			continue;
		n++;
		res = sig_parse(&f[i], &s);
		if (res == R_PASS)
			res = check(&s, f, nf, msg + body, len - body, keys,
			    now);
		if (res == R_PASS && !aligned(s.d, from)) {
			if (unaligned[0] == '\0')
				strlcpy(unaligned, s.d, sizeof(unaligned));
		} else if (!seen[res]) {
			seen[res] = 1;
			strlcpy(dom[res], s.d, sizeof(dom[res]));
		}
		sig_free(&s);
	}
	free(f);

	for (best = R_PASS; best <= R_PERM && !seen[best]; best++)
		;
	if (best > R_PERM) {
		r->verdict = "none";
		strlcpy(r->sdomain, unaligned, sizeof(r->sdomain));
	} else {
		r->verdict = names[best];
		strlcpy(r->sdomain, dom[best], sizeof(r->sdomain));
	}
}
