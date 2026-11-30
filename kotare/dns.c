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

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/nameser.h>

#include <asr.h>
#include <netdb.h>
#include <poll.h>
#include <time.h>

#include "kotare.h"

#define DNS_TIMEOUT	10	/* seconds for one key lookup */

/*
 * Look up the TXT record at name with the asynchronous resolver, so
 * that a slow name server cannot hold a delivery for long, and join
 * the character-strings of the first record into out.
 */
int
dns_txt(const char *name, struct buf *out)
{
	struct asr_query	*q;
	struct asr_result	 ar;
	struct rrsetinfo	*rr;
	struct pollfd		 pfd;
	struct timespec		 now, end;
	const unsigned char	*p, *e;
	long			 left;
	int			 status;

	if ((q = getrrsetbyname_async(name, C_IN, T_TXT, 0, NULL)) == NULL)
		return KEY_TEMP;
	clock_gettime(CLOCK_MONOTONIC, &end);
	end.tv_sec += DNS_TIMEOUT;
	while (asr_run(q, &ar) == 0) {	/* 0: not done, wait on ar_fd */
		clock_gettime(CLOCK_MONOTONIC, &now);
		left = (end.tv_sec - now.tv_sec) * 1000 +
		    (end.tv_nsec - now.tv_nsec) / 1000000;
		if (left <= 0) {
			asr_abort(q);
			return KEY_TEMP;
		}
		pfd.fd = ar.ar_fd;
		pfd.events = ar.ar_cond == ASR_WANT_READ ? POLLIN : POLLOUT;
		poll(&pfd, 1, ar.ar_timeout < left ? ar.ar_timeout : left);
	}
	switch (ar.ar_rrset_errno) {
	case ERRSET_SUCCESS:
		break;
	case ERRSET_NONAME:
	case ERRSET_NODATA:
		return KEY_PERM;
	default:
		return KEY_TEMP;
	}
	rr = ar.ar_rrsetinfo;
	status = KEY_PERM;
	if (rr->rri_nrdatas > 0) {
		p = rr->rri_rdatas[0].rdi_data;
		e = p + rr->rri_rdatas[0].rdi_length;
		while (p < e && p + 1 + *p <= e) {
			buf_add(out, p + 1, *p);
			p += 1 + *p;
		}
		status = KEY_OK;
	}
	freerrset(rr);
	return status;
}
