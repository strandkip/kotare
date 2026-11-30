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

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <syslog.h>

#include "kotare.h"

/*
 * kotare's own errors go to standard error and, in delivery mode, to
 * syslog with facility mail, where they land beside smtpd's record of
 * the delivery.
 */

static int	tosyslog;
#ifdef __OpenBSD__
static struct syslog_data sdata = SYSLOG_DATA_INIT;
#endif

void
log_init(int syslog_too)
{
	tosyslog = syslog_too;
#ifdef __OpenBSD__
	if (tosyslog)
		openlog_r("kotare", LOG_PID, LOG_MAIL, &sdata);
#else
	if (tosyslog)
		openlog("kotare", LOG_PID, LOG_MAIL);
#endif
}

static void
emit_err(int prefix, const char *msg)
{
	fprintf(stderr, "%s%s\n", prefix ? "kotare: " : "", msg);
	if (!tosyslog)
		return;
#ifdef __OpenBSD__
	syslog_r(LOG_ERR | LOG_MAIL, &sdata, "%s", msg);
#else
	syslog(LOG_ERR | LOG_MAIL, "%s", msg);
#endif
}

/* A message that already says where it is from, such as file:line. */
void
log_plain(const char *msg)
{
	emit_err(0, msg);
}

static void
vlog(int withcause, const char *fmt, va_list ap)
{
	char	msg[1024];
	int	saved = errno;

	if (fmt == NULL)
		msg[0] = '\0';
	else
		vsnprintf(msg, sizeof(msg), fmt, ap);
	if (withcause) {
		if (msg[0] != '\0')
			strlcat(msg, ": ", sizeof(msg));
		strlcat(msg, strerror(saved), sizeof(msg));
	}
	emit_err(1, msg);
}

void
log_warn(const char *fmt, ...)
{
	va_list	ap;

	va_start(ap, fmt);
	vlog(1, fmt, ap);
	va_end(ap);
}

void
log_warnx(const char *fmt, ...)
{
	va_list	ap;

	va_start(ap, fmt);
	vlog(0, fmt, ap);
	va_end(ap);
}

/* Report and exit 75, so that smtpd keeps the message queued. */
void
fatal(const char *fmt, ...)
{
	va_list	ap;

	va_start(ap, fmt);
	vlog(1, fmt, ap);
	va_end(ap);
	exit(EX_TEMPFAIL);
}

void
fatalx(const char *fmt, ...)
{
	va_list	ap;

	va_start(ap, fmt);
	vlog(0, fmt, ap);
	va_end(ap);
	exit(EX_TEMPFAIL);
}
