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
#include <sys/file.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "kotare.h"

/*
 * What delivery mode does beyond parsing: the event log, the
 * quarantine, and the programs it runs, sendmail and the ping.
 */

#define PROG_ARGS	32	/* words in the ping command */

static int	logfd = -1;	/* the event log, or -1 in syslog mode */
static int	devnull = -1;
#ifdef __OpenBSD__
static struct syslog_data eventlog = SYSLOG_DATA_INIT;
#endif

static const struct {
	const char	*name;
	int		 facility;
} facilities[] = {
	{ "daemon",	LOG_DAEMON },
	{ "local0",	LOG_LOCAL0 },
	{ "local1",	LOG_LOCAL1 },
	{ "local2",	LOG_LOCAL2 },
	{ "local3",	LOG_LOCAL3 },
	{ "local4",	LOG_LOCAL4 },
	{ "local5",	LOG_LOCAL5 },
	{ "local6",	LOG_LOCAL6 },
	{ "local7",	LOG_LOCAL7 },
	{ "mail",	LOG_MAIL },
	{ "user",	LOG_USER },
	{ NULL,		0 }
};

static int
facility(void)
{
	int	i;

	for (i = 0; facilities[i].name != NULL; i++)
		if (strcmp(conf.facility, facilities[i].name) == 0)
			return facilities[i].facility;
	return LOG_LOCAL3;
}

/*
 * Open the event log and /dev/null, before pledge(2) takes away the
 * right to.  Programs run later get /dev/null for their standard
 * streams.
 */
void
deliver_open(void)
{
	if ((devnull = open("/dev/null", O_RDWR)) == -1)
		fatal("/dev/null");
	if (conf.logfile == NULL) {
#ifdef __OpenBSD__
		openlog_r(conf.tag, 0, facility(), &eventlog);
#endif
		return;
	}
	if ((logfd = open(conf.logfile, O_WRONLY | O_APPEND | O_CREAT,
	    0640)) == -1)
		fatal("%s", conf.logfile);
}

/*
 * Write the lines in out to the event log: in one write(2) under an
 * exclusive lock, so that deliveries running at once never mix their
 * lines, or as one syslog message each.
 */
void
deliver_log(const struct buf *out)
{
	const char	*p, *end = out->p + out->len, *eol;
	size_t		 n = out->len;
	ssize_t		 w;

	if (out->len == 0)
		return;
	if (logfd == -1) {
		for (p = out->p; p < end; p = eol + 1) {
			if ((eol = memchr(p, '\n', end - p)) == NULL)
				eol = end;
#ifdef __OpenBSD__
			syslog_r(LOG_INFO, &eventlog, "%.*s",
			    (int)(eol - p), p);
#else
			syslog(facility() | LOG_INFO, "%.*s",
			    (int)(eol - p), p);
#endif
		}
		return;
	}
#ifdef KOTARE_REGRESS
	if (regress_fault("short-write"))
		n--;
#endif
	while (flock(logfd, LOCK_EX) == -1)
		if (errno != EINTR)
			fatal("flock %s", conf.logfile);
	while ((w = write(logfd, out->p, n)) == -1 && errno == EINTR)
		;
	if (w == -1)
		fatal("write %s", conf.logfile);
	if ((size_t)w != out->len)
		fatalx("short write to %s", conf.logfile);
	flock(logfd, LOCK_UN);
}

/*
 * Keep a copy of the message in the quarantine directory, as
 * <ingest time>-<copy>-<pid>.eml, mode 0600, made exclusively.
 * Returns its path.
 */
char *
deliver_quarantine(const char *now, const char *copy, const char *p,
    size_t len)
{
	char	*path;
	ssize_t	 w;
	int	 fd;

	if (asprintf(&path, "%s/%s-%s-%ld.eml", conf.quarantine, now, copy,
	    (long)getpid()) == -1)
		fatal(NULL);
	if ((fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600)) == -1)
		fatal("%s", path);
	while (len > 0) {
		if ((w = write(fd, p, len)) == -1) {
			if (errno == EINTR)
				continue;
			fatal("write %s", path);
		}
		p += w;
		len -= w;
	}
	if (close(fd) == -1)
		fatal("close %s", path);
	return path;
}

/* Wait for pid until the deadline, then kill it.  Its exit status. */
static int
reap(pid_t pid, time_t deadline)
{
	struct timespec	 ts = { 0, 50 * 1000 * 1000 };
	pid_t		 r;
	int		 status;

	for (;;) {
		if ((r = waitpid(pid, &status, WNOHANG)) == pid)
			break;
		if (r == -1 && errno != EINTR)
			fatal("waitpid");
		if (time(NULL) >= deadline) {
			kill(pid, SIGKILL);
			while (waitpid(pid, &status, 0) == -1)
				if (errno != EINTR)
					fatal("waitpid");
			return -1;
		}
		nanosleep(&ts, NULL);
	}
	if (!WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

/*
 * Run argv[0] without a shell, with data on its standard input and
 * /dev/null for the rest, for at most timeout seconds.  Returns its
 * exit status, or -1 if it could not be run, was killed or ran out of
 * time.
 */
static int
run(char *const argv[], const char *data, size_t len, int timeout)
{
	struct pollfd	 pfd;
	time_t		 deadline = time(NULL) + timeout;
	ssize_t		 w;
	pid_t		 pid;
	int		 fds[2] = { -1, -1 }, left;

	if (data != NULL && pipe(fds) == -1)
		fatal("pipe");
	if ((pid = fork()) == -1)
		fatal("fork");
	if (pid == 0) {
		signal(SIGPIPE, SIG_DFL);
		if (dup2(data != NULL ? fds[0] : devnull, 0) == -1 ||
		    dup2(devnull, 1) == -1 || dup2(devnull, 2) == -1)
			_exit(127);
		if (logfd != -1)
			close(logfd);
		if (data != NULL) {
			close(fds[0]);
			close(fds[1]);
		}
		execv(argv[0], argv);
		_exit(127);
	}
	if (data != NULL) {
		close(fds[0]);
		if (fcntl(fds[1], F_SETFL, O_NONBLOCK) == -1)
			fatal("fcntl");
		pfd.fd = fds[1];
		pfd.events = POLLOUT;
		while (len > 0 && (left = deadline - time(NULL)) > 0) {
			if (poll(&pfd, 1, left * 1000) == -1) {
				if (errno == EINTR)
					continue;
				fatal("poll");
			}
			if ((w = write(fds[1], data, len)) == -1) {
				if (errno == EINTR || errno == EAGAIN)
					continue;
				break;		/* it stopped reading */
			}
			data += w;
			len -= w;
		}
		close(fds[1]);
	}
	return reap(pid, deadline);
}

static const char *
sendmail_path(void)
{
#ifdef KOTARE_REGRESS
	const char	*e;

	if ((e = getenv("KOTARE_SENDMAIL")) != NULL)
		return e;
#endif
	return SENDMAIL;
}

/* Hand a message to sendmail -oi for to.  Returns -1 if it failed. */
int
deliver_mail(const char *to, const char *p, size_t len)
{
	char	*argv[5];
	int	 status;

	argv[0] = (char *)sendmail_path();
	argv[1] = "-oi";
	argv[2] = "--";
	argv[3] = (char *)to;
	argv[4] = NULL;
	if ((status = run(argv, p, len, SENDMAIL_TIMEOUT)) != 0) {
		if (status == -1)
			log_warnx("sendmail for %s did not finish", to);
		else
			log_warnx("sendmail for %s exited %d", to, status);
		return -1;
	}
	return 0;
}

/*
 * Split the ping command on blanks into a vector, once: strsep(3)
 * cuts up the copy.  NULL if it is empty or too long.
 */
static char **
ping_argv(void)
{
	static char	*argv[PROG_ARGS + 1];
	static char	*copy;
	static int	 n = -1;
	char		*p, *w;

	if (n != -1)
		return n > 0 ? argv : NULL;
	n = 0;
	copy = xstrdup(conf.ping);
	for (p = copy; (w = strsep(&p, " \t")) != NULL;) {
		if (*w == '\0')
			continue;
		if (n == PROG_ARGS) {
			n = 0;
			break;
		}
		argv[n++] = w;
	}
	argv[n] = NULL;
	return n > 0 ? argv : NULL;
}

/* The program the ping runs, for unveil(2). */
const char *
deliver_ping_path(void)
{
	char	**argv;

	if (conf.ping == NULL || (argv = ping_argv()) == NULL)
		return NULL;
	return argv[0];
}

const char *
deliver_sendmail_path(void)
{
	return sendmail_path();
}

/* Run the ping command; its failure is only ever reported. */
void
deliver_ping(void)
{
	char		**argv;
	int		  status, timeout = PING_TIMEOUT;
#ifdef KOTARE_REGRESS
	const char	 *e;
#endif

	if ((argv = ping_argv()) == NULL) {
		log_warnx("ping: empty, or more than %d words", PROG_ARGS);
		return;
	}
#ifdef KOTARE_REGRESS
	if ((e = getenv("KOTARE_PING_TIMEOUT")) != NULL)
		timeout = atoi(e);
#endif
	if ((status = run(argv, NULL, 0, timeout)) == -1)
		log_warnx("ping: %s killed or timed out", argv[0]);
	else if (status != 0)
		log_warnx("ping: %s exited %d", argv[0], status);
}
