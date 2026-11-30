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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kotare.h"

/*
 * DKIM key records for the parent: from a -k file in test mode, so
 * that regress runs offline, or from DNS.
 */

struct entry {
	char	*name;
	char	*data;
};

static struct entry	*file;
static size_t		 nfile;
static int		 use_file;

static void
name_norm(char *s)
{
	size_t	n;

	for (n = 0; s[n] != '\0'; n++)
		s[n] = tolower((unsigned char)s[n]);
	if (n > 0 && s[n - 1] == '.')
		s[n - 1] = '\0';
}

/*
 * Read a key file: one record to a line, name TXT "data", where the
 * data may be several quoted strings, joined.  # starts a comment.
 * Returns -1 with a message on standard error if a line is malformed.
 */
int
keyfile_read(const char *path)
{
	FILE		*fp;
	struct buf	 data = { 0 };
	char		*line = NULL, *p, *name;
	size_t		 cap = 0;
	unsigned long	 lineno = 0;

	if ((fp = fopen(path, "r")) == NULL) {
		log_warn("%s", path);
		return -1;
	}
	use_file = 1;
	while (getline(&line, &cap, fp) != -1) {
		lineno++;
		for (p = line; isspace((unsigned char)*p); p++)
			;
		if (*p == '\0' || *p == '#')
			continue;
		name = p;
		while (*p != '\0' && !isspace((unsigned char)*p))
			p++;
		if (*p != '\0')
			*p++ = '\0';
		while (isspace((unsigned char)*p))
			p++;
		if (strncmp(p, "TXT", 3) != 0 ||
		    !isspace((unsigned char)p[3]))
			goto bad;
		data.len = 0;
		for (p += 3;;) {
			while (isspace((unsigned char)*p))
				p++;
			if (*p == '\0')
				break;
			if (*p++ != '"')
				goto bad;
			for (; *p != '"'; p++) {
				if (*p == '\\' && p[1] != '\0')
					p++;
				if (*p == '\0')
					goto bad;
				buf_addc(&data, *p);
			}
			p++;
		}
		buf_addc(&data, '\0');
		file = reallocarray(file, nfile + 1, sizeof(*file));
		if (file == NULL)
			fatal(NULL);
		file[nfile].name = xstrdup(name);
		name_norm(file[nfile].name);
		file[nfile].data = xstrdup(data.p);
		nfile++;
	}
	free(line);
	buf_free(&data);
	fclose(fp);
	return 0;
bad:
	log_warnx("%s:%lu: expected name TXT \"data\"", path, lineno);
	free(line);
	buf_free(&data);
	fclose(fp);
	return -1;
}

/* Fill in k->status and k->data for k->name. */
void
key_fetch(struct key *k)
{
	struct buf	data = { 0 };
	size_t		i;

	k->data = NULL;
	if (use_file) {
		/* A key missing from the file gives temperror. */
		k->status = KEY_TEMP;
		for (i = 0; i < nfile; i++)
			if (strcmp(file[i].name, k->name) == 0) {
				k->status = KEY_OK;
				k->data = file[i].data;
				break;
			}
		return;
	}
	k->status = dns_txt(k->name, &data);
	if (k->status == KEY_OK) {
		buf_addc(&data, '\0');
		k->data = data.p;
	} else
		buf_free(&data);
}
