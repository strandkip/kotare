#
# Copyright (c) 2026 Joe Abley
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#
#
# Plain POSIX make, so that the suite runs on Linux as well as OpenBSD.
# Run it from this directory, or with "make test" at the top.  It
# builds its own kotare from ../kotare, adding the vis(3) in compat/
# on systems that lack one.

CC =		cc
CFLAGS =	-O2 -Wall -Wextra
LIBS =		-lexpat -lz -lcrypto
SRCS =		../kotare/buf.c ../kotare/dmarc.c ../kotare/header.c \
		../kotare/kotare.c ../kotare/mime.c ../kotare/unpack.c

test regress: licence parse

licence:
	sh ../tools/check-licence ..

kotare: $(SRCS) ../kotare/kotare.h compat/vis.c compat/vis.h
	case "$$(uname)" in \
	OpenBSD) set -- ;; \
	*) set -- -Icompat compat/vis.c ;; \
	esac; \
	$(CC) $(CFLAGS) -o $@ $(SRCS) "$$@" $(LIBS)

# f07: a message a little over 16 MiB, made here rather than committed.
out/f07-too-large.eml:
	mkdir -p out
	awk 'BEGIN { \
	    printf "From: Example Reporter <dmarc@reporter.example>\n"; \
	    printf "Message-ID: <f07@reporter.example>\n"; \
	    printf "Content-Type: text/xml\n\n"; \
	    for (i = 0; i <= 16 * 1024 * 1024 / 64; i++) \
	      printf "%063d\n", i \
	}' >$@

parse: kotare out/f07-too-large.eml
	sh run.sh ./kotare corpus corpus/*.eml
	sh run.sh ./kotare cases cases/*.eml out/f07-too-large.eml
