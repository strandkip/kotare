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
# Where any part of this software is not protected by copyright, the
# author claims no rights in it, and anyone may use, copy, modify and
# distribute it for any purpose without restriction. The disclaimer
# above applies to it too.
#
#
# Plain POSIX make, so that the suite runs on Linux as well as OpenBSD.
# Run it from this directory, or with "make test" at the top.  It
# builds its own kotare from ../kotare.  On systems other than OpenBSD
# it adds the vis(3) in compat/ and swaps OpenBSD's asynchronous DNS
# for a stub, since the cases take their DKIM keys from a file.

CC =		cc
CFLAGS =	-O2 -Wall -Wextra
# The fault hooks and stubs of the delivery cases.
REGRESS =	-DKOTARE_REGRESS
LIBS =		-lexpat -lz -lcrypto
SRCS =		../kotare/alert.c ../kotare/buf.c ../kotare/deliver.c \
		../kotare/dkim.c ../kotare/dmarc.c ../kotare/header.c \
		../kotare/keys.c ../kotare/kotare.c ../kotare/log.c \
		../kotare/mime.c ../kotare/tlsrpt.c ../kotare/unpack.c
KEYS =		keys/kotare-regress.txt
CONF =		kotare.conf

test regress: licence parse confcheck delivery consumers

licence:
	sh ../tools/check-licence ..

kotare: $(SRCS) out/parse.tab.c ../kotare/dns.c ../kotare/kotare.h \
    compat/dns.c compat/vis.c compat/vis.h
	case "$$(uname)" in \
	OpenBSD) set -- ../kotare/dns.c ;; \
	*) set -- -Icompat compat/dns.c compat/vis.c ;; \
	esac; \
	$(CC) $(CFLAGS) $(REGRESS) -I../kotare -o $@ $(SRCS) out/parse.tab.c "$$@" \
	    $(LIBS)

out/parse.tab.c: ../kotare/parse.y
	mkdir -p out
	yacc -b out/parse ../kotare/parse.y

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

# l03: sixty parts said to be XML, each empty, and a long Message-ID.
out/l03-many-parts.eml:
	mkdir -p out
	awk 'BEGIN { \
	    printf "From: Example Reporter <dmarc@reporter.example>\n"; \
	    printf "Message-ID: <"; \
	    for (i = 0; i < 3000; i++) \
	      printf "%d", i % 10; \
	    printf "@reporter.example>\nMIME-Version: 1.0\n"; \
	    printf "Content-Type: multipart/mixed; boundary=b\n\n"; \
	    for (i = 0; i < 60; i++) \
	      printf "--b\nContent-Type: text/xml\n\n\n"; \
	    printf "--b--\n" \
	}' >$@

parse: kotare out/f07-too-large.eml out/l03-many-parts.eml
	sh run.sh ./kotare $(CONF) $(KEYS) corpus corpus/*.eml
	sh run.sh ./kotare $(CONF) $(KEYS) cases cases/*.eml out/f07-too-large.eml \
	    out/l03-many-parts.eml

confcheck: kotare
	sh conf.sh ./kotare

delivery: kotare
	sh deliver.sh ./kotare $(KEYS)

consumers:
	sh consumers.sh
