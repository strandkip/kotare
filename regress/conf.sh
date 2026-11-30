#!/bin/sh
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
# conf.sh: check kotare -n against each configuration in conf/.
#
# usage: conf.sh kotare
#
# For each conf/name.conf, the expected output, standard output and
# standard error together, is in conf/name.out and the expected exit
# status in conf/name.status.  kotare runs in conf/, so that the file
# names in its messages do not depend on where the suite is.

set -u

if [ $# -ne 1 ]; then
  echo "usage: conf.sh kotare" >&2
  exit 2
fi
case $1 in
/*) kotare=$1 ;;
*) kotare=$(pwd)/$1 ;;
esac
cd conf || exit 1

status=0
for c in *.conf
do
  name=${c%.conf}
  got=$("$kotare" -n -f "$c" 2>&1)
  st=$?
  if [ "$st" -ne "$(cat "$name.status")" ]; then
    echo "FAIL conf/$name: exit $st, not $(cat "$name.status")"
    status=1
  elif [ "$got" != "$(cat "$name.out")" ]; then
    echo "FAIL conf/$name: output differs"
    printf '%s\n' "$got" | diff -u "$name.out" -
    status=1
  else
    echo "ok   conf/$name"
  fi
done
exit $status
