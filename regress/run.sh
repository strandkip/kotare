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
#
# run.sh: run regress cases through kotare -t and compare the output.
#
# usage: run.sh kotare conffile keyfile expected case.eml...
#
# For each case.eml, the expected lines are in expected/case.out and
# the expected exit status in expected/case.status.  The configuration
# is expected/case.conf if there is one, conffile otherwise.  DKIM keys
# come from keyfile and the ingest time is fixed, so the output is the
# same on every run and needs no network.

set -u

if [ $# -lt 4 ]; then
  echo "usage: run.sh kotare conffile keyfile expected case.eml..." >&2
  exit 2
fi
kotare=$1
conf=$2
keys=$3
want=$4
shift 4

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

status=0
for c in "$@"
do
  name=$(basename "$c" .eml)
  cf=$conf
  [ -f "$want/$name.conf" ] && cf=$want/$name.conf
  "$kotare" -t -f "$cf" -k "$keys" -T 2026-11-28T12:00:00Z \
    <"$c" >"$tmp/got" 2>"$tmp/err"
  got=$?
  if [ ! -f "$want/$name.out" ] || [ ! -f "$want/$name.status" ]; then
    echo "FAIL $name: no expected output"
    status=1
  elif [ "$got" -ne "$(cat "$want/$name.status")" ]; then
    echo "FAIL $name: exit $got, not $(cat "$want/$name.status")"
    cat "$tmp/err"
    status=1
  elif ! cmp -s "$want/$name.out" "$tmp/got"; then
    echo "FAIL $name: output differs"
    diff -u "$want/$name.out" "$tmp/got"
    status=1
  else
    echo "ok   $name"
  fi
done
exit $status
