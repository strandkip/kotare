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
# rezip.sh: read or rewrite a zip archive of one deflated member, using
# only gzip, od, dd and printf.
#
# usage: rezip.sh -x <in.zip >member
#        rezip.sh -f filter <in.zip >out.zip
#
# -x writes the member's contents.  -f passes the member's name and
# contents through filter, a command line run by sh, and writes a new
# archive, keeping the original modification time.  Anything other than
# one deflated member with sizes in its local header (no data
# descriptor, no ZIP64, no encryption) is refused, which covers every
# report seen so far (A-3).

set -eu
umask 077

usage()
{
  echo "usage: rezip.sh -x | -f filter" >&2
  exit 2
}

filter=
extract=0
while getopts f:x opt
do
  case $opt in
  f)
    filter=$OPTARG
    ;;

  x)
    extract=1
    ;;

  *)
    usage
    ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 0 ] || usage
[ $extract -eq 1 ] || [ -n "$filter" ] || usage

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/in"

# bytes file offset count: print a little-endian unsigned integer.
num()
{
  od -An -tu1 -v -j "$2" -N "$3" "$1" |
    awk '{ for (i = 1; i <= NF; i++) b[n++] = $i }
      END { v = 0; for (i = n - 1; i >= 0; i--) v = v * 256 + b[i]; print v }'
}

# le value count: little-endian bytes as printf octal escapes.
le()
{
  awk -v v="$1" -v n="$2" 'BEGIN {
    for (i = 0; i < n; i++) { printf "\\%03o", v % 256; v = int(v / 256) }
  }'
}

die()
{
  echo "rezip.sh: $*" >&2
  exit 1
}

[ "$(num "$tmp/in" 0 4)" -eq 67324752 ] || die "not a zip archive"
flags=$(num "$tmp/in" 6 2)
method=$(num "$tmp/in" 8 2)
crc=$(num "$tmp/in" 14 4)
csize=$(num "$tmp/in" 18 4)
usize=$(num "$tmp/in" 22 4)
nlen=$(num "$tmp/in" 26 2)
xlen=$(num "$tmp/in" 28 2)
[ "$method" -eq 8 ] || die "member is not deflated"
[ $((flags & 9)) -eq 0 ] || die "encrypted or uses a data descriptor"
[ "$csize" -ne 4294967295 ] && [ "$usize" -ne 4294967295 ] ||
  die "ZIP64 is not supported"
off=$((30 + nlen + xlen))
next=$((off + csize))
[ "$(num "$tmp/in" "$next" 4)" -eq 33639248 ] || die "more than one member"

dd if="$tmp/in" of="$tmp/name" bs=1 skip=30 count="$nlen" 2>/dev/null
dd if="$tmp/in" of="$tmp/raw" bs=1 skip="$off" count="$csize" 2>/dev/null
{
  printf '\037\213\010\000\000\000\000\000\000\003'
  cat "$tmp/raw"
  printf "$(le "$crc" 4)$(le "$usize" 4)"
} >"$tmp/gz"
gzip -dc <"$tmp/gz" >"$tmp/member" || die "member does not inflate"

if [ $extract -eq 1 ]; then
  cat "$tmp/member"
  exit 0
fi

sh -c "$filter" <"$tmp/member" >"$tmp/new"
{ cat "$tmp/name"; echo; } | sh -c "$filter" |
  awk '{ printf "%s%s", sep, $0; sep = "\n" }' >"$tmp/newname"

gzip -nc <"$tmp/new" >"$tmp/newgz"
glen=$(wc -c <"$tmp/newgz")
dlen=$((glen - 18))
dd if="$tmp/newgz" of="$tmp/newraw" bs=1 skip=10 count="$dlen" 2>/dev/null
ncrc=$(num "$tmp/newgz" $((glen - 8)) 4)
nusize=$(wc -c <"$tmp/new")
nn=$(wc -c <"$tmp/newname")
dostime=$(num "$tmp/in" 10 2)
dosdate=$(num "$tmp/in" 12 2)

common="$(le 20 2)$(le 0 2)$(le 8 2)$(le "$dostime" 2)$(le "$dosdate" 2)"
common="$common$(le "$ncrc" 4)$(le "$dlen" 4)$(le "$nusize" 4)$(le "$nn" 2)"
{
  printf '\120\113\003\004'
  printf "$common$(le 0 2)"
  cat "$tmp/newname" "$tmp/newraw"
  printf '\120\113\001\002'
  printf "$(le 20 2)$common$(le 0 2)$(le 0 2)$(le 0 2)$(le 0 2)$(le 0 4)$(le 0 4)"
  cat "$tmp/newname"
  printf '\120\113\005\006'
  printf "$(le 0 2)$(le 0 2)$(le 1 2)$(le 1 2)"
  printf "$(le $((46 + nn)) 4)$(le $((30 + nn + dlen)) 4)$(le 0 2)"
}
