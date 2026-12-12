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
# mkcase.sh: turn a real report message into a public regress case.
#
# usage: mkcase.sh -d domain -k key -T tuikey -K keep -c check
#            [-W words] [-t time] <in >out
#
# Keeps only the headers the reporter wrote (transit headers and old
# signatures go) and passes all the text in the message through tui(1),
# with -d, -i and -n, keyed by tuikey, keeping the names in keep and
# replacing the words in words (tui -W),
# decoding and re-encoding parts as scrub.awk describes.  Then it signs
# the result with rsa-sha256, relaxed/relaxed, as d=domain
# s=kotare-regress using the private key in key.  t= is time, 0 by
# default, so the output is reproducible.  Set TUI to run a tui other
# than the one in PATH.
#
# check lists, one to a line, strings that must not appear in the
# result: the real names, so it never goes into the repository.
# mkcase.sh fails if any survives, inside gzip, zip and encoded header
# words too.

set -eu
umask 077

usage()
{
  echo "usage: mkcase.sh -d domain -k key -T tuikey -K keep -c check" \
      "[-W words] [-t time] <in >out" >&2
  exit 2
}

domain=
key=
tkey=
words=
keep=
check=
t=0
while getopts c:d:K:k:T:t:W: opt
do
  case $opt in
  c)
    check=$OPTARG
    ;;

  d)
    domain=$OPTARG
    ;;

  K)
    keep=$OPTARG
    ;;

  k)
    key=$OPTARG
    ;;

  T)
    tkey=$OPTARG
    ;;

  W)
    words=$OPTARG
    ;;

  t)
    t=$OPTARG
    ;;

  *)
    usage
    ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 0 ] && [ -n "$domain" ] && [ -f "$key" ] && [ -f "$tkey" ] &&
    [ -f "$keep" ] && [ -f "$check" ] || usage

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# scrub.awk builds shell commands, so it takes paths from the
# environment and quotes them there, rather than pasting them in.
SCRUB_TUI=${TUI:-tui}
SCRUB_KEEP=$keep
SCRUB_KEY=$tkey
SCRUB_WORDS=$words
SCRUB_TMP=$tmp
SCRUB_TOOLS=$here
export SCRUB_TUI SCRUB_KEEP SCRUB_KEY SCRUB_WORDS SCRUB_TMP SCRUB_TOOLS
cat >"$tmp/tui" <<'EOF'
if [ -n "$SCRUB_WORDS" ]; then
  exec "$SCRUB_TUI" -din -K "$SCRUB_KEEP" -k "$SCRUB_KEY" -W "$SCRUB_WORDS"
fi
exec "$SCRUB_TUI" -din -K "$SCRUB_KEEP" -k "$SCRUB_KEY"
EOF
awk -f "$here/scrub.awk" >"$tmp/msg"

# Check that nothing listed in check survives: in the text as it
# stands, in any base64 run (a part body, or an encoded word in a
# header), and inside any gzip or zip such a run decodes to.
awk '!/^#/ && NF > 0' "$check" >"$tmp/old"
if grep -F -i -f "$tmp/old" "$tmp/msg" >/dev/null; then
  echo "mkcase.sh: a checked string survives in the message" >&2
  exit 1
fi
awk -v tmp="$tmp" '
  /^[A-Za-z0-9+\/=]+$/ { if (!run) n++; run = 1; print > (tmp "/b64." n); next }
  { run = 0 }
  {
    s = $0
    while (match(s, /=\?[^?]*\?[Bb]\?[A-Za-z0-9+\/=]*\?=/)) {
      w = substr(s, RSTART, RLENGTH)
      s = substr(s, RSTART + RLENGTH)
      sub(/^=\?[^?]*\?[Bb]\?/, "", w)
      sub(/\?=$/, "", w)
      n++
      print w > (tmp "/b64." n)
    }
  }
' "$tmp/msg"
for f in "$tmp"/b64.*
do
  [ -f "$f" ] || continue
  openssl base64 -d <"$f" >"$f.bin" 2>/dev/null || continue
  if gzip -t <"$f.bin" 2>/dev/null; then
    gzip -dc <"$f.bin" >"$f.txt"
  elif [ "$(od -An -c -N 2 "$f.bin" | tr -d ' ')" = PK ]; then
    sh "$here/rezip.sh" -x <"$f.bin" >"$f.txt"
  else
    cp "$f.bin" "$f.txt"
  fi
  if grep -F -i -f "$tmp/old" "$f.txt" >/dev/null; then
    echo "mkcase.sh: a checked string survives in an encoded part" >&2
    exit 1
  fi
done

# Split, then canonicalise (RFC 6376, section 3.4.2 and 3.4.4).
awk -v h="$tmp/hdr" -v b="$tmp/body" '
  !inbody && $0 == "" { inbody = 1; next }
  !inbody { print > h; next }
  { print > b }
' "$tmp/msg"
: >>"$tmp/body"

awk '
  {
    sub(/\r$/, "")
    gsub(/[ \t]+/, " ")
    sub(/ $/, "")
    line[++n] = $0
  }
  END {
    while (n > 0 && line[n] == "")
      n--
    for (i = 1; i <= n; i++)
      printf "%s\r\n", line[i]
  }
' "$tmp/body" >"$tmp/body.c"
bh=$(openssl dgst -sha256 -binary <"$tmp/body.c" | openssl base64 -A)

# canon name...: print the named fields of a header block, relaxed.
canon()
{
  awk -v want="$1" '
    function out(f,    name, value) {
      name = tolower(substr(f, 1, index(f, ":") - 1))
      value = substr(f, index(f, ":") + 1)
      gsub(/\r?\n/, "", value)
      gsub(/[ \t]+/, " ", value)
      sub(/^ /, "", value)
      sub(/ $/, "", value)
      sub(/[ \t]+$/, "", name)
      if (!(name in got))
        got[name] = name ":" value
    }
    BEGIN { split(want, w, ":") }
    /^[ \t]/ { f = f "\n" $0; next }
    { if (f != "") out(f); f = $0 }
    END {
      if (f != "")
        out(f)
      for (i = 1; i in w; i++)
        if (w[i] in got)
          printf "%s\r\n", got[w[i]]
    }
  '
}

hlist=
for name in from to subject date message-id mime-version content-type
do
  if grep -i "^$name:" "$tmp/hdr" >/dev/null; then
    hlist=${hlist:+$hlist:}$name
  fi
done

sig="DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=$domain;
	s=kotare-regress; t=$t; h=$hlist;
	bh=$bh;
	b="
{
  canon "$hlist" <"$tmp/hdr"
  printf '%s\n' "$sig" | canon dkim-signature | awk '{ sub(/\r$/, ""); printf "%s", $0 }'
} >"$tmp/signed"
b=$(openssl dgst -sha256 -sign "$key" -binary <"$tmp/signed" | openssl base64 -A)

printf '%s%s\n' "$sig" "$b"
cat "$tmp/msg"
