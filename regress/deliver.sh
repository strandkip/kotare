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
# deliver.sh: run kotare in delivery mode against stubs and compare
# everything it did.
#
# usage: deliver.sh kotare keyfile
#
# Each case in deliver/ is name.conf, a configuration in which @DIR@
# stands for a scratch directory; name.in, the path of the message to
# deliver, relative to this directory; optionally name.env, variable
# assignments for kotare and the stubs; and name.out, what is expected.
# The scratch directory holds the event log, a quarantine directory q,
# and two stubs: a sendmail that keeps each mail it is given, and a
# ping that notes that it ran.  STUB_FAIL=1 makes the sendmail fail,
# PING_EXIT the ping's exit status, and PING_SLEEP makes it hang.
#
# name.out has kotare's exit status, its standard error, the log, each
# mail, the quarantine and whether the ping ran, with the scratch
# directory written as @DIR@ and process IDs as PID.

set -u

if [ $# -ne 2 ]; then
  echo "usage: deliver.sh kotare keyfile" >&2
  exit 2
fi
here=$(pwd)
case $1 in
/*) kotare=$1 ;;
*) kotare=$here/$1 ;;
esac
case $2 in
/*) keys=$2 ;;
*) keys=$here/$2 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Run one case in $tmp/run and write its record to standard output.
run_case() {
  d=$tmp/run
  mkdir "$d" "$d/q"
  cat >"$d/sendmail" <<'EOF'
#!/bin/sh
n=$(ls "$STUB_DIR" | grep -c '^mail\.')
n=$((n + 1))
{ echo "args: $*"; cat; } >"$STUB_DIR/mail.$n"
[ "${STUB_FAIL:-0}" = 1 ] && exit 1
exit 0
EOF
  cat >"$d/ping" <<'EOF'
#!/bin/sh
echo "ran: $*" >>"$STUB_DIR/pinged"
[ -n "${PING_SLEEP:-}" ] && sleep "$PING_SLEEP"
exit "${PING_EXIT:-0}"
EOF
  chmod 755 "$d/sendmail" "$d/ping"
  sed "s|@DIR@|$d|g" "deliver/$1.conf" >"$d/kotare.conf"
  (
    STUB_DIR=$d
    KOTARE_SENDMAIL=$d/sendmail
    export STUB_DIR KOTARE_SENDMAIL
    if [ -f "deliver/$1.env" ]; then
      set -a
      . "./deliver/$1.env"
      set +a
    fi
    "$kotare" -f "$d/kotare.conf" -k "$keys" -T 2026-11-28T12:00:00Z \
        <"$(cat "deliver/$1.in")" >"$d/stdout" 2>"$d/stderr"
    echo $? >"$d/status"
  )
  echo "== exit $(cat "$d/status")"
  echo "== stderr"
  cat "$d/stderr"
  echo "== log"
  [ -f "$d/log" ] && cat "$d/log"
  for m in $(ls "$d" | grep '^mail\.' | sort -t. -k2 -n); do
    echo "== $m"
    cat "$d/$m"
  done
  echo "== quarantine"
  for q in $(ls "$d/q"); do
    echo "$q $(ls -l "$d/q/$q" | cut -c1-10)"
  done
  echo "== ping"
  [ -f "$d/pinged" ] && cat "$d/pinged"
  rm -rf "$d"
}

status=0
for c in deliver/*.conf
do
  name=$(basename "$c" .conf)
  run_case "$name" | sed -e "s|$tmp/run|@DIR@|g" \
      -e 's/-[0-9][0-9]*\.eml/-PID.eml/g' \
      -e 's/^kotare\[[0-9]*\]/kotare[PID]/' >"$tmp/got"
  if [ ! -f "deliver/$name.out" ]; then
    echo "FAIL deliver/$name: no expected output"
    status=1
  elif ! cmp -s "deliver/$name.out" "$tmp/got"; then
    echo "FAIL deliver/$name: output differs"
    diff -u "deliver/$name.out" "$tmp/got"
    status=1
  else
    echo "ok   deliver/$name"
  fi
done
exit $status
