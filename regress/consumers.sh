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
# consumers.sh: run kotare-digest, kotare-rollup and kotare-graph over
# the fixed logs in logs/ and compare what they write.
#
# usage: consumers.sh
#
# KOTARE_NOW fixes the current time.  Every check runs once with the
# awk first in PATH, and again with each of original-awk, nawk, mawk
# and busybox awk that is installed, so that nothing depends on one
# awk's extensions.

set -u
LC_ALL=C
export LC_ALL

if [ $# -ne 0 ]; then
  echo "usage: consumers.sh" >&2
  exit 2
fi
here=$(pwd)
digest="sh $here/../kotare-digest/kotare-digest.sh"
rollup="sh $here/../kotare-rollup/kotare-rollup.sh"
graph="sh $here/../kotare-graph/kotare-graph.sh"
KOTARE_NOW=2026-11-28T12:00:00Z
export KOTARE_NOW

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
status=0

# check name expected got
check() {
  if [ ! -f "$2" ]; then
    echo "FAIL $1: no expected output $2"
    status=1
  elif ! cmp -s "$2" "$3"; then
    echo "FAIL $1: output differs"
    diff -u "$2" "$3"
    status=1
  else
    echo "ok   $1"
  fi
}

# The checks that use no awk of their own choosing come first.

# The log reader is the same in all three.
reader() {
  sed -n '/^# --- Reading a log/,/^# --- End of the shared part/p' "$1"
}
reader ../kotare-digest/kotare-digest.sh >"$tmp/r1"
reader ../kotare-rollup/kotare-rollup.sh >"$tmp/r2"
reader ../kotare-graph/kotare-graph.sh >"$tmp/r3"
check "shared reader, rollup" "$tmp/r1" "$tmp/r2"
check "shared reader, graph" "$tmp/r1" "$tmp/r3"

# TC-C11: no gawk or GNU extensions in the scripts.
if grep -n -E '(gensub|asort|asorti|strftime|systime|mktime|PROCINFO|IGNORECASE|FPAT|BEGINFILE|ENDFILE|@include|@load|nextfile|\|&|--re-interval|sort -V|sed -i|head -c|tail -c|grep -P|local )' \
    ../kotare-digest/kotare-digest.sh ../kotare-rollup/kotare-rollup.sh \
    ../kotare-graph/kotare-graph.sh >"$tmp/ext"; then
  echo "FAIL extensions: gawk or GNU constructs"
  cat "$tmp/ext"
  status=1
else
  echo "ok   extensions"
fi

# Run every consumer check with the awk now first in PATH.
consumers() {
  a=$1

  # TC-C01, C02, C05, C06: a week of mixed lines, with one report
  # delivered twice, a silent reporter and spam from a reporter.
  $digest -l logs/week.log >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest" logs/week.digest "$tmp/got"

  # TC-C03: the same week split across two rotated, compressed files
  # and the current log.
  mkdir "$tmp/rot"
  sed -n '1,15p' logs/week.log | gzip >"$tmp/rot/log.1.gz"
  sed -n '16,30p' logs/week.log | gzip >"$tmp/rot/log.0.gz"
  sed -n '31,$p' logs/week.log >"$tmp/rot/log"
  $digest -l "$tmp/rot/log" >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest, rotated" logs/week.digest "$tmp/got"
  rm -rf "$tmp/rot"

  # TC-C07: the same week as syslogd(8) writes it.
  awk '{ printf "Nov 28 12:00:00 weka kotare[%d]: %s\n", NR, $0 }' \
      logs/week.log >"$tmp/syslog"
  $digest -l "$tmp/syslog" >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest, syslog form" logs/week.digest "$tmp/got"

  # The same week as HTML, as the mailed digest carries it.
  $digest -H -l logs/week.log >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest, HTML" logs/week.html "$tmp/got"

  # TC-C04: a window with nothing in it.
  KOTARE_NOW=2026-12-28T12:00:00Z $digest -l logs/week.log >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest, empty" logs/empty.digest "$tmp/got"

  # The digest by mail, to a sendmail stub.
  cat >"$tmp/sendmail" <<'STUB'
#!/bin/sh
{ echo "args: $*"; cat; } >"$STUB_OUT"
STUB
  chmod 755 "$tmp/sendmail"
  STUB_OUT=$tmp/mail KOTARE_SENDMAIL=$tmp/sendmail \
      $digest -l logs/week.log -d 1 -t postmaster@example.com \
      >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  cat "$tmp/mail" >>"$tmp/got"
  check "$a: digest, mailed" logs/day.mail "$tmp/got"

  # The same, with HTML as well.
  STUB_OUT=$tmp/mail KOTARE_SENDMAIL=$tmp/sendmail \
      $digest -H -l logs/week.log -d 1 -t postmaster@example.com \
      >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  cat "$tmp/mail" >>"$tmp/got"
  check "$a: digest, mailed with HTML" logs/day-html.mail "$tmp/got"

  # Graphs without HTML have nowhere to go.
  $digest -l logs/week.log -g logs >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest, graphs without HTML" logs/usage.digest "$tmp/got"

  # An address that could be taken for an option.
  $digest -l logs/week.log -t -oQ/tmp >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest, bad address" logs/usage.digest "$tmp/got"

  # An option where the address should be: -t takes the next word.
  $digest -l logs/week.log -t -H postmaster@example.com >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: digest, option for address" logs/usage.digest "$tmp/got"

  # A graph directory that is not there: the digest goes without.
  STUB_OUT=$tmp/mail KOTARE_SENDMAIL=$tmp/sendmail \
      $digest -H -l logs/week.log -d 1 -g "$tmp/nowhere" \
      -t postmaster@example.com >"$tmp/out" 2>&1
  echo "exit $?" >>"$tmp/out"
  sed "s|$tmp|TMP|" "$tmp/out" >"$tmp/got"
  cat "$tmp/mail" >>"$tmp/got"
  check "$a: digest, graph directory missing" logs/nographs.mail "$tmp/got"

  # A file where the graph directory should be: the same.
  : >"$tmp/nowhere"
  STUB_OUT=$tmp/mail KOTARE_SENDMAIL=$tmp/sendmail \
      $digest -H -l logs/week.log -d 1 -g "$tmp/nowhere" \
      -t postmaster@example.com >"$tmp/out" 2>&1
  echo "exit $?" >>"$tmp/out"
  sed "s|$tmp|TMP|" "$tmp/out" >"$tmp/got"
  cat "$tmp/mail" >>"$tmp/got"
  rm -f "$tmp/nowhere"
  check "$a: digest, graph directory a file" logs/nographs.mail "$tmp/got"

  # TC-C08: two days, with reports beginning on either side of
  # midnight, one of them retried; then the default day, three days
  # back, from the week.
  for d in 2026-11-26 2026-11-27; do
    $rollup -l logs/midnight.log -o "$tmp/rollup" -D $d || echo "exit $?"
  done >"$tmp/got" 2>&1
  cat "$tmp/rollup" >>"$tmp/got"
  $rollup -l logs/week.log -o - >>"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  check "$a: rollup" logs/midnight.rollup "$tmp/got"

  # TC-C09: a second run for the same day writes nothing.
  cp "$tmp/rollup" "$tmp/before"
  $rollup -l logs/midnight.log -o "$tmp/rollup" -D 2026-11-26
  check "$a: rollup, twice" "$tmp/before" "$tmp/rollup"
  rm -f "$tmp/rollup" "$tmp/before"

  # A day that is not on the calendar is refused, not rolled up as
  # nothing; 29 February is on it in a leap year.
  for d in 2026-02-29 2026-02-30 2026-13-01 2026-04-31 2026-00-10; do
    if $rollup -l logs/midnight.log -o "$tmp/rollup" -D $d 2>/dev/null ||
        [ -e "$tmp/rollup" ]; then
      echo "FAIL $a: rollup, $d is not a day"
      status=1
    else
      echo "ok   $a: rollup, $d is not a day"
    fi
  done
  if $rollup -l logs/midnight.log -o - -D 2028-02-29 >/dev/null; then
    echo "ok   $a: rollup, 2028-02-29 is a day"
  else
    echo "FAIL $a: rollup, 2028-02-29 is a day"
    status=1
  fi

  # TC-C10: graphs from thirteen months of rollups, some lines outside
  # the period and two with domains that must not become file names.
  mkdir "$tmp/g"
  $graph -i logs/year.rollup -o "$tmp/g" >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  (cd "$tmp/g" && ls -A && cksum *) >>"$tmp/got"
  check "$a: graph" logs/year.graph "$tmp/got"
  if grep -l -i -E '<script|href=|xlink|url\(|@import' "$tmp/g"/* \
      >"$tmp/bad"; then
    echo "FAIL $a: graph: script or reference in $(cat "$tmp/bad")"
    status=1
  fi
  if command -v xmllint >/dev/null 2>&1; then
    if xmllint --noout "$tmp/g"/*.svg; then
      echo "ok   $a: graph, well-formed"
    else
      echo "FAIL $a: graph, not well-formed"
      status=1
    fi
  fi

  # The digest mailed with those graphs: their place in the message.
  STUB_OUT=$tmp/mail KOTARE_SENDMAIL=$tmp/sendmail \
      $digest -H -l logs/week.log -d 1 -g "$tmp/g" -t postmaster@example.com \
      >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  grep -E '^(--|Content-|MIME-|<p style=3D"margin:8px 0"><img)' \
      "$tmp/mail" >>"$tmp/got"
  check "$a: digest, mailed with graphs" logs/graphs.mail "$tmp/got"
  rm -rf "$tmp/g"

  # Quoted-printable, decoded again: an SVG made to catch the encoder
  # out, with "=" where a line is split, a run of "=", "=_", trailing
  # space and tab, and bytes above 0x7f.
  mkdir "$tmp/q"
  {
    for n in 72 73 74 75 76; do
      awk -v n=$n 'BEGIN { s = ""; while (length(s) < n) s = s "a"
        print s "=b=c" }'
    done
    awk 'BEGIN { s = ""; while (length(s) < 200) s = s "="; print s }'
    printf 'x=_y and caf\303\251 \n'
    printf 'tab\t\n'
    printf '\200\377=\300 all high, and long enough to be split at least once, yes\n'
  } >"$tmp/q/odd.svg"
  STUB_OUT=$tmp/mail KOTARE_SENDMAIL=$tmp/sendmail \
      $digest -H -l logs/week.log -d 1 -g "$tmp/q" -t postmaster@example.com \
      >/dev/null 2>&1
  awk -v want="$tmp/q/odd.svg" -v long="$tmp/long" -v under="$tmp/under" '
    BEGIN { for (i = 1; i < 256; i++) chr[sprintf("%02X", i)] = sprintf("%c", i) }
    /^--=_kotare_/ { body = 0; next }
    /^Content-Disposition: inline; filename="odd.svg"$/ { hdr = 1; next }
    hdr && $0 == "" { hdr = 0; body = 1; next }
    !body { next }
    {
      if (length($0) > 76 || $0 ~ /[^\t -~]/)
        print > long
      if (index($0, "=_"))
        print > under
      line[++nl] = $0
    }
    END {
      # The newline before a boundary belongs to the boundary.
      nl--
      out = ""
      for (j = 1; j <= nl; j++) {
        s = line[j]
        soft = s ~ /=$/
        if (soft)
          s = substr(s, 1, length(s) - 1)
        while ((k = index(s, "=")) > 0) {
          out = out substr(s, 1, k - 1) chr[substr(s, k + 1, 2)]
          s = substr(s, k + 3)
        }
        out = out s
        if (!soft) {
          printf "%s\n", out
          out = ""
        }
      }
    }' "$tmp/mail" >"$tmp/got"
  check "$a: digest, quoted-printable round trip" "$tmp/q/odd.svg" "$tmp/got"
  if [ -s "$tmp/long" ] || [ -s "$tmp/under" ]; then
    echo "FAIL $a: quoted-printable line over 76, not ASCII, or with =_"
    cat "$tmp/long" "$tmp/under" 2>/dev/null
    status=1
  fi
  rm -rf "$tmp/q" "$tmp/long" "$tmp/under"

  # The same months split between the rollup log and two rotated
  # copies, as newsyslog(8) leaves them.
  mkdir "$tmp/g" "$tmp/rot"
  sed -n '1,150p' logs/year.rollup | gzip >"$tmp/rot/rollup.1.gz"
  sed -n '151,300p' logs/year.rollup >"$tmp/rot/rollup.0"
  sed -n '301,$p' logs/year.rollup >"$tmp/rot/rollup"
  $graph -i "$tmp/rot/rollup" -o "$tmp/g" >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  (cd "$tmp/g" && ls -A && cksum *) >>"$tmp/got"
  check "$a: graph, rotated" logs/year.graph "$tmp/got"
  rm -rf "$tmp/g" "$tmp/rot"

  # One report that names a great many things, all of them long, and the
  # operator's domain among them: no list is over twenty, or a line of
  # text over 500 characters, and what is left out is counted.
  awk 'BEGIN {
    OFS = "\t"
    long = "x"
    while (length(long) < 230)
      long = long "x"
    v = "kotare/1" OFS "2026-11-27T12:00:00Z"
    p = OFS "2026-11-26T00:00:00Z" OFS "2026-11-26T23:59:59Z" OFS
    for (i = 101; i <= 160; i++) {
      r = "c" i OFS "dmarc" OFS "org" i long OFS "id" p
      print v, "report", r "a@b.example", "x", "none", "-", "-", "r", "r",
        1, "none", "-"
      print v, "record", r "192.0.2.25", i, "none", "pass", "pass",
        "d" i long, "-", "-", "s" i "/" long "/pass", "-", "own"
      r = "t" i OFS "tlsrpt" OFS "org" i long OFS "id" p
      print v, "tls", r "sts", "t" i long, "-", i, i
      print v, "tlsfail", r "t" i long, "why" i long, "-", "-", "-", i
      print v, "alert", "c" i, "rule", "a@b.example", "alert" i
      print v, "rejected", "c" i, "dkim-fail", long, 1, long long long,
        "a@b.example"
      print "kotare/1", "2026-01-01T12:00:00Z", "report", "o" i, "dmarc",
        "silent" i long, "id" p "a@b.example", "x", "none", "-", "-", "r",
        "r", 0, "none", "-"
    }
    print v, "record", "c", "dmarc", "org", "id" p "192.0.2.25", 1000,
      "none", "pass", "pass", "example.com", "-", "-", "-", "-", "own"
  }' >"$tmp/flood.log"
  $digest -l "$tmp/flood.log" >"$tmp/flood" 2>&1
  awk '
    function check() {
      if (n > 44)
        print "section of " n " lines: " s
    }
    length($0) > 500 { print "line of " length($0) " characters" }
    $0 == "" { check(); getline; s = $0; n = 0; next }
    { n++ }
    /^  and [0-9]+ more$/ || / more before these$/ { print s ": " $0 }
    /example\.com  .* 1000 / { print "the operator is listed" }
    END { check() }' "$tmp/flood" >"$tmp/got"
  check "$a: digest, a great many names" logs/flood.digest "$tmp/got"

  # The same in the graphs: twenty domains, own mail first, and a name
  # too long for a file is left out.  The next run removes what it no
  # longer draws, and nothing else.
  awk 'BEGIN {
    OFS = "\t"
    long = "x"
    while (length(long) < 240)
      long = long "x"
    z = 0 OFS 0
    for (i = 130; i > 100; i--)
      print "kotare-rollup/1", "2026-11-2" i % 7, "d" i ".example", 9, z, z,
        z, z, z, 0, 0, 0
    print "kotare-rollup/1", "2026-11-20", long, 9, z, z, z, z, z, 0, 0, 0
    print "kotare-rollup/1", "2026-11-20", "own.example", 1, 1, 1, 1, 1, 0,
      0, 1, 1, 0, 0, 0, 1, 1
  }' >"$tmp/flood.rollup"
  mkdir "$tmp/g"
  echo mine >"$tmp/g/mine-dmarc.svg"
  $graph -i "$tmp/flood.rollup" -o "$tmp/g" >"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  (cd "$tmp/g" && ls -A && grep more index.html) >>"$tmp/got"
  grep -v 'd12.\.example' "$tmp/flood.rollup" >"$tmp/flood.2"
  $graph -i "$tmp/flood.2" -o "$tmp/g" >>"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  sed '/own\.example/!d' "$tmp/flood.rollup" >"$tmp/flood.3"
  $graph -i "$tmp/flood.3" -o "$tmp/g" >>"$tmp/got" 2>&1
  echo "exit $?" >>"$tmp/got"
  (cd "$tmp/g" && ls -A) >>"$tmp/got"
  check "$a: graph, a great many domains" logs/flood.graph "$tmp/got"
  rm -rf "$tmp/g"

  # The digest attaches sixty graphs and counts the rest.
  mkdir "$tmp/many"
  i=100
  while [ $i -lt 170 ]; do
    echo '<svg/>' >"$tmp/many/d$i.example-dmarc.svg"
    i=$((i + 1))
  done
  $digest -H -l logs/week.log -g "$tmp/many" >"$tmp/html" 2>&1
  {
    awk '{ n += gsub(/src="[^"]*-dmarc[.]svg"/, "") }
      END { print "graphs " n }' "$tmp/html"
    awk '/and 10 more/ { print "and 10 more" }' "$tmp/html"
  } >"$tmp/got"
  printf 'graphs 60\nand 10 more\n' >"$tmp/want"
  check "$a: digest, a great many graphs" "$tmp/want" "$tmp/got"
  rm -rf "$tmp/many"
}

consumers awk
for a in original-awk nawk mawk busybox; do
  p=$(command -v $a 2>/dev/null) || continue
  case $p in
  /*) ;;
  *) continue ;;
  esac
  mkdir -p "$tmp/bin-$a"
  if [ $a = busybox ]; then
    printf '#!/bin/sh\nexec %s awk "$@"\n' "$p" >"$tmp/bin-$a/awk"
    chmod 755 "$tmp/bin-$a/awk"
  else
    ln -s "$p" "$tmp/bin-$a/awk"
  fi
  PATH=$tmp/bin-$a:$PATH consumers $a
done
exit $status
