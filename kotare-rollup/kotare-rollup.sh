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
# kotare-rollup: add one UTC day of the kotare event log to the rollup
# log, one line per domain.  See kotare-rollup.8.

set -u
LC_ALL=C
export LC_ALL

usage() {
	echo "usage: kotare-rollup [-L days] [-l log] [-o file] [-D date]" >&2
	exit 1
}

lag=3
log=/var/log/kotare
out=/var/log/kotare-rollup
day=
while getopts D:L:l:o: c; do
	case $c in
	D) day=$OPTARG ;;
	L) lag=$OPTARG ;;
	l) log=$OPTARG ;;
	o) out=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 0 ] || usage
case $lag in
''|*[!0-9]*) usage ;;
esac
case $day in
''|[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
*) usage ;;
esac
# A day that is on the calendar, or a mistyped one would match nothing
# and write nothing, without a word.
if [ -n "$day" ] && ! printf '%s\n' "$day" | awk -F- '{
	y = $1 + 0; m = $2 + 0; d = $3 + 0
	if (m == 2)
		n = ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 29 : 28
	else if (m == 4 || m == 6 || m == 9 || m == 11)
		n = 30
	else
		n = 31
	exit !(m >= 1 && m <= 12 && d >= 1 && d <= n)
}'; then
	usage
fi

# --- Reading a log and its rotated copies: the same in kotare-digest,
# kotare-rollup and kotare-graph.

now=${KOTARE_NOW:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
case $now in
[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z)
	;;
*)
	echo "kotare: bad time: $now" >&2
	exit 1
	;;
esac

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# The log and its rotated siblings, log.N or log.N.gz, oldest first.
readlog() {
	for f in "$log".[0-9]*; do
		[ -f "$f" ] || continue
		n=${f#"$log".}
		n=${n%.gz}
		case $n in
		''|*[!0-9]*) continue ;;
		esac
		echo "$n $f"
	done | sort -rn | while read -r n f; do
		case $f in
		*.gz) gzip -dc "$f" ;;
		*) cat "$f" ;;
		esac || exit 1
	done || return 1
	if [ -f "$log" ]; then
		cat "$log" || return 1
	fi
}

# Keep the kotare/1 part of a line, and of report, record, tls and
# tlsfail lines only those of the first copy of each report, as first
# delivered: a retried delivery has the same copy identifier but a
# later ingest time.  Dates go
# to and from days since 1970 by Howard Hinnant's civil-date algorithm.
READ_AWK='
BEGIN { FS = "\t" }
function kept(   i, k) {
	i = index($0, "kotare/1\t")
	if (i == 0)
		return 0
	if (i > 1)
		$0 = substr($0, i)
	if ($3 == "report" || $3 == "record" || $3 == "tls" ||
	    $3 == "tlsfail") {
		k = $5 SUBSEP $6 SUBSEP $7
		if (!(k in first))
			first[k] = $4 SUBSEP $2
		else if (first[k] != $4 SUBSEP $2)
			return 0
	}
	return 1
}
function civil(y, m, d,   era, yoe, doy) {
	y -= (m <= 2)
	era = int(y / 400)
	yoe = y - era * 400
	doy = int((153 * (m > 2 ? m - 3 : m + 9) + 2) / 5) + d - 1
	doy += yoe * 365 + int(yoe / 4) - int(yoe / 100)
	return era * 146097 + doy - 719468
}
function epoch(t,   e) {
	e = civil(substr(t, 1, 4) + 0, substr(t, 6, 2) + 0,
	    substr(t, 9, 2) + 0) * 86400
	e += substr(t, 12, 2) * 3600 + substr(t, 15, 2) * 60
	return e + substr(t, 18, 2)
}
function isotime(e,   s, z, era, doe, yoe, y, doy, mp, d, m) {
	s = e % 86400
	z = (e - s) / 86400 + 719468
	era = int(z / 146097)
	doe = z - era * 146097
	yoe = doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)
	yoe = int(yoe / 365)
	y = yoe + era * 400
	doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
	mp = int((5 * doy + 2) / 153)
	d = doy - int((153 * mp + 2) / 5) + 1
	m = mp < 10 ? mp + 3 : mp - 9
	y += (m <= 2)
	return sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d,
	    int(s / 3600), int(s % 3600 / 60), s % 60)
}
'

# --- End of the shared part.

[ -n "$day" ] || day=$(awk -v now="$now" -v lag="$lag" "$READ_AWK"'
BEGIN { print substr(isotime(epoch(now) - lag * 86400), 1, 10) }')

# Running twice for one day is harmless: the second run finds the day
# already there and writes nothing.
if [ "$out" != - ] && [ -f "$out" ] &&
    awk -F '\t' -v day="$day" '
	$1 == "kotare-rollup/1" && $2 == day { found = 1; exit }
	END { exit !found }' "$out"; then
	exit 0
fi

readlog >"$tmp/log" || exit 1

# A record counts towards the day its report begins, whenever the report
# arrived.  Fields 16 and 17, own records passing DKIM and SPF, follow
# the fifteen of kotare-rollup/1 for the graph of own mail.
ROLLUP_AWK='
!kept() { next }
substr($8, 1, 10) != day { next }
$3 == "record" {
	c = $11 + 0
	d = tolower($15)
	dom[d] = 1
	v[d, 4] += c
	if ($13 == "pass" || $14 == "pass")
		v[d, 5] += c
	if ($13 == "pass")
		v[d, 6] += c
	if ($14 == "pass")
		v[d, 7] += c
	if ($20 == "own") {
		v[d, 8] += c
		if ($13 == "pass")
			v[d, 16] += c
		if ($14 == "pass")
			v[d, 17] += c
	} else if ($20 == "forwarded")
		v[d, 9] += c
	else if ($20 == "foreign")
		v[d, 10] += c
	if ($12 == "none")
		v[d, 11] += c
	else if ($12 == "quarantine")
		v[d, 12] += c
	else if ($12 == "reject")
		v[d, 13] += c
}
$3 == "tls" {
	d = tolower($11)
	dom[d] = 1
	v[d, 14] += $13
	v[d, 15] += $14
}
END {
	for (d in dom) {
		line = "kotare-rollup/1\t" day "\t" d
		for (i = 4; i <= 17; i++)
			line = line "\t" (v[d, i] + 0)
		print line | "sort"
	}
	close("sort")
}
'

awk -v day="$day" "$READ_AWK$ROLLUP_AWK" "$tmp/log" >"$tmp/rollup" ||
    exit 1
if [ "$out" = - ]; then
	cat "$tmp/rollup"
else
	cat "$tmp/rollup" >>"$out" || exit 1
fi
