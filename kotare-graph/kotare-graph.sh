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
# kotare-graph: draw SVG graphs from the kotare rollup log, with an
# index page.  See kotare-graph.8.

set -u
LC_ALL=C
export LC_ALL

usage() {
	echo "usage: kotare-graph [-i file] [-m months] -o directory" >&2
	exit 1
}

in=/var/log/kotare-rollup
months=13
dir=
while getopts i:m:o: c; do
	case $c in
	i) in=$OPTARG ;;
	m) months=$OPTARG ;;
	o) dir=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 0 ] && [ -n "$dir" ] || usage
case $months in
''|*[!0-9]*|0) usage ;;
esac
[ "$months" -le 1200 ] || usage
if [ ! -d "$dir" ]; then
	echo "kotare-graph: $dir: not a directory" >&2
	exit 1
fi

# The rollup log is read with its rotated copies, as the event log is.
log=$in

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

readlog >"$tmp/rollup" || exit 1

# Each file is written as .kotare-graph.<pid>.<name> and renamed once
# all are written; on failure the temporary files are removed.
part=.kotare-graph.$$.
trap 'rm -rf "$tmp"; rm -f "$dir/$part"*' EXIT

GRAPH_AWK='
# The plot area: 50 to 710 across, 25 to 210 down.
function x(dn) {
	return 50 + (dn - day0) * 660 / ndays
}
function esc(s) {
	gsub(/&/, "\\&amp;", s)
	gsub(/</, "\\&lt;", s)
	gsub(/>/, "\\&gt;", s)
	gsub(/"/, "\\&quot;", s)
	return s
}
function open(name, title,   f) {
	f = dir "/" part name
	files[++nfiles] = name
	printf "<?xml version=\"1.0\" encoding=\"us-ascii\"?>\n" >f
	printf "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"720\"" >f
	printf " height=\"240\" viewBox=\"0 0 720 240\"" >f
	printf " font-family=\"sans-serif\" font-size=\"11\">\n" >f
	printf "<rect width=\"720\" height=\"240\" fill=\"#ffffff\"/>\n" >f
	printf "<text x=\"50\" y=\"16\" font-size=\"13\">%s</text>\n",
	    esc(title) >f
	return f
}
# The frame, the top of the scale on the left, and a tick at the start
# of each month, labelled with its name, or the year in January.
function axes(f, top,   y, m, dn, xx, labels) {
	printf "<g stroke=\"#888888\" fill=\"none\">\n" >f
	printf "<rect x=\"50\" y=\"25\" width=\"660\" height=\"185\"/>\n" >f
	y = fy
	m = fm
	for (;;) {
		dn = civil(y, m, 1)
		if (dn > dayn)
			break
		xx = x(dn)
		printf "<line x1=\"%.1f\" y1=\"210\" x2=\"%.1f\" y2=\"215\"/>\n",
		    xx, xx >f
		labels = labels sprintf("<text x=\"%.1f\" y=\"228\">%s</text>\n",
		    xx + 2, m == 1 ? y : mon[m])
		if (++m > 12) {
			m = 1
			y++
		}
	}
	printf "</g>\n<g fill=\"#444444\">\n%s", labels >f
	printf "<text x=\"45\" y=\"33\" text-anchor=\"end\">%s</text>\n",
	    top >f
	printf "<text x=\"45\" y=\"210\" text-anchor=\"end\">0</text>\n" >f
	printf "</g>\n" >f
}
function legend(f, xx, colour, text) {
	printf "<rect x=\"%d\" y=\"7\" width=\"10\" height=\"10\"", xx >f
	printf " fill=\"%s\"/>\n", colour >f
	printf "<text x=\"%d\" y=\"16\">%s</text>\n", xx + 14, text >f
}
function finish(f) {
	printf "</svg>\n" >f
	close(f)
}
function bar(f, dn, y0, h, colour) {
	if (h <= 0)
		return
	printf "<rect x=\"%.2f\" y=\"%.2f\" width=\"%.2f\" height=\"%.2f\"",
	    x(dn), y0 - h, bw, h >f
	printf " fill=\"%s\"/>\n", colour >f
}
# A line through the days that have own mail, broken where one has none.
function line(f, d, field, colour,   dn, pts, n, xx, yy) {
	pts = ""
	for (dn = day0; dn <= dayn + 1; dn++) {
		if (dn <= dayn && (d, dn) in v8 && v8[d, dn] > 0) {
			n = field == 16 ? v16[d, dn] : v17[d, dn]
			xx = x(dn) + bw / 2
			yy = 210 - 185 * n / v8[d, dn]
			pts = pts sprintf(" %.2f,%.2f", xx, yy)
		} else if (pts != "" && index(substr(pts, 2), " ") == 0) {
			# A day on its own: a dot, since a line needs two.
			printf "<circle cx=\"%.2f\" cy=\"%.2f\" r=\"1.5\"", xx,
			    yy >f
			printf " fill=\"%s\"/>\n", colour >f
			pts = ""
		} else if (pts != "") {
			printf "<polyline fill=\"none\" stroke=\"%s\"", colour >f
			printf " stroke-width=\"1.5\" points=\"%s\"/>\n",
			    substr(pts, 2) >f
			pts = ""
		}
	}
}

BEGIN {
	FS = "\t"
	dir = ENVIRON["KOTARE_GRAPH_DIR"]
	part = ENVIRON["KOTARE_GRAPH_PART"]
	split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mon, " ")
	y = substr(now, 1, 4) + 0
	m = substr(now, 6, 2) + 0 - (months - 1)
	while (m < 1) {
		m += 12
		y--
	}
	fy = y
	fm = m
	day0 = civil(y, m, 1)
	dayn = int(epoch(now) / 86400)
	ndays = dayn - day0 + 1
	bw = 660 / ndays
}
$1 != "kotare-rollup/1" || NF < 15 { next }
$2 !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ { next }
# Domains become file names: nothing that could leave the directory, and
# room in 255 bytes for what is put before and after.
$3 !~ /^[a-z0-9][a-z0-9.-]*$/ || length($3) > 200 { next }
{
	dn = civil(substr($2, 1, 4) + 0, substr($2, 6, 2) + 0,
	    substr($2, 9, 2) + 0)
	if (dn < day0 || dn > dayn || ($3, dn) in v4)
		next
	d = $3
	if (!(d in seen)) {
		seen[d] = 1
		doms[++ndoms] = d
	}
	v4[d, dn] = $4 + 0
	v5[d, dn] = $5 + 0
	v8[d, dn] = $8 + 0
	own[d] += $8
	msgs[d] += $4 + $14 + $15
	v16[d, dn] = $16 + 0
	v17[d, dn] = $17 + 0
	v15[d, dn] = $15 + 0
	if ($14 + $15 > 0)
		tls[d] = 1
	if ($4 > max4[d])
		max4[d] = $4 + 0
	if ($15 > max15[d])
		max15[d] = $15 + 0
}
# Whether domain a comes before b in the choice of what to draw: most own
# mail first, then most of anything, then by name.
function before(a, b) {
	if (own[a] != own[b])
		return own[a] > own[b]
	if (msgs[a] != msgs[b])
		return msgs[a] > msgs[b]
	return a < b
}
END {
	# Reports can name any number of domains.  Twenty are drawn.
	for (i = 1; i <= 20 && ndoms > 20; i++) {
		for (j = i + 1; j <= ndoms; j++)
			if (before(doms[j], doms[i])) {
				t = doms[i]
				doms[i] = doms[j]
				doms[j] = t
			}
	}
	left = 0
	if (ndoms > 20) {
		left = ndoms - 20
		ndoms = 20
	}
	for (i = 2; i <= ndoms; i++)
		for (j = i; j > 1 && doms[j - 1] > doms[j]; j--) {
			t = doms[j]
			doms[j] = doms[j - 1]
			doms[j - 1] = t
		}
	since = substr(isotime(day0 * 86400), 1, 10)
	for (i = 1; i <= ndoms; i++) {
		d = doms[i]
		top = max4[d] > 0 ? max4[d] : 1
		f = open(d "-dmarc.svg", d ": messages a day, DMARC")
		axes(f, top)
		legend(f, 520, "#2e7d32", "pass")
		legend(f, 600, "#c62828", "fail")
		for (dn = day0; dn <= dayn; dn++)
			if ((d, dn) in v4) {
				h = 185 * v5[d, dn] / top
				bar(f, dn, 210, h, "#2e7d32")
				bar(f, dn, 210 - h,
				    185 * (v4[d, dn] - v5[d, dn]) / top, "#c62828")
			}
		finish(f)

		f = open(d "-own.svg", d ": own mail passing")
		axes(f, "100%")
		legend(f, 520, "#1565c0", "DKIM")
		legend(f, 600, "#ef6c00", "SPF")
		line(f, d, 16, "#1565c0")
		line(f, d, 17, "#ef6c00")
		finish(f)

		if (d in tls) {
			top = max15[d] > 0 ? max15[d] : 1
			f = open(d "-tls.svg", d ": failed TLS sessions a day")
			axes(f, top)
			for (dn = day0; dn <= dayn; dn++)
				if ((d, dn) in v15)
					bar(f, dn, 210, 185 * v15[d, dn] / top,
					    "#c62828")
			finish(f)
		}
	}

	f = dir "/" part "index.html"
	files[++nfiles] = "index.html"
	printf "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n" >f
	printf "<meta charset=\"us-ascii\">\n<title>kotare</title>\n" >f
	printf "</head>\n<body>\n<h1>kotare</h1>\n" >f
	printf "<p>From %s to %s.</p>\n", since, substr(now, 1, 10) >f
	if (ndoms == 0)
		printf "<p>No rollups in this period.</p>\n" >f
	for (i = 1; i <= ndoms; i++) {
		d = esc(doms[i])
		printf "<h2>%s</h2>\n", d >f
		printf "<p><img src=\"%s-dmarc.svg\" width=\"720\"", d >f
		printf " height=\"240\" alt=\"%s: DMARC\"></p>\n", d >f
		printf "<p><img src=\"%s-own.svg\" width=\"720\"", d >f
		printf " height=\"240\" alt=\"%s: own mail\"></p>\n", d >f
		if (doms[i] in tls) {
			printf "<p><img src=\"%s-tls.svg\" width=\"720\"", d >f
			printf " height=\"240\" alt=\"%s: TLS\"></p>\n", d >f
		}
	}
	if (left > 0)
		printf "<p>And %d more, not drawn.</p>\n", left >f
	printf "</body>\n</html>\n" >f
	close(f)
	for (i = 1; i <= nfiles; i++)
		print files[i]
}
'

# The directory goes through the environment: awk -v would take its
# backslashes as escapes.
KOTARE_GRAPH_DIR=$dir KOTARE_GRAPH_PART=$part \
    awk -v now="$now" -v months="$months" "$READ_AWK$GRAPH_AWK" \
    "$tmp/rollup" >"$dir/${part}list" || exit 1
while read -r f; do
	mv -f "$dir/$part$f" "$dir/$f" || exit 1
done <"$dir/${part}list"

# Remove what the last run drew and this one did not, and remember what
# this one drew.  Nothing else in the directory is touched.
if [ -f "$dir/.kotare-graph.files" ]; then
	sort "$dir/${part}list" >"$tmp/new"
	sort "$dir/.kotare-graph.files" | comm -23 - "$tmp/new" |
	    while read -r f; do
		case $f in
		*/*) ;;
		?*-dmarc.svg|?*-own.svg|?*-tls.svg) rm -f "$dir/$f" ;;
		esac
	done
fi
mv -f "$dir/${part}list" "$dir/.kotare-graph.files"
