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
# kotare-digest: summarise the kotare event log over the last few days,
# to standard output or by mail.  See kotare-digest.8.

set -u
LC_ALL=C
export LC_ALL

usage() {
	echo "usage: kotare-digest [-H] [-d days] [-g directory] [-l log]" \
	    "[-s days] [-t address]" >&2
	exit 1
}

days=7
graphs=
html=0
log=/var/log/kotare
silence=7
to=
while getopts Hd:g:l:s:t: c; do
	case $c in
	H) html=1 ;;
	d) days=$OPTARG ;;
	g) graphs=$OPTARG ;;
	l) log=$OPTARG ;;
	s) silence=$OPTARG ;;
	t) to=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 0 ] || usage
for n in "$days" "$silence"; do
	case $n in
	''|*[!0-9]*) usage ;;
	esac
done
case $to in
-*|*[[:space:][:cntrl:]]*) usage ;;
esac
# The graphs go only in the HTML.
[ -z "$graphs" ] || [ "$html" = 1 ] || usage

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

readlog >"$tmp/log" || exit 1

DIGEST_AWK='
BEGIN {
	start = isotime(epoch(now) - days * 86400)
	quiet = isotime(epoch(now) - silence * 86400)
}
!kept() { next }
$3 == "report" && $2 <= now {
	org = $6
	nreports[org]++
	if (!(org in lastreport) || $2 > lastreport[org])
		lastreport[org] = $2
}
$2 < start || $2 > now { next }
$3 == "report" {
	reports++
	verdict[$18]++
	if ($18 != "pass")
		badverdict[$6 SUBSEP $18]++
	if (pbegin == "" || $8 < pbegin)
		pbegin = $8
	if ($9 > pend)
		pend = $9
	n = split($10, a, "@")
	if (n == 2)
		reporterdom[tolower(a[2])] = 1
}
$3 == "record" {
	c = $11 + 0
	messages += c
	day = substr($2, 1, 10)
	if ($13 == "pass" || $14 == "pass")
		daypass[day] += c
	else
		dayfail[day] += c
	d = tolower($15)
	dmsg[d] += c
	if ($13 == "pass" || $14 == "pass")
		ddmarc[d] += c
	if ($13 == "pass")
		ddkim[d] += c
	if ($14 == "pass")
		dspf[d] += c
	dclass[d, $20] += c
	if ($20 == "foreign" || $20 == "forwarded")
		src[$20, $10 "\t" $15 "\t" $12] += c
	if ($20 == "own" && $18 != "-") {
		n = split($18, items, ",")
		for (i = 1; i <= n; i++) {
			m = split(items[i], p, "/")
			if (m != 3)
				continue
			r = p[3] == "pass" || p[3] == "fail" ? p[3] : "other"
			k = short($6, 64) ", " short(p[1], 64) "/" \
			    short(p[2], 64)
			sig[k] += c
			sigc[k, r] += c
		}
	}
}
$3 == "tls" {
	tlsdom[$11] += $13 + $14
	tlsok[$11] += $13
	tlsfail[$11] += $14
	anytls = 1
}
$3 == "tlsfail" {
	tlstype[$10 "\t" $11] += $15
}
$3 == "parsefail" && $5 == "no-report" {
	noreport++
	nr[noreport] = $0
}
$3 == "parsefail" && $5 != "no-report" {
	failreason[$5]++
	problems = 1
}
$3 == "rejected" {
	rejected[++nrejected] = $0
	problems = 1
}
$3 == "alert" {
	alerts[++nalerts] = $0
	problems = 1
}

function pct(n, d) {
	return d > 0 ? sprintf("%d%%", int(100 * n / d + 0.5)) : "-"
}
function plural(n, one, many) {
	return n == 1 ? n " " one : n " " many
}
# The digest is written as records that the renderers below lay out:
# T the title, H a heading, L a line, C the column labels of the rows
# that follow, R a row.  L, C and R carry the plain-text line first and,
# for C and R, the cells after it.  GH and G, the caption and bars of a
# chart, and I, an image, are for HTML only.  Fields are separated by
# tabs.
function head(t) {
	print "H\t" t
}
function line(t) {
	print "L\t  " t
}
# Names come from reports, so none is shown longer than n characters, and
# no list is longer than twenty.
function short(s, n) {
	return length(s) > n ? substr(s, 1, n - 3) "..." : s
}
function earlier(n, what) {
	if (n > 20)
		line(what ": " (n - 20) " more before these")
}
function more(n) {
	if (n > 0)
		line("and " n " more")
}
# Put in keep the twenty keys of cnt with the largest counts, then the
# first by name, and return how many are left out.
function pick(cnt, keep,   k, n, i, best) {
	for (k in keep)
		delete keep[k]
	n = 0
	for (k in cnt)
		n++
	for (i = 1; i <= 20 && i <= n; i++) {
		best = ""
		for (k in cnt)
			if (!(k in keep) && (best == "" ||
			    cnt[k] + 0 > cnt[best] + 0 ||
			    (cnt[k] + 0 == cnt[best] + 0 && k "" < best "")))
				best = k
		keep[best] = 1
	}
	return n > 20 ? n - 20 : 0
}

# The twenty largest sources of a class, most messages first, then by
# address.  Picked by selection: there are seldom many.
function top(class,   k, s, n, i, j, best, key, cnt, used, f) {
	n = 0
	for (k in src) {
		split(k, s, SUBSEP)
		if (s[1] == class) {
			key[++n] = s[2]
			cnt[n] = src[k]
		}
	}
	if (n == 0) {
		line("None.")
		return
	}
	printf "C\t  %8s  %-39s %-24s %s\tsource IP\tmessages\theader From" \
	    "\tdisposition\n", "messages", "source IP", "header From",
	    "disposition"
	for (i = 1; i <= 20 && i <= n; i++) {
		best = 0
		for (j = 1; j <= n; j++) {
			if (j in used)
				continue
			if (best == 0 || cnt[j] > cnt[best] ||
			    (cnt[j] == cnt[best] && key[j] < key[best]))
				best = j
		}
		used[best] = 1
		split(key[best], f, "\t")
		f[2] = short(f[2], 64)
		printf "R\t  %8d  %-39s %-24s %s\t%s\t%d\t%s\t%s\n", cnt[best],
		    f[1], f[2], f[3], f[1], cnt[best], f[2], f[3]
	}
}

END {
	print "T\tkotare digest, " start " to " now "\t" start "\t" now
	head("Summary")
	if (reports == 0 && noreport == 0 && !problems)
		line("Nothing was received in this period.")
	t = sprintf("%s, %s covered", plural(reports + 0, "report",
	    "reports"), plural(messages + 0, "message", "messages"))
	if (reports > 0)
		t = t sprintf(", for %s to %s", pbegin, pend)
	line(t)
	for (v in verdict)
		printf "L\t  DKIM %s: %s\n", v,
		    plural(verdict[v], "report", "reports") | "sort"
	close("sort")

	# Messages a day, by DMARC result, for the HTML only.
	if (messages > 0) {
		print "GH\tMessages a day, by the day kotare received the report"
		max = 0
		for (e = epoch(substr(start, 1, 10) "T00:00:00Z");
		    e <= epoch(now); e += 86400) {
			day = substr(isotime(e), 1, 10)
			if (daypass[day] + dayfail[day] > max)
				max = daypass[day] + dayfail[day]
		}
		for (e = epoch(substr(start, 1, 10) "T00:00:00Z");
		    e <= epoch(now); e += 86400) {
			day = substr(isotime(e), 1, 10)
			printf "G\t%s\t%d\t%d\t%d\n", day, daypass[day],
			    dayfail[day], max
		}
	}

	head("By header From domain")
	w = 6
	nd = 0
	left = pick(dmsg, keep)
	for (d in keep) {
		nd++
		if (length(short(d, 64)) > w)
			w = length(short(d, 64))
	}
	if (nd == 0)
		line("None.")
	else
		printf "C\t  %-" w "s %9s %5s %5s %5s %9s %9s %9s\tdomain" \
		    "\tmessages\tDMARC\tDKIM\tSPF\town\tforwarded\tforeign\n",
		    "domain", "messages", "DMARC", "DKIM", "SPF", "own",
		    "forwarded", "foreign"
	for (d in keep)
		printf "R\t  %-" w "s %9d %5s %5s %5s %9d %9d %9d" \
		    "\t%s\t%d\t%s\t%s\t%s\t%d\t%d\t%d\n",
		    short(d, 64), dmsg[d],
		    pct(ddmarc[d], dmsg[d]), pct(ddkim[d], dmsg[d]),
		    pct(dspf[d], dmsg[d]), dclass[d, "own"],
		    dclass[d, "forwarded"], dclass[d, "foreign"],
		    short(d, 64), dmsg[d], pct(ddmarc[d], dmsg[d]),
		    pct(ddkim[d], dmsg[d]), pct(dspf[d], dmsg[d]),
		    dclass[d, "own"], dclass[d, "forwarded"],
		    dclass[d, "foreign"] | "sort"
	close("sort")
	more(left)

	head("Largest foreign sources")
	top("foreign")
	head("Largest forwarded sources")
	top("forwarded")

	head("TLS")
	if (!anytls)
		line("No TLS reports.")
	left = pick(tlsdom, keep)
	for (d in keep)
		printf "L\t  %s: %s, %s failed\n", short(d, 64),
		    plural(tlsok[d], "successful session", "successful sessions"),
		    tlsfail[d] | "sort"
	close("sort")
	more(left)
	left = pick(tlstype, keep)
	for (k in keep) {
		split(k, s, "\t")
		printf "L\t  %s failures, %s: %d\n", short(s[1], 64),
		    short(s[2], 64), tlstype[k] | "sort"
	}
	close("sort")
	more(left)

	head("Problems")
	if (!problems)
		line("None.")
	for (r in failreason)
		printf "L\t  parsefail %s: %d\n", r, failreason[r] | "sort"
	close("sort")
	# The latest twenty of each.
	earlier(nrejected, "rejected")
	for (i = nrejected > 20 ? nrejected - 19 : 1; i <= nrejected; i++) {
		split(rejected[i], f, "\t")
		line(sprintf("rejected %s, %s, signed by %s, Message-ID %s",
		    f[2], f[5], short(f[6], 64), short(f[8], 200)))
	}
	earlier(nalerts, "alert")
	for (i = nalerts > 20 ? nalerts - 19 : 1; i <= nalerts; i++) {
		split(alerts[i], f, "\t")
		line(sprintf("alert %s, %s, to %s", f[2], short(f[7], 400),
		    f[6]))
	}

	head("Forwarded mail with no report")
	line(plural(noreport + 0, "message", "messages"))
	left = 0
	for (i = 1; i <= noreport; i++) {
		split(nr[i], f, "\t")
		n = split(f[9], a, "@")
		if (n == 2 && (tolower(a[2]) in reporterdom) && ++left <= 20)
			line(sprintf("%s from %s, Message-ID %s", f[2],
			    short(f[9], 100), short(f[8], 200)))
	}
	more(left - 20)

	head("Silent reporters")
	# Those with the most reports in the log, if there are many.
	any = 0
	for (o in lastreport)
		if (lastreport[o] < quiet) {
			silent[o] = nreports[o]
			any = 1
		}
	left = pick(silent, keep)
	for (o in keep)
		printf "L\t  %s, last report %s\n", short(o, 64),
		    lastreport[o] | "sort"
	close("sort")
	more(left)
	if (!any)
		line("None.")

	head("Reports not verified")
	any = 0
	left = pick(badverdict, keep)
	for (k in keep) {
		split(k, s, SUBSEP)
		printf "L\t  %s: %s %s\n", short(s[1], 64),
		    plural(badverdict[k], "report", "reports"), s[2] | "sort"
		any = 1
	}
	close("sort")
	more(left)
	if (!any)
		line("None.")

	head("Own-mail signatures")
	any = 0
	left = pick(sig, keep)
	for (k in keep) {
		t = sprintf("%s: %d pass, %d fail", k, sigc[k, "pass"],
		    sigc[k, "fail"])
		if (sigc[k, "other"] > 0)
			t = t sprintf(", %d other", sigc[k, "other"])
		print "L\t  " t | "sort"
		any = 1
	}
	close("sort")
	more(left)
	if (!any)
		line("None.")
}
'

# The digest as plain text: the first field of each record.
TEXT_AWK='
BEGIN { FS = "\t" }
$1 == "GH" || $1 == "G" || $1 == "I" { next }
$1 == "H" { print "" }
{ print $2 }
'

# The digest as HTML for a mail reader, a phone first: no wide tables.
# Each row becomes a block naming its first cell, with the others after
# it.  Inline styles, as many mail readers drop style sheets.
HTML_AWK='
BEGIN {
	FS = "\t"
	box = "margin:6px 0;padding:6px 8px;background:#f2f2f2;" \
	    "border-radius:6px"
}
function esc(s) {
	gsub(/&/, "\\&amp;", s)
	gsub(/</, "\\&lt;", s)
	gsub(/>/, "\\&gt;", s)
	gsub(/"/, "\\&quot;", s)
	return s
}
function strip(s) {
	sub(/^ +/, "", s)
	return s
}
inchart && $1 != "G" {
	print "</table>"
	inchart = 0
}
$1 == "T" {
	print "<!DOCTYPE html>"
	print "<html><head><meta charset=\"us-ascii\">"
	print "<meta name=\"viewport\" content=\"width=device-width\">"
	print "<title>" esc($2) "</title></head>"
	print "<body style=\"margin:0;padding:12px;color:#222;" \
	    "font-family:-apple-system,Helvetica,Arial,sans-serif;" \
	    "font-size:15px;line-height:1.4\">"
	print "<div style=\"max-width:40em;margin:0 auto\">"
	print "<h1 style=\"font-size:20px;margin:0\">kotare digest</h1>"
	print "<p style=\"margin:2px 0;color:#666\">" esc($3) " to " \
	    esc($4) "</p>"
}
$1 == "H" {
	print "<h2 style=\"font-size:17px;margin:20px 0 6px;" \
	    "border-bottom:1px solid #ccc\">" esc($2) "</h2>"
}
$1 == "L" {
	print "<p style=\"margin:4px 0\">" esc(strip($2)) "</p>"
}
$1 == "GH" {
	print "<p style=\"margin:10px 0 4px;color:#555\">" esc($2) \
	    " (green DMARC pass, red not)</p>"
	print "<table style=\"width:100%;border-collapse:collapse;" \
	    "font-size:13px\">"
}
$1 == "G" {
	p = $5 > 0 ? int(100 * $3 / $5 + 0.5) : 0
	f = $5 > 0 ? int(100 * $4 / $5 + 0.5) : 0
	print "<tr><td style=\"width:5.5em;padding:1px 6px 1px 0;" \
	    "white-space:nowrap\">" esc(substr($2, 6)) "</td>"
	printf "<td style=\"padding:1px 0\">"
	if (p > 0)
		printf "<span style=\"display:inline-block;height:12px;" \
		    "width:%d%%;background:#2e8b57\"></span>", p
	if (f > 0)
		printf "<span style=\"display:inline-block;height:12px;" \
		    "width:%d%%;background:#c0392b\"></span>", f
	print "</td><td style=\"width:3em;text-align:right;" \
	    "padding:1px 0 1px 6px\">" ($3 + $4) "</td></tr>"
	inchart = 1
	next
}
$1 == "I" {
	print "<p style=\"margin:8px 0\"><img src=\"" esc(src $2 sfx) \
	    "\" alt=\"" esc($2) "\" style=\"max-width:100%;height:auto\">" \
	    "</p>"
}
$1 == "C" {
	nl = NF
	for (i = 3; i <= NF; i++)
		label[i] = $i
}
$1 == "R" {
	print "<div style=\"" box "\"><b>" esc($3) "</b><br>"
	t = ""
	for (i = 4; i <= NF; i++) {
		if (t != "")
			t = t " &middot; "
		l = label[i]
		if ($i == "1")
			sub(/s$/, "", l)
		if ($i ~ /^([0-9]+%?|-)$/)
			t = t esc($i) " " esc(l)
		else
			t = t esc(label[i]) " " esc($i)
	}
	print "<span style=\"color:#555\">" t "</span></div>"
}
END {
	if (inchart)
		print "</table>"
	print "</div></body></html>"
}
'

# Quoted-printable (RFC 2045), for lines of any length.  Plain ASCII
# needs only "=" encoded; any other byte, as an SVG named with -g may
# hold, is encoded one character at a time.  An encoded line never has
# "=_", which the boundary relies on.
QP_AWK='
BEGIN {
	for (i = 1; i < 256; i++)
		hex[sprintf("%c", i)] = sprintf("=%02X", i)
}
{
	s = $0
	if (s ~ /^[\t -~]*$/)
		gsub(/=/, "=3D", s)
	else {
		t = ""
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (c == "=" || (c != "\t" && c !~ /[ -~]/))
				t = t hex[c]
			else
				t = t c
		}
		s = t
	}
	while (length(s) > 75) {
		n = 75
		if (substr(s, n - 1, 1) == "=")
			n -= 2
		else if (substr(s, n, 1) == "=")
			n -= 1
		print substr(s, 1, n) "="
		s = substr(s, n + 1)
	}
	if (s ~ /[ \t]$/)
		s = substr(s, 1, length(s) - 1) \
		    (substr(s, length(s)) == " " ? "=20" : "=09")
	print s
}
'

awk -v now="$now" -v days="$days" -v silence="$silence" \
    "$READ_AWK$DIGEST_AWK" "$tmp/log" >"$tmp/records" || exit 1
awk "$TEXT_AWK" "$tmp/records" >"$tmp/digest" || exit 1

# The graphs kotare-graph drew, for the HTML only: the SVG files in the
# directory named with -g, by name.  Names that are not plain are left
# out, as they go into headers.
: >"$tmp/svgs"
if [ -n "$graphs" ]; then
	# The digest matters more than its graphs: without the directory
	# it goes without them, and says so.
	if [ ! -d "$graphs" ]; then
		echo "kotare-digest: $graphs: not a directory;" \
		    "no graphs" >&2
		graphs=
	elif [ ! -r "$graphs" ] || [ ! -x "$graphs" ]; then
		echo "kotare-digest: $graphs: cannot read; no graphs" >&2
		graphs=
	fi
	for f in "$graphs"/*.svg; do
		[ -f "$f" ] || continue
		n=${f##*/}
		case $n in
		*[!A-Za-z0-9._-]*) continue ;;
		esac
		echo "$n"
	done | sort >"$tmp/allsvgs"
	# As many as kotare-graph draws: twenty domains, three each.
	sed -n '1,60p' "$tmp/allsvgs" >"$tmp/svgs"
fi
cp "$tmp/records" "$tmp/hrecords"
if [ -s "$tmp/svgs" ]; then
	printf 'H\tGraphs\n' >>"$tmp/hrecords"
	sed 's/^/I	/' "$tmp/svgs" >>"$tmp/hrecords"
	sed '1,60d' "$tmp/allsvgs" | awk 'END {
		if (NR > 0)
			print "L\t  and " NR " more"
	}' >>"$tmp/hrecords"
fi

if [ -z "$to" ]; then
	if [ "$html" = 1 ]; then
		awk -v src="${graphs:+$graphs/}" "$HTML_AWK" "$tmp/hrecords" ||
		    exit 1
	else
		cat "$tmp/digest"
	fi
	exit
fi
if [ "$html" = 0 ]; then
	{
		printf 'To: %s\n' "$to"
		printf 'Subject: kotare digest to %s\n' "$now"
		printf 'Auto-Submitted: auto-generated\n'
		printf 'Content-Type: text/plain; charset=us-ascii\n\n'
		cat "$tmp/digest"
	} | "${KOTARE_SENDMAIL:-/usr/sbin/sendmail}" -oi -- "$to" || exit 1
	exit 0
fi
awk -v src=cid: -v sfx=@kotare "$HTML_AWK" "$tmp/hrecords" | awk "$QP_AWK" \
    >"$tmp/html" || exit 1
while read -r n; do
	awk "$QP_AWK" "$graphs/$n" >"$tmp/$n.qp" || exit 1
done <"$tmp/svgs"

# Quoted-printable never has "=_", so only the text part can hold the
# boundary, and it is checked.
b="=_kotare_$(cat "$tmp/digest" "$tmp/html" | cksum | cut -d ' ' -f 1)"
if grep -q -F -- "$b" "$tmp/digest"; then
	echo "kotare-digest: boundary $b found in the digest" >&2
	exit 1
fi
{
	printf 'To: %s\n' "$to"
	printf 'Subject: kotare digest to %s\n' "$now"
	printf 'Auto-Submitted: auto-generated\n'
	printf 'MIME-Version: 1.0\n'
	printf 'Content-Type: multipart/alternative; boundary="%s.a"\n\n' "$b"
	printf -- '--%s.a\n' "$b"
	printf 'Content-Type: text/plain; charset=us-ascii\n\n'
	cat "$tmp/digest"
	printf -- '\n--%s.a\n' "$b"
	if [ -s "$tmp/svgs" ]; then
		printf 'Content-Type: multipart/related; type="text/html";'
		printf ' boundary="%s.r"\n\n' "$b"
		printf -- '--%s.r\n' "$b"
	fi
	printf 'Content-Type: text/html; charset=us-ascii\n'
	printf 'Content-Transfer-Encoding: quoted-printable\n\n'
	cat "$tmp/html"
	while read -r n; do
		printf -- '\n--%s.r\n' "$b"
		printf 'Content-Type: image/svg+xml; name="%s"\n' "$n"
		printf 'Content-Transfer-Encoding: quoted-printable\n'
		printf 'Content-ID: <%s@kotare>\n' "$n"
		printf 'Content-Disposition: inline; filename="%s"\n\n' "$n"
		cat "$tmp/$n.qp"
	done <"$tmp/svgs"
	if [ -s "$tmp/svgs" ]; then
		printf -- '\n--%s.r--\n' "$b"
	fi
	printf -- '\n--%s.a--\n' "$b"
} | "${KOTARE_SENDMAIL:-/usr/sbin/sendmail}" -oi -- "$to" || exit 1
