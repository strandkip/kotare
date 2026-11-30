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
	echo "usage: kotare-digest [-d days] [-l log] [-s days] [-t address]" >&2
	exit 1
}

days=7
log=/var/log/kotare
silence=7
to=
while getopts d:l:s:t: c; do
	case $c in
	d) days=$OPTARG ;;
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
	d = tolower($15)
	dom[d] = 1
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
			sig[$6 ", " p[1] "/" p[2]] = 1
			sigc[$6 ", " p[1] "/" p[2], r] += c
		}
	}
}
$3 == "tls" {
	tlsdom[$11] = 1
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
		print "  None."
		return
	}
	printf "  %8s  %-39s %-24s %s\n", "messages", "source IP",
	    "header From", "disposition"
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
		printf "  %8d  %-39s %-24s %s\n", cnt[best], f[1], f[2], f[3]
	}
}

END {
	print "kotare digest, " start " to " now
	print ""
	print "Summary"
	if (reports == 0 && noreport == 0 && !problems)
		print "  Nothing was received in this period."
	printf "  %s, %s covered", plural(reports + 0, "report", "reports"),
	    plural(messages + 0, "message", "messages")
	if (reports > 0)
		printf ", for %s to %s", pbegin, pend
	print ""
	for (v in verdict)
		printf "  DKIM %s: %s\n", v,
		    plural(verdict[v], "report", "reports") | "sort"
	close("sort")

	print ""
	print "By header From domain"
	w = 6
	nd = 0
	for (d in dom) {
		nd++
		if (length(d) > w)
			w = length(d)
	}
	if (nd == 0)
		print "  None."
	else
		printf "  %-" w "s %9s %5s %5s %5s %9s %9s %9s\n", "domain",
		    "messages", "DMARC", "DKIM", "SPF", "own", "forwarded",
		    "foreign"
	for (d in dom)
		printf "  %-" w "s %9d %5s %5s %5s %9d %9d %9d\n", d, dmsg[d],
		    pct(ddmarc[d], dmsg[d]), pct(ddkim[d], dmsg[d]),
		    pct(dspf[d], dmsg[d]), dclass[d, "own"],
		    dclass[d, "forwarded"], dclass[d, "foreign"] | "sort"
	close("sort")

	print ""
	print "Largest foreign sources"
	top("foreign")
	print ""
	print "Largest forwarded sources"
	top("forwarded")

	print ""
	print "TLS"
	if (!anytls)
		print "  No TLS reports."
	for (d in tlsdom)
		printf "  %s: %s, %s failed\n", d,
		    plural(tlsok[d], "successful session", "successful sessions"),
		    tlsfail[d] | "sort"
	close("sort")
	for (k in tlstype) {
		split(k, s, "\t")
		printf "  %s failures, %s: %d\n", s[1], s[2], tlstype[k] | "sort"
	}
	close("sort")

	print ""
	print "Problems"
	if (!problems)
		print "  None."
	for (r in failreason)
		printf "  parsefail %s: %d\n", r, failreason[r] | "sort"
	close("sort")
	for (i = 1; i <= nrejected; i++) {
		split(rejected[i], f, "\t")
		printf "  rejected %s, %s, signed by %s, Message-ID %s\n",
		    f[2], f[5], f[6], f[8]
	}
	for (i = 1; i <= nalerts; i++) {
		split(alerts[i], f, "\t")
		printf "  alert %s, %s, to %s\n", f[2], f[7], f[6]
	}

	print ""
	print "Forwarded mail with no report"
	printf "  %s\n", plural(noreport + 0, "message", "messages")
	for (i = 1; i <= noreport; i++) {
		split(nr[i], f, "\t")
		n = split(f[9], a, "@")
		if (n == 2 && (tolower(a[2]) in reporterdom))
			printf "  %s from %s, Message-ID %s\n", f[2], f[9], f[8]
	}

	print ""
	print "Silent reporters"
	any = 0
	for (o in lastreport)
		if (lastreport[o] < quiet) {
			printf "  %s, last report %s\n", o, lastreport[o] | "sort"
			any = 1
		}
	close("sort")
	if (!any)
		print "  None."

	print ""
	print "Reports not verified"
	any = 0
	for (k in badverdict) {
		split(k, s, SUBSEP)
		printf "  %s: %s %s\n", s[1],
		    plural(badverdict[k], "report", "reports"), s[2] | "sort"
		any = 1
	}
	close("sort")
	if (!any)
		print "  None."

	print ""
	print "Own-mail signatures"
	any = 0
	for (k in sig) {
		printf "  %s: %d pass, %d fail", k, sigc[k, "pass"],
		    sigc[k, "fail"] | "sort"
		if (sigc[k, "other"] > 0)
			printf ", %d other", sigc[k, "other"] | "sort"
		print "" | "sort"
		any = 1
	}
	close("sort")
	if (!any)
		print "  None."
}
'

awk -v now="$now" -v days="$days" -v silence="$silence" \
    "$READ_AWK$DIGEST_AWK" "$tmp/log" >"$tmp/digest" || exit 1

if [ -z "$to" ]; then
	cat "$tmp/digest"
	exit
fi
{
	printf 'To: %s\n' "$to"
	printf 'Subject: kotare digest to %s\n' "$now"
	printf 'Auto-Submitted: auto-generated\n'
	printf 'Content-Type: text/plain; charset=us-ascii\n\n'
	cat "$tmp/digest"
} | "${KOTARE_SENDMAIL:-/usr/sbin/sendmail}" -oi -- "$to" || exit 1
