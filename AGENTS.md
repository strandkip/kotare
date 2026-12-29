# kotare

Read the strandkip conventions first:
https://github.com/strandkip/conventions/blob/main/CONVENTIONS.md
This file covers only what is specific to kotare.

## What it is

An OpenSMTPD `mda` delivery agent for OpenBSD that turns DMARC aggregate
reports (RFC 7489 and RFC 9990) and SMTP TLS reports (RFC 8460) into a
versioned text event log, `kotare/1`, and mails an alert at ingest when
the operator's own mail fails.  Three consumers read the log: a weekly
digest, daily rollups and SVG graphs.

## Layout

    kotare/          kotare(8) and kotare.conf(5), C to style(9)
    kotare-digest/   POSIX sh and awk, with its manual
    kotare-rollup/   POSIX sh and awk, with its manual
    kotare-graph/    POSIX sh and awk, with its manual
    regress/         corpus, synthetic cases, expected output
    tools/           check-licence, copied from strandkip/conventions

## Decisions that shape the code

- One message per run; exit status is only ever 0 or 75.  smtpd treats
  anything else as permanent and would bounce the report.  An
  unparseable report exits 0 with a `parsefail` line.
- No state in kotare beyond its configuration and the log.  Consumers
  de-duplicate on kind, org and report ID, keeping the first copy.
- Parsing happens in a child restricted by `pledge("stdio")`, run
  twice per message: first to name the DKIM keys it needs, then, with
  the keys, to verify and parse.  The parent alone holds `dns`, to
  fetch the keys with getrrsetbyname_async(3); no process holds
  `inet`.  There is no imsg: nothing needs a two-way protocol.
- DKIM is verified by kotare itself (rsa-sha256 and ed25519-sha256,
  LibreSSL).  A message whose signature fails yields one `rejected` line
  and nothing else.  Test mode takes keys from a file (`-k`).
- Anyone can mail a report, so nothing one message holds sets how much
  is written: its reports together may add `limit log` to the event log
  (8M by default), it logs 50 parse failures and no more, and every
  list in the digest, and the graphs, stop at twenty and count the
  rest.  The one exception is parse failures by reason, since the
  reasons are kotare's own words.  A new list or a new kind of line
  needs its limit too.
- Alignment: d= and the From domain are equal, or one is a subdomain of
  the other.  Microsoft signs as notification.microsoft.com for From
  microsoft.com.
- XML elements are matched by local name; namespaces are ignored.
- Mail with no report in it is forwarded unchanged, apart from a leading
  `X-Kotare: no-report` header, to the `alert to` address by default.
- No per-selector alerts: Gmail reports Ed25519 signatures as failing.

## Test corpus

Real report messages contain the operator's address and his
correspondents' domains.  They are never committed as received.
`regress/tools/mkcase.sh` turns one into a public case: it keeps the
reporter's own headers, decodes every part (base64, gzip, zip, encoded
header words), passes the text through tui(1) from strandkip/tui to
pseudonymise addresses, domains, IPs and display names, checks a
private list of real names against the result, and signs it again with
the regress-only key in `regress/keys`, selector `kotare-regress`.  The
tui key and the check list stay outside the repository.  Scrubbing is
tui's job: if it misses something, fix tui, not mkcase.
`regress/corpus/README` lists what each case is and what was done.

## Building and testing

`make` builds with `bsd.prog.mk` on OpenBSD.  `make test` at the top,
or `make test` in `regress/` on any system, runs the suite.

## Review

`.github/workflows/review.yml` has Lumo review each pull request once,
when it is opened or marked ready, as strandkip/conventions decision
0011 describes. Check each finding against the code and answer it by
number before changing anything; add the label `review` to ask again.
Once every finding is answered, add the label `answered`: Lumo then
checks the answers against the code, once, and labels the pull
request `consensus` or `no-consensus` (decision 0012).
