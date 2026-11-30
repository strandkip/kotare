# kotare

kotare processes the DMARC aggregate reports and SMTP TLS reports that
other mail operators send about mail from your domains.  It runs on
OpenBSD as an smtpd(8) delivery agent, writes a small event log with a
declared lifetime, and mails you only when something needs attention:
your own mail failing authentication, TLS failures, or a report it
cannot read.  A weekly digest and optional graphs cover the rest.

The name is the kōtare, Māori for the sacred kingfisher, a watchful
sentry; the word also named a pā's lookout platform.

## Status

Complete against its specification and under test on OpenBSD; not
yet released.  The event log format is `kotare/1`.

## Building

On OpenBSD, with the base system only:

    make
    doas make install

The regress suite also runs on Linux:

    cd regress && make test

## Installing

[pkg/README](pkg/README) walks through the rest: the `_kotare` user,
`kotare.conf`, smtpd, DNS, log rotation, cron and the graphs.

## Licence

ISC; see [LICENSE](LICENSE).

kotare is written mostly with an AI model. It is not settled whether
copyright applies to such code. Where it does, these are the terms, and
where it does not, nothing restricts its use: the end of LICENSE says
so. For that reason it is offered to OpenBSD as a port, with this disclosed,
and never proposed for the base system.
