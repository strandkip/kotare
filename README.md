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

Not yet usable.  This tree is a skeleton: kotare(8) defers every
message, and the consumers print that they are not written.  The
design is in the requirements and functional specification, which will
move into this repository as the code arrives.

## Building

On OpenBSD, with the base system only:

    make
    doas make install

The regress suite also runs on Linux:

    cd regress && make test

## Licence

ISC; see [LICENSE](LICENSE).

kotare is written mostly with an AI model.  It is not settled whether
copyright applies to such code; where it does, these are the terms.
For that reason it is offered to OpenBSD as a port, with this disclosed,
and never proposed for the base system.
