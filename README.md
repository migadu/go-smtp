# go-smtp

[![Go Reference](https://pkg.go.dev/badge/github.com/migadu/go-smtp.svg)](https://pkg.go.dev/github.com/migadu/go-smtp)

An ESMTP client and server library written in Go.

This is a hard fork of [emersion/go-smtp], written by Simon Ser and its
contributors. It is maintained by Migadu-Mail GmbH and developed independently
of upstream, so the two are no longer kept in sync.

```sh
go get github.com/migadu/go-smtp
```

The package is still named `smtp`. To move from upstream, replace imports of
`github.com/emersion/go-smtp` with `github.com/migadu/go-smtp`.

## Features

* ESMTP client & server implementing [RFC 5321]
* Support for additional SMTP extensions such as [AUTH] and [PIPELINING]
* UTF-8 support for subject and message
* [LMTP] support

## Relationship with net/smtp

The Go standard library provides a SMTP client implementation in `net/smtp`.
However `net/smtp` is frozen: it's not getting any new features. go-smtp
provides a server implementation and a number of client improvements.

## Contributing

Report issues and send pull requests to [migadu/go-smtp], not to upstream.

## Licence

MIT, see [LICENSE](LICENSE). The original code is by Simon Ser and the
go-smtp contributors; changes in this fork are by Migadu-Mail GmbH.

[emersion/go-smtp]: https://github.com/emersion/go-smtp
[migadu/go-smtp]: https://github.com/migadu/go-smtp
[RFC 5321]: https://tools.ietf.org/html/rfc5321
[AUTH]: https://tools.ietf.org/html/rfc4954
[PIPELINING]: https://tools.ietf.org/html/rfc2920
[LMTP]: https://tools.ietf.org/html/rfc2033
