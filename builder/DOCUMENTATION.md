# Builder.go - Building the ClientHello

`BuildClientHello` assembles the `utls.ClientHelloSpec` for one request. This document explains why the builder is designed the way it is; the exact fields and extensions can be read from the code.

## Why build the ClientHello from scratch

The utls presets imitate a browser or Go itself and bring their own cipher suites, groups and extensions. For the analysis, the scanner has to decide exactly what is offered to the server, so nothing is inherited from a preset.

The builder only describes the ClientHello. Sending it and reading the answer is not its job, because utls cannot complete a handshake for most of the cipher suites and groups that the scanner offers.

## Why only a few parameters

Only the values that are varied during the analysis are parameters: the server name, the TLS version, the cipher suites, the groups and whether key shares are sent. Everything else is fixed inside the builder, so that two requests differ only in what is being tested and a differing answer has only one possible cause.

- **Minimum version (TLS 1.0)**: It is never sent to the server and only makes utls reject answers below it. SSL is not of interest, so TLS 1.0 is the lowest value that still lets every TLS downgrade through.
- **Compression and point formats (`0`)**: `0` is the only value that is valid for all versions from TLS 1.0 to TLS 1.3.
- **Signature algorithms (all named IANA values plus the TLS 1.2 pairs for DSA and SHA-224)**: They are not part of the analysis, but a narrow list would stop a server from selecting cipher suites that need a missing scheme. The list is therefore as broad as possible and identical for every request.

The builder does not validate empty cipher-suite or server-name values, or unknown TLS versions. Callers are responsible for supplying values appropriate to the probe.

## Why TLS 1.3 offers all versions

For TLS 1.3 the `supported_versions` extension lists TLS 1.3 down to TLS 1.0. If it only contained TLS 1.3, a server that knows the extension but does not support TLS 1.3 would have to abort and could not downgrade, which is one of the behaviours to be observed. TLS 1.3 comes first, because RFC 8446 demands the list to be ordered by preference.

For the older versions the extension is not sent, so the server only sees the version field of the ClientHello.

Unsupported-version probes and the TLS 1.3 unsupported-group probe restrict `supported_versions` after building. For TLS 1.2 and lower, the extension is appended because the builder omits it.

## Why key shares are optional

Without key shares, a TLS 1.3 server answers with a HelloRetryRequest that names the group it selects on its own. This is the cleaner way to enumerate groups, because a key share that is already present can influence the choice of the server. It also keeps the ClientHello small.

With key shares, they are only sent for groups that are also offered in `supported_groups`, as RFC 8446 demands, and only for the few groups utls can generate keys for.

## Why empty groups are allowed

A ClientHello without groups is valid for TLS 1.0 to TLS 1.2. For TLS 1.3 it is invalid and serves as a deliberate test of the error behavior of a server. In that case `key_share` is left out as well, so that an error can be attributed to the missing groups and not to a key share without a matching group.
