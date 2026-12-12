# Analyzer

The analyzer answers questions about a host. Unlike the initial architectural idea, it sends the requests it needs itself. This adds coupling, but keeps the code readable.

Every probe sends one ClientHello (SNI set to the host's domain, all known supported groups, empty key-share list) to the host's IPv4 address on TCP port 443 and only evaluates the first ServerHello; the handshake is not completed. A TLS 1.3 HelloRetryRequest counts as a ServerHello.

Two errors mean that a probe produced no answer: `HostUnreachableError` (TCP connection failed) and `HandshakeTimeoutError` (no ServerHello before the deadline). Both are returned to the caller. An alert, reset, or connection close is an answer from the server and not an error.

## SupportedTLSVersions

`SupportedTLSVersions(host)` probes TLS 1.3, 1.2, 1.1, and 1.0 with all known cipher suites. It returns a map from each version to a `model.TlsResult` and the joined probe errors, each prefixed with its TLS version. The map always contains all four versions.

| Result | Meaning |
|---|---|
| `TlsSuccess` | The ServerHello selected the requested version. |
| `TlsDowngrade` | The ServerHello selected a different version. |
| `TlsAbort` | The server answered without a ServerHello (alert, reset, connection close). This does not prove missing support. |
| `TlsError` | The probe produced no answer; the cause is in the returned error. |

The negotiated version is `ServerHello.SupportedVersion` if it is non-zero, otherwise `ServerHello.Vers`, because TLS 1.3 keeps the legacy field at `0x0303`.

## AnalyseSupportedCipherSuites

`AnalyseSupportedCipherSuites(host, tlsVersion)` returns the cipher suites the host supports for one TLS version and its `model.CipherSuitePreference`. It is meant to be called only for versions that resulted in `TlsSuccess`.

The function offers all known cipher suites, records the one the server selects, and repeats the probe without the suites found so far. The enumeration ends when the server answers without a ServerHello or selects a different TLS version. The suites are returned in the order the server selected them.

After the first two suites are found, both are offered again in reversed order to determine the preference:

| Preference | Meaning |
|---|---|
| `ServerPreference` | The server selected the same suite as before, ignoring the client's order. |
| `ClientPreference` | The server selected the suite the client listed first. |
| `Indeterminable` | Fewer than two suites were found, or the preference probe got no usable ServerHello. |

The preference only describes the two suites the server selected first.

An error is returned together with the suites found so far, so the list may be incomplete. Besides the two probe errors, an `UnofferedCipherSuiteError` is returned if the server selects a suite that was not offered.

If the preference probe gets no usable ServerHello without an error, the enumeration stops with only two suites and no error.
