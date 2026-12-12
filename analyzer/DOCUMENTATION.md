# Analyzer

Analyzers build and send their own probes. Each probe targets the host's IPv4 address on TCP port 443, uses its domain as SNI, and inspects the first ServerHello without completing the handshake. A TLS 1.3 HelloRetryRequest is also represented as a ServerHello.

`HostUnreachableError` reports a failed TCP connection; `HandshakeTimeoutError` reports no ServerHello before the deadline. Alerts, resets, and connection closes end an enumeration without either error.

## SupportedTLSVersions

`SupportedTLSVersions(host)` probes TLS 1.3, 1.2, 1.1, and 1.0. The TLS 1.3 probe offers all known suites so a server without TLS 1.3 can still answer with a lower version; probes for TLS 1.2 and lower offer only suites for those versions. It returns a result for each version and joins probe errors, prefixing each with its TLS version.

| Result | Meaning |
|---|---|
| `TlsSuccess` | The ServerHello selected the requested version. |
| `TlsDowngrade` | The ServerHello selected a different version. |
| `TlsAbort` | The server answered without a ServerHello. This does not prove missing support. |
| `TlsError` | The probe produced no answer; the cause is in the returned error. |

The negotiated version is `ServerHello.SupportedVersion` when non-zero, otherwise `ServerHello.Vers`. TLS 1.3 keeps the legacy field at `0x0303`.

## AnalyseSupportedCipherSuites

`AnalyseSupportedCipherSuites(host, tlsVersion)` returns the supported suites for one TLS version and a `model.Preference`. Call it for versions that returned `TlsSuccess`. TLS 1.3 probes use `model.AllTLS13CipherSuites`; TLS 1.2 and lower use `model.AllTLS12OrLowerCipherSuites`.

It offers the suites assigned to the requested version, then repeats the probe without suites already found. The selected suites are returned in server-selection order. After the first two are found, it offers them in reverse order to classify preference:

| Preference | Meaning |
|---|---|
| `ServerPreference` | The server selects the same suite despite the changed offer order. |
| `ClientPreference` | The server selects the suite listed first. |
| `Indeterminable` | Fewer than two suites were found, or the preference probe got no usable ServerHello. |

The preference describes only the first two selected suites. Errors are returned with the suites found so far, which may be incomplete. These include probe errors and `UnofferedCipherSuiteError` if the server selects a suite that was not offered. If the preference probe gets no usable ServerHello without an error, enumeration stops with two suites and no error.

## AnalyseSupportedGroups

`AnalyseSupportedGroups(host, sendKeyShareGroups)` enumerates supported TLS 1.3 groups and returns a `model.Preference`. It offers `model.AllTLS13CipherSuites` and uses `SelectedGroup` for a HelloRetryRequest or `ServerShare.Group` for a regular ServerHello.

Run it once with `sendKeyShareGroups` false and once with it true to compare selection order with and without offered key shares. Preference is determined from the first two selected groups using the same meanings as above. Errors are returned with the groups found so far; `UnofferedGroupError` reports a group selected outside the current offer.
