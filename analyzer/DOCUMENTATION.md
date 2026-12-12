# Analyzer

The analyzer is responsible for answering questions about a host. Unlike the initial architectural idea, the analyzer makes the requests it needs to answer each question itself. This introduces more coupling, but keeps the code more readable.

## SupportsTLSVersion

`SupportsTLSVersion(host, tlsVersion)` checks whether a host negotiates the requested TLS version. It accepts TLS 1.0, 1.1, 1.2, or 1.3, and returns a `model.TlsResult`.

The function first validates `tlsVersion` against `model.ValidTLSVersions`. An invalid value is a programming error: it is logged and terminates the process. It then builds a ClientHello using the host's domain for SNI, all known IANA cipher suites and supported groups, and an empty key-share list. The ClientHello is sent to the host's IPv4 address on TCP port 443.

The result describes what happened during that probe:

| Result | Meaning |
|---|---|
| `TlsSuccess` | A usable ServerHello selected the requested version. For TLS 1.3, a HelloRetryRequest also counts as success. |
| `TlsDowngrade` | A usable ServerHello selected a lower TLS version than requested. |
| `TlsAbort` | The TCP connection was established, but no usable ServerHello was returned, for example because of an alert, reset, or timeout. This does not prove that the host lacks support for the requested version. |
| `TlsUnreachable` | The TCP connection to port 443 could not be established, so no ClientHello was sent. |

For TLS 1.2 and older, the negotiated version is read from `ServerHello.Vers`. If `ServerHello.SupportedVersion` is non-zero, that value is used instead; TLS 1.3 uses the `supported_versions` extension while its legacy version field remains `0x0303`. A HelloRetryRequest is represented as a ServerHello, so its TLS 1.3 version is evaluated by the same logic.

The probe only classifies the initial ServerHello; it does not attempt to complete or validate the full TLS handshake. In particular, `TlsAbort` groups together several failure causes after TCP connection establishment, while `TlsUnreachable` specifically identifies a failed TCP connection.