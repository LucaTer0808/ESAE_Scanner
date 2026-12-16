# Analyzer

Analyzers build and send their own probes. Each probe targets the host's IPv4 address on TCP port 443, uses its domain as SNI, and inspects the first ServerHello without completing the handshake. A TLS 1.3 HelloRetryRequest is also represented as a ServerHello.

`HostUnreachableError` reports a failed TCP connection; `HandshakeTimeoutError` reports no ServerHello before the deadline. Alerts, resets, and closes end enumeration without either error; the error-behavior analysis distinguishes them.

## SupportedTLSVersions

`SupportedTLSVersions(host)` probes TLS 1.3, 1.2, 1.1, and 1.0 using `model.CipherSuitesForTLSVersion`. TLS 1.3 offers all known suites so a server can answer with a lower version; TLS 1.2 and lower offer only `model.AllTLS12OrLowerCipherSuites`. The function returns a result for each version.

| Result | Meaning |
|---|---|
| `TlsSuccess` | The ServerHello selected the requested version. |
| `TlsDowngrade` | The ServerHello selected a different version. |
| `TlsAbort` | The server answered without a ServerHello. This does not prove missing support. |
| `TlsError` | The probe produced no answer (unreachable host or handshake timeout). |

The negotiated version is `ServerHello.SupportedVersion` when non-zero, otherwise `ServerHello.Vers`. TLS 1.3 keeps the legacy field at `0x0303`.

## AnalyzeSupportedCipherSuites

`AnalyzeSupportedCipherSuites(host, tlsVersion)` returns the supported suites for one TLS version and a `model.Preference`. Call it for versions that returned `TlsSuccess`.

It offers the suites from `model.CipherSuitesForTLSVersion`, then repeats the probe without suites already found. The selected suites are returned in server-selection order. After the first two are found, it offers them in reverse order to classify preference:

| Preference | Meaning |
|---|---|
| `ServerPreference` | The server selects the same suite despite the changed offer order. |
| `ClientPreference` | The server selects the suite listed first. |
| `Indeterminable` | Fewer than two suites were found, or the preference probe got no usable ServerHello. |

The preference describes only the first two selected suites. Errors are returned with the suites found so far, which may be incomplete. These include probe errors and `UnofferedCipherSuiteError` if the server selects a suite that was not offered. If the preference probe gets no usable ServerHello without an error, enumeration stops with two suites and no error.

## AnalyzeSupportedGroups

`AnalyzeSupportedGroups(host, sendKeyShareGroups)` enumerates supported TLS 1.3 groups and returns a `model.Preference`. It uses `SelectedGroup` for a HelloRetryRequest or `ServerShare.Group` for a regular ServerHello.

Run it once with `sendKeyShareGroups` false and once with it true to compare selection order with and without offered key shares. Preference is determined from the first two selected groups using the same meanings as above. Errors are returned with the groups found so far; `UnofferedGroupError` reports a group selected outside the current offer.

## Error behavior

These probes return a `model.ErrorBehavior`; callers provide values expected to be unsupported, and the analyzer does not verify that assumption.

| Function | Probe |
|---|---|
| `AnalyzeUnsupportedTLSVersion(host, tlsVersion)` | Offers the version with `supported_versions` restricted to it. |
| `AnalyzeUnsupportedCipherSuite(host, tlsVersion, cipherSuites)` | Offers only the given suites for a supported version. |
| `AnalyzeUnsupportedGroup(host, groups)` | Offers only the given groups in a TLS 1.3 ClientHello, with `supported_versions` restricted to TLS 1.3. |

| Behavior | Meaning |
|---|---|
| `IgnoreErrorBehavior` | The server answered with a ServerHello anyway. |
| `TLSErrorBehavior` | The server sent a TLS alert. |
| `TCPErrorBehavior` | The server closed or reset the connection without an alert (`TCPErrors`). |
| `UnrelatedError` | None of the above, e.g. timeout or unreachable host. |
| `NoError` | Reserved for a completed probe without a classified error. |
| `IndeterminableErrorBehavior` | The scanner could not run a meaningful probe because prerequisites were missing. |

## SCSV support

`AnalyzeSCSVSupport(host, versions)` checks if there a given host supports two or more versions of TLS and is thus vulnerable to downgrading attacks. If two or more versions are detected, 
the second highest is used together with the fallback SCSV suite to check correct downgrade handling of the host. 

| Result | Meaning |
|---|---|
| `Supported` | The server sent the correct tls alert (inappropriate fallback). |
| `Unsupported` | The server accepted the downgraded handshake. |
| `Indeterminate` | The handshake did not succeed due to reasons other than the correct alert. |
