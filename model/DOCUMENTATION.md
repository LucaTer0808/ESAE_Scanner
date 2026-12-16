# Model

`model` holds the shared types and constants used across all packages.

- `Configuration`: parsed CLI settings (workers, paths, rate limits, cleanup interval, dial and handshake timeouts in seconds, and maximum request attempts including the first attempt).
- `Host`: an IPv4 address and domain to scan.
- `Blocklist`: blocked IPs and prefixes. `NewBlocklist()` creates an empty one; `IsBlocked(addr)` checks an address.
- `Analysis`: host identity, per-version TLS and cipher-suite results, TLS 1.3 group analysis, error behaviors, and ClientHello count.
- `TlsResult`, `Preference`, `ErrorBehavior`: result and classification values used by `Analysis`.
- `IndeterminableErrorBehavior` marks error-behavior analyses that could not be meaningfully run.
- `HostUnreachableError`, `HandshakeTimeoutError`, `UnofferedCipherSuiteError`, `UnofferedGroupError`: scan/analyzer error types.
- Cipher suite, group, and TLS version definitions, plus IANA name mappings (`iana.go`).
- `SCSVSupport`: Indicates the possible states of SCSV support.
