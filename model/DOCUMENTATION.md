# Model

`model` holds the shared types and constants used across all packages.

- `Configuration`: parsed CLI settings (workers, paths, rate limits, cleanup interval, dial and handshake timeouts in seconds, and maximum request attempts).
- `Host`: an IPv4 address and domain to scan.
- `Blocklist`: blocked IPs and prefixes. `NewBlocklist()` creates an empty one; `IsBlocked(addr)` checks an address.
- `Analysis`, `TlsResult`, `Preference`, `ErrorBehavior`: analysis results.
- `HostUnreachableError`, `HandshakeTimeoutError`: scan error types.
- Cipher suite, group, and TLS version definitions, plus IANA name mappings (`iana.go`).
