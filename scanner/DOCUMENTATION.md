# Scanner

`ScanTarget` reads hosts from its input channel, registers each host with the rate limiter (see `limiter`), and calls `SupportedTLSVersions`. It analyzes cipher suites only for versions marked `TlsSuccess`, and runs group analysis without key shares only when TLS 1.3 succeeds.

It then probes error behavior for the highest version marked `TlsAbort` or `TlsDowngrade`, for cipher suites at the first eligible successful version in descending order, and for groups under TLS 1.3. The latter two probes are skipped if their enumeration is incomplete or leaves no candidates; a skipped probe yields `NoError`. Probe results are not stored; the scanner sends an empty `model.Analysis` for each host. `main.go` creates channels but does not start scanner workers or consume results.

Large ClientHellos may be reset by a peer or intermediary. The version probes leave the `key_share` extension empty to keep those ClientHellos smaller.
