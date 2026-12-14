# Scanner

`ScanTarget(hosts, analyses, wg)` consumes hosts, registers each with the rate limiter, analyzes it, sends one populated `model.Analysis`, and unregisters the host. It calls `wg.Done()` when the worker exits.

For each host, the scanner probes TLS 1.3, 1.2, 1.1, and 1.0; cipher suites are analyzed for versions marked `TlsSuccess`. TLS 1.3 groups are analyzed only if TLS 1.3 succeeds, without offered key shares. Large ClientHellos may be reset by a peer or intermediary, so version probes leave `key_share` empty.

Error behavior is probed for the highest version marked `TlsAbort` or `TlsDowngrade`. Cipher-suite behavior uses the highest supported version with a complete enumeration and at least one unenumerated suite. Group behavior is tested only after a complete TLS 1.3 group enumeration that leaves unsupported groups to offer. When a probe is skipped, its field is `NoError`.

`main.go` starts the writer and workers, waits for every worker, closes the output channel, and waits for the writer. The writer emits one CSV row per analysis; see `writer/DOCUMENTATION.md` for the columns and file ownership.
