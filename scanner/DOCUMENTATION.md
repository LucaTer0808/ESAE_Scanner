# Scanner

`ScanTarget(hosts, analyses, wg)` consumes hosts, registers each with the rate limiter, analyzes it, sends one populated `model.Analysis`, and unregisters the host. It calls `wg.Done()` when the worker exits.

For each host, the scanner probes TLS 1.3, 1.2, 1.1, and 1.0; cipher suites are analyzed for versions marked `TlsSuccess`. For other versions, cipher-suite preference is `Indeterminable`. TLS 1.3 groups are analyzed only if TLS 1.3 succeeds, without offered key shares. Large ClientHellos may be reset by a peer or intermediary, so version probes leave `key_share` empty.

Cipher suites and groups are found by repeated probes until no matching ServerHello arrives; this does not guarantee a complete list, and probe errors can leave partial results. TLS error behavior uses the highest version marked `TlsAbort` or `TlsDowngrade`. Cipher-suite behavior requires a successful version, an error-free analysis, and unlisted suites; group behavior requires nonempty, error-free results and unlisted groups. Otherwise behavior is `IndeterminableErrorBehavior`.

`main.go` starts the loader, writer, workers, and cleanup; it waits for workers, closes the output channel, stops cleanup, and waits for both. The writer emits one CSV row per analysis; see `writer/DOCUMENTATION.md` for columns and file ownership.
