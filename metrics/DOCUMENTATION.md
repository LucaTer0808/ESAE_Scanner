# Metrics

`metrics` tracks ClientHellos per host and the total number of processed targets.

- `RecordClientHello(host)` increments a mutex-protected per-host counter; `TakeClientHelloCount(host)` returns and removes it.
- `TargetsProcessed` is an `atomic.Int64`, incremented by `scanner.ScanTarget` after submitting each analysis to the output channel. It counts processed targets, not confirmed CSV writes.

The per-host map only retains entries for hosts whose counts have not yet been taken.
