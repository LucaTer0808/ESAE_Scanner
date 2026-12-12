# Scanner

`ScanTarget` reads hosts from its input channel, calls `SupportedTLSVersions`, and runs the cipher-suite analysis only for versions marked `TlsSuccess`. It then runs the TLS 1.3 group analysis twice per host: once without key shares and once with them.

The current integration is incomplete: group analysis is not gated on TLS 1.3 success; the version-analysis error and all locally collected cipher-suite/group results are discarded; and the scanner sends an empty `model.Analysis` for each host. `main.go` currently creates input and output channels but does not start scanner workers or consume results.

Large ClientHellos may be reset by a peer or intermediary. The version probes leave the `key_share` extension empty to keep those ClientHellos smaller.
