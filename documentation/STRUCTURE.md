# ESAE_Scanner - Structural Outline

This document describes the current code structure. The component diagram is in [structure.puml](./structure.puml).

## `main.go` and `cmd`

`main.go` parses and validates the CLI arguments, opens the input and output files, loads the blocklist, and writes the CSV header. It starts the host loader, CSV writer, `cfg.Workers` scanner workers, and limiter cleanup goroutine. It waits for the workers, closes the output channel, signals and waits for cleanup, then waits for the writer to finish.

## `loader`

`LoadBlockList` reads IPv4 addresses and CIDR prefixes. `LoadHosts` streams valid, non-blocked IPv4/domain pairs from the input CSV into the host channel and closes it when finished. The loader logs malformed rows and read errors; an input read error can leave a partial scan.

## `scanner`

`ScanTarget` probes TLS versions, enumerates cipher suites for successful versions, and runs group analysis without key shares only when TLS 1.3 succeeds. Error-behavior probes cover the highest version marked `TlsAbort` or `TlsDowngrade`, the first eligible successful version for cipher suites (highest first), and TLS 1.3 groups. It sends a populated `model.Analysis` for each host to the output channel.

## `analyzer`, `builder`, and `connection`

Analyzer functions build probes through `builder.BuildClientHello` and send them through `connection.SendClientHello`. The analyzers evaluate the first ServerHello; no separate parser or full-handshake stage is used.

## `model`

The model package contains the host, configuration, blocklist, analysis result, IANA values, and probe result/error types shared by the other packages. `model.Analysis` stores the host, per-version TLS and cipher-suite results, TLS 1.3 group analysis, error behaviors, and ClientHello count.

## `writer`

`WriteHeaders` writes and flushes the CSV header to the file opened by `main.go`. `WriteToCSV` consumes analyses until the output channel closes and writes one CSV row per host. The caller waits for the writer before closing the file. CSV write failures are logged and can leave incomplete output.

The component diagram in [structure.puml](./structure.puml) shows the connected scan and output flow.
