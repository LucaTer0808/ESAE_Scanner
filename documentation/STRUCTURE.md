# ESAE_Scanner - Structural Outline

This document describes the current code structure. The component diagram is in [structure.puml](./structure.puml).

## `main.go` and `cmd`

`main.go` parses and validates command-line arguments, loads the blocklist, creates buffered input and output channels, starts the host loader and `cfg.Workers` scanner workers, and waits until they finish. Nothing reads the output channel yet, and no CSV output is written.

## `loader`

`LoadBlockList` reads IPv4 addresses and CIDR prefixes. `LoadHosts` streams valid, non-blocked IPv4/domain pairs from the input CSV into the host channel and closes it when finished.

## `scanner`

`ScanTarget` probes TLS versions, enumerates cipher suites for successful versions, and runs group analysis without key shares only when TLS 1.3 succeeds. Error-behavior probes cover the highest version marked `TlsAbort` or `TlsDowngrade`, the first eligible successful version for cipher suites (highest first), and TLS 1.3 groups. Probe results are discarded and an empty `model.Analysis` is sent.

## `analyzer`, `builder`, and `connection`

Analyzer functions build probes through `builder.BuildClientHello` and send them through `connection.SendClientHello`. The analyzers evaluate the first ServerHello; no separate parser or full-handshake stage is used.

## `model`

The model package contains the host, configuration, blocklist, analysis result, IANA values, and probe result/error types shared by the other packages. `model.Analysis` is currently empty.

There is no output writer in the current code. Rendering [structure.puml](./structure.puml) shows the existing components; the output side is not connected yet.
