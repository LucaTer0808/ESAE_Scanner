# ESAE_Scanner
TLS scanner for the first assignment in Empirical Security Analysis & Engineering.

## Usage

Run with Go 1.27.4 or newer:

```sh
go run . \
  -file hosts.csv \
  -blocklist blocklist.csv \
  -output results.csv
```

All three paths are required. The input is a headerless CSV with exactly two fields per row: an IPv4 address and its domain, for example `192.0.2.1,example.com`. The blocklist is plain text with one IPv4 address or CIDR prefix per line; `#` starts a comment. Both input paths must be existing regular `.csv` files (the blocklist extension is required even though its contents are line-based).

The output path must end in `.csv`. An existing regular output file is truncated and overwritten. Keep the input, blocklist, and output paths distinct; lexical path aliases such as symlinks are not detected.

The default settings are 20 workers, 100 ClientHello requests per second globally, 2 per second per IPv4 address, 5-second dial timeout, 10-second handshake timeout, 3 attempts per request, and a 60-second limiter-cleanup interval. See [`cmd/DOCUMENTATION.md`](cmd/DOCUMENTATION.md) for all flags and validation details.

The output has one row per valid, unblocked host and includes TLS version results, cipher-suite and TLS 1.3 group analyses, error behavior, and the ClientHello count. List values are comma-joined inside a CSV field; use a CSV parser when reading the output.

Only scan systems you are authorized to test. Loader read, connection, and CSV write errors are logged and do not necessarily stop the run; output can therefore be incomplete. The final output-file close error is not currently checked.

## Authors
Jonas Pollpeter, Jakub Kovarik, Luca Nicolas Terfehr