# Cmd

`cmd` parses and validates the command-line flags into a `model.Configuration`. `ProcessCliArgs()` returns an error if any check fails.

| Flag | Default | Description |
|---|---|---|
| `-file` | none (required) | CSV input file with `ip,domain` rows |
| `-output` | none (required) | CSV output file |
| `-blocklist` | none (required) | Blocklist file with IPs and prefixes |
| `-workers` | 20 | Number of workers (must be > 0) |
| `-global-rate-limit` | 100 | Global ClientHello requests per second (must be > 0) |
| `-ip-rate-limit` | 2 | ClientHello requests per second per IP (must be > 0) |
| `-cleanup-interval` | 60 | Seconds between limiter cleanup runs (must be > 0) |

The input file path must point to an existing `.csv` file.
