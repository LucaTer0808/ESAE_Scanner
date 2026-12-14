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
| `-dial-timeout` | 5 | Seconds allowed to establish a TCP connection (must be > 0) |
| `-handshake-timeout` | 10 | Seconds to wait for a ServerHello (must be > 0) |
| `-max-retries` | 3 | Maximum attempts per request, including the first attempt (must be > 0) |

The input path must point to an existing regular `.csv` file; the blocklist path must point to an existing regular `.txt` file. The blocklist contents are plain text, with one IPv4 address or CIDR prefix per line; `#` starts a comment. The output path must use the `.csv` extension; an existing regular file is overwritten.

The input, blocklist, and output paths must be lexically distinct after conversion to absolute paths. Symlink and hard-link aliases are not detected. The output's parent directory must exist and be writable when the file is opened.
