# ESAE_Scanner
TLS scanner for the first assignment in Empirical Security Analysis & Engineering.

## Usage

```sh
go run . \
  -file hosts.csv \
  -blocklist blocklist.txt \
  -output results.csv
```

Scans IPv4 hosts from a headerless CSV (`IP,domain`); the blocklist is plain text with one IPv4 address or CIDR per line. Existing output CSV files are overwritten.

| Parameter | Default | Description |
|---|---:|---|
| `-file` | required | Input CSV path. |
| `-blocklist` | required | Blocklist path (must end in `.txt`). |
| `-output` | required | Output CSV path. |
| `-workers` | `20` | Number of scanner workers. |
| `-global-rate-limit` | `100` | ClientHello requests per second globally. |
| `-ip-rate-limit` | `2` | ClientHello requests per second per IP. |
| `-cleanup-interval` | `60` | Limiter cleanup interval in seconds. |
| `-dial-timeout` | `5` | TCP dial timeout in seconds. |
| `-handshake-timeout` | `10` | TLS ServerHello timeout in seconds. |
| `-max-retries` | `3` | Maximum attempts per request, including the first. |

## Evaluation and analysis scripts

### Usage

Requires Python 3. Run from the repository root:

```sh
python3 scripts/analyze_measurement.py \
  --targets group-2.csv \
  --blocklist blocklist.txt
```

| Argument      | Description                      |
|---------------|----------------------------------|
| `--targets`   | CSV file with the scan targets   |
| `--blocklist` | Blocklist file used for the scan |

## Authors
Jonas Pollpeter, Jakub Kovarik, Luca Nicolas Terfehr