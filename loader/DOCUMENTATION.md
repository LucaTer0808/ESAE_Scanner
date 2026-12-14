# Loader

`LoadBlockList(path)` reads the blocklist before scanning. `LoadHosts(in, blocklist, inputChan)` streams valid, unblocked hosts from an already-open input file to the workers. `main.go` owns and closes that file.

## Blocklist

The blocklist is read as plain text, one IPv4 address or IPv4 CIDR prefix per line. Whitespace is trimmed and `#` starts a comment, including inline comments. Prefixes are masked before storage. Invalid entries (including IPv6) are logged and ignored; an open or read error is returned, and the scan does not start.

```text
# private networks
10.0.0.0/8
192.0.2.7/24 # stored as 192.0.2.0/24
203.0.113.5
```

The CLI requires the blocklist path to end in `.csv`, although its contents are line-based rather than CSV.

## Host input

`LoadHosts` expects a headerless CSV with exactly two fields per row: IPv4 address and domain. It trims both values, accepts only IPv4 addresses, and considers a domain valid if it contains a dot (this is not full DNS-name validation). Blocked hosts are skipped without a per-row log; invalid rows are logged and counted.

Malformed CSV records are skipped. A non-parse read error is logged and stops loading; hosts already sent are still scanned, so the resulting output may be partial while the process continues. The loader logs totals for sent, invalid, and blocked rows.

The function is the sole sender and closes `inputChan` on return. Sending blocks when the channel is full until workers consume a host. A header such as `ip,domain` is treated as an invalid data row, not as a header.