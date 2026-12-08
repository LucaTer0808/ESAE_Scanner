# Loader.go - Procesing the Input File

The loader.go module is responsible for processing the input file as a .csv, the blocklist as a .txt, building a Host object containing of IP and Domain, if the target is not present on the blocklist, and sends it through the input channel.

The module exposes two functions, which are called in this order by **main.go**:

1. `LoadBlockList` reads the blocklist file once and builds a `model.Blocklist` from it.
2. `LoadHosts` runs as a Goroutine, streams the input file and sends every valid, non-blocked target as a `model.Host` into the input channel.

## Models

### model.Host
Represents one target of the scan and is the element type of the input channel.

| Field    | Type     | Description                                                                 |
|----------|----------|-----------------------------------------------------------------------------|
| `IPv4`   | `string` | The IPv4 address of the target in its canonical dotted-decimal form.         |
| `Domain` | `string` | The domain name belonging to the target, with surrounding whitespace removed. |

### model.Blocklist
Holds all targets that must not be scanned. It is created with `model.NewBlocklist()`, which initializes both fields so that they can be used right away.

| Field      | Type                      | Description                                             |
|------------|---------------------------|---------------------------------------------------------|
| `IPs`      | `map[netip.Addr]struct{}` | Set of single blocked IPv4 addresses.                   |
| `Prefixes` | `[]netip.Prefix`          | List of blocked IPv4 networks in CIDR notation.         |

The method `IsBlocked(addr netip.Addr) bool` first looks the address up in `IPs`, which takes constant time. Only if the address is not found there, it iterates over `Prefixes` and checks whether one of the networks contains the address. It returns `true` as soon as one match is found.

### model.Configuration
The loader does not use the configuration itself, but it receives its parameters from it: `FilePath` is passed to `LoadHosts` as the input path, `BlocklistPath` is passed to `LoadBlockList` and `Workers` determines the capacity of the input channel (`Workers * 4`).

## LoadBlockList

```go
func LoadBlockList(path string) (model.Blocklist, error)
```

After taking a look at the blocklist, we decided to distinguish between two kinds of entries: single IPv4 addresses and IPv4 networks in CIDR notation. The file is read line by line with a `bufio.Scanner` and each line is processed as follows:

1. Everything after a `#` is treated as a comment and removed. This works for whole comment lines as well as for comments at the end of an entry.
2. Surrounding whitespace is removed. If the line is empty afterwards, it is skipped.
3. If the line is a single IPv4 address, e.g. `192.0.2.1`, it is added to `IPs`.
4. Otherwise, if the line is an IPv4 network, e.g. `192.0.2.0/24`, it is added to `Prefixes`. The prefix is masked beforehand, so `192.0.2.7/24` is stored as `192.0.2.0/24`.
5. Every other non-empty line, including IPv6 addresses and IPv6 networks, is ignored and logged with its line number.

Example of a valid blocklist:

```
# private networks
10.0.0.0/8
192.168.0.0/16   # inline comment
203.0.113.5
```

If the file cannot be opened, the function returns an empty blocklist together with an error and **main.go** terminates the program. This way a scan is never started without the blocklist being applied.

## LoadHosts

```go
func LoadHosts(inputPath string, blocklist *model.Blocklist, inputChan chan<- model.Host)
```

The input file is expected to be a CSV file without a header, where each row consists of exactly two fields: the IPv4 address and the domain.

```
192.0.2.1,example.com
198.51.100.7,example.org
```

The file is not loaded into memory as a whole. Instead, it is read row by row through a `csv.Reader` on top of a buffered reader with a buffer size of 64 KiB. For each row the following steps are executed:

1. Surrounding whitespace is removed from both fields.
2. The first field is parsed as an IP address. If it is not a valid IPv4 address, a message containing the line counter is logged and the row is skipped. This also applies to IPv6 addresses.
3. The domain is checked with `isValidDomain`, which only requires the domain to contain at least one `.`. If it is invalid, a message containing the line counter is logged and the row is skipped.
4. The address is checked against the blocklist with `IsBlocked`. If it is blocked, it is skipped without a per-row log message and is included in the final blocked count.
5. Otherwise, a `model.Host` is sent into the input channel and the sent-host count is incremented.

At the end of processing, `LoadHosts` logs a summary with the number of hosts sent, invalid rows, and blocked addresses. Invalid rows include malformed CSV rows, invalid IPv4 addresses, and invalid domains. The summary is logged after normal completion or an irreversible read error, but not when the input file cannot be opened.

Sending into the input channel blocks once the channel has reached its capacity. Reading the input file is therefore paused until a worker takes a host out of the channel.

### Error Handling

| Situation                                              | Behaviour                                                                                   |
|--------------------------------------------------------|---------------------------------------------------------------------------------------------|
| The input file cannot be opened                        | The error is logged and the input channel is closed without any host being sent.            |
| A row is malformed CSV, e.g. wrong number of fields    | The row is skipped and a message containing the line counter is logged; it counts as invalid. |
| Any other error occurs while reading                   | The error is logged and reading stops. All hosts sent until this point are still scanned; a summary is logged. |
| The IP is invalid or not IPv4                          | The row is skipped and a message containing the line counter is logged; it counts as invalid. |
| The domain is invalid                                  | The row is skipped and a message containing the line counter is logged; it counts as invalid. |
| The IP is on the blocklist                             | The row is skipped without a per-row log message and included in the final blocked count.    |

Since a header row such as `ip,domain` does not contain a valid IPv4 address, it is skipped like any other invalid row, produces a log message, and contributes to the invalid-row count.

### Closing the Channel

`LoadHosts` is the only sender on the input channel and is therefore responsible for closing it. This is done with a `defer` at the very beginning of the function, so the channel is closed in every case: when the end of the file is reached, when the file cannot be opened and when an irreversible read error occurs. The closed channel signals to the workers that no further hosts will arrive.

## Notes

- The command line arguments are validated in **cmd.go**, which currently requires the input file as well as the blocklist file to exist and to end in `.csv`. The content of the blocklist is nevertheless read as plain text with one entry per line.
- `LoadBlockList` does not check the error of the scanner after the loop. A read error in the middle of the file therefore results in a blocklist that only contains the entries read until that point.
- The tuning values used by the loader, namely the capacity of the input channel (`Workers * 4`) and the buffer size of the reader (64 KiB), are based on best practices we found during our research. We did not benchmark or test these values ourselves, so they are not guaranteed to be optimal for this scanner.