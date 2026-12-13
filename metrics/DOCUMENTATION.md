# Metrics

`metrics` counts how many ClientHellos have been sent per host. The counter is a package-level `map[model.Host]uint16`, protected by a `sync.Mutex`.

- `RecordClientHello(host)` increments the host's counter by one. Called by `connection.SendClientHello`.
- `TakeClientHelloCount(host)` returns the host's counter and removes its entry from the map. Called by `scanner.analyzeHostTLSSetup` after all analyses of a host.

Because the entry is deleted when it is taken, the map only holds hosts that are currently being scanned. A host whose counter is never taken stays in memory permanently.
