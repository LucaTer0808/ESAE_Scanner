# Limiter

`limiter` throttles ClientHello requests so the scanner does not overload individual hosts or the network. It uses `golang.org/x/time/rate` token buckets.

- Global limit: `-global-rate-limit` requests per second across all hosts.
- Per-IP limit: `-ip-rate-limit` requests per second for each IPv4 address.

`EnableRateLimiting(cfg)` sets up the limiter once; later calls are ignored. Workers call `Register(host)` before scanning and `Unregister(host)` afterwards. `Wait(ctx, ip)` blocks until both the per-IP and global limits allow a request. `connection.SendClientHello` calls it before every dial.

`Cleanup(done, interval)` runs in its own goroutine and removes per-IP entries with no registered workers and a full token bucket every `-cleanup-interval` seconds. It stops when `done` is closed.
