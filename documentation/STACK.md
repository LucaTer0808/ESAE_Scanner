# Tech stack for ESAE_Scanner

Go provides goroutines and channels for concurrent network scanning. `main.go` starts the scanner workers with a `sync.WaitGroup` and rate limiting; result handling is not connected yet, see [STRUCTURE.md](./STRUCTURE.md).

The standard library's `crypto/tls` offers limited ClientHello customization. The project therefore uses [uTLS](https://github.com/refraction-networking/utls), a fork of `crypto/tls`, to configure ClientHello messages in the `builder` package. Analyzer functions use the `connection` package to send probes and inspect the initial server response.