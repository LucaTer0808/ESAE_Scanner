# Tech stack for ESAE_Scanner

Go provides goroutines and channels for concurrent network scanning. The current `main.go` creates the host and result channels but does not yet start scanner workers or connect result handling; see [STRUCTURE.md](./STRUCTURE.md).

The standard library's `crypto/tls` offers limited ClientHello customization. The project therefore uses [uTLS](https://github.com/refraction-networking/utls), a fork of `crypto/tls`, to configure ClientHello messages in the `builder` package. Analyzer functions use the `connection` package to send probes and inspect the initial server response.