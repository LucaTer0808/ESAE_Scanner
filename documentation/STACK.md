# Tech stack for ESAE_Scanner

Go provides goroutines and channels for concurrent network scanning. `main.go` connects the host loader, scanner workers, rate limiter, cleanup goroutine, and CSV writer; see [STRUCTURE.md](./STRUCTURE.md) for the pipeline.

The standard library's `crypto/tls` offers limited ClientHello customization. The project therefore uses [uTLS](https://github.com/refraction-networking/utls), a fork of `crypto/tls`, to configure ClientHello messages in the `builder` package. Analyzer functions use the `connection` package to send probes and inspect the initial server response.