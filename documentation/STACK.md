# Tech stack for ESAE_Scanner

The scanner is a highly I/O-driven application, and we want to profit from high concurrency. Go/Golang is a natural choice for this, because Goroutines and channels make it easy to run many network connections concurrently and to pass data between the stages of the scanner (see [STRUCTURE.md](./STRUCTURE.md)).

The TLS package of the Go standard library, `crypto/tls`, however, only allows limited customization of ClientHello messages. We therefore use the [uTLS library](https://github.com/refraction-networking/utls), a fork of `crypto/tls`. uTLS allows us to freely configure the ClientHello message to our demands while keeping the API and functionality of `crypto/tls`. In the scanner, uTLS is used by **builder.go** to build the ClientHello messages.