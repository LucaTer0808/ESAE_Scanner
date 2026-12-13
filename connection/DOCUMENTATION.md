# Connection

`SendClientHello` opens a TCP connection to the target's IPv4 address on port 443, applies the supplied ClientHello, and returns the first ServerHello. It does not complete or validate the TLS handshake; the error from applying the preset is currently ignored.

Before each dial, `SendClientHello` waits for the rate limiter to allow a request to the host's IP (see `limiter`).

The TCP dial timeout is 5 seconds and the handshake deadline is 10 seconds. A failed TCP dial is returned as `model.HostUnreachableError`; if no ServerHello was received before the handshake deadline, the error is returned as `model.HandshakeTimeoutError`. Other handshake errors are returned unchanged when no ServerHello was received.

If utls has recorded a ServerHello, it is returned without an error even if the remaining handshake failed. This lets the analyzers classify the initial server response without requiring a complete handshake.
