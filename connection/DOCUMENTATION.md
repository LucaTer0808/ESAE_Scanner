# Connection

`SendClientHello` opens a TCP connection to the target's IPv4 address on port 443, applies the supplied ClientHello, and returns the first ServerHello. It does not require the full TLS handshake to complete; errors from applying the preset and setting the connection deadline are currently ignored.

Before each dial, `SendClientHello` waits for the rate limiter to allow a request to the host's IP (see `limiter`).

The TCP dial timeout and handshake deadline are configured in seconds with `-dial-timeout` and `-handshake-timeout` (defaults: 5 and 10 seconds). A failed TCP dial is returned as `model.HostUnreachableError`; if the deadline was set and no ServerHello arrived before it expired, the error is returned as `model.HandshakeTimeoutError`. Other handshake errors are returned unchanged when no ServerHello was received.

A request is attempted up to `-max-retries` times total (default: 3, including the first attempt); another attempt is made only after an error.

If utls has recorded a ServerHello, it is returned without an error even if the remaining handshake failed. This lets the analyzers classify the initial server response without requiring a complete handshake.
