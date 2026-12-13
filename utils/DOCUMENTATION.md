# Utils

`utils` contains small helpers shared by the other packages.

- `Difference[T](aSet, bSet)`: returns the entries of `aSet` that are not in `bSet`.
- `NegotiatedVersion(serverHello)`: returns the negotiated TLS version. It uses `SupportedVersion` when set, otherwise the legacy `Vers` field, because TLS 1.3 keeps `Vers` at `0x0303`.
