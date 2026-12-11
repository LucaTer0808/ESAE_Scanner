# Errors in Implementation

When the ClientHellos were too large to fit in one TCP package, downgrading failed and instead the connection was reset by peer. When checking for the version, we leave the key_share extension empty.

# connection.go
The connection.go file is used to configure and build the TCP connection to the client to be scanned. Since this is A TLS Scanner, we make the assumption of Port 443 being the only relevant port to us. Since most values are hardcoded, the only reason for a potential error is when a TCP connection can not be established to the client. We differ from the original Task by introducing a 4th type besides success, abort and downgrade: unreachable, that is returned when scanning the target was not possible.
