# Errors in Implementation

When the ClientHellos were too large to fit in one TCP package, downgrading failed and instead the connection was reset by peer. When checking for the version, we leave the key_share extension empty.
