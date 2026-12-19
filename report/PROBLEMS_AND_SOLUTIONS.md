# Problem and Solutions
## ClientHello size due to key_share extension
- In first implementation, we used the key_share extension and added all common key_share groups see [here](../model/utls_supported_key_share_groups.go)
- Necessary parameters were computed for all the groups leading to a bloated ClientHello some servers were unable to process. We decided to work without the key_share extension.

## Issues with Cipher Suite selection
- In first implementation, when scanning TLS1.3, we also offered older cipher suite from TLS1.2 and prior, which led to some servers rejecting ClientHellos with cipher suites that even contained valid TLS1.3 cipher siutes. We do not clearly know, why servers behaved that way.
- We decided to, for each version, only offer cipher suites that are supported according to the standard
