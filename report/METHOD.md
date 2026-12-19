# Methodology of the scanner
## Design
### General structure
- Scanner written in Go/Golang due to its built-in support for concurrency and thread safety
- Since a TLS scanner is highly I/O-bound, picking a language or framework with native concurrency support offers great benefits for the overall structure and performance
- Custom ClientHellos were built using the uTLS library, a fork from Gos TLS library from the standard library. uTLS was specifically build for that purpose, making it an obvious choice for that usecase.

- Application starts in main.go in the main method and begins with processing the CLI arguments.
- User can, besides input, blocklist and output file path, configure the number of worker sending CHs concurrently, both the rate limiting for global and IP level scale, the values for DialTimeout and HandshakeTimeout as well as the maximum number of CHs sent to a client that cannot be reached on the first try and the time interval in which the clean up worker runs.
- More on that later. The file paths are required, all other values are optional and can be left out to select the default configuration. All CLI arguments are validated, e.g. the number of workers of course musn't be smaller than 1
- After processing CLI args, the blocklist is read and stored in memory entirely. We of course cannot read the blocklist gradually since for each CH we sent we have to be entirely sure that we know the whole content of the blocklist.
- Two channels are created: the inputChannel in which ip,domain pairs are stored and the ouptut channel containing the finished analysis for each pair. Size is set to #workers x 4. No further evaluation on size was done, we want to keep all worker busy at all times and having 4 jobs to do per worker seems like a reasonable value.
- We then start one goroutine to sequentially read the input CSV file line by line, build the ip,domain-pairs and store them in the input channel. If the channel reached its maximum capacity, the csv reader goroutine is paused to ensure low memory footprint since we dont want to store the whole input file in RAM. This might be terribly overengineered, but we want the scanner to be able to process files much larger than the ones given in the assignment.
- All configurations from the CLI args are applied, the desired number of workers doing the actual scanning are started, the writer thread consuming the analysis from the output channel and writing it to our output csv is initiated and a cleanup thread for our rate limiter is started as well.

### File loading
#### Blocklist loading
- Blocklist is loaded entirely upfront. The only two supported formats are IPv4 addresses and IPv4 prefixes, which, if valid, are then appended to the blocklist.

#### Input file loading
- Reads the input csv linewise, excludes all lines not containing valid IP,domain pairs and all lines containing an IP address matching an IP address or a prefix from the blocklist. All other lines are converted into processable IP,domain-pairs and added to the input channel.

### Scanning
- Actual scanning is done by configurable number of worker threads.
- Each thread consumes IP,domain-pair from input channel and starts analysis for it

#### TLS Versions
- ClientHello with the desired TLS version is sent, downgrading is allowed. CipherSuites for the corresponding versions are included in the ClientHello along with all groups to ensure the server can both pick a Cipher suite and a group to its liking and not abort because of that.
- If a correct ServerHello with our prefered version as the selected version returns, we count that as success.
- If a ServerHello with a lower selected version returns, we count that as downgrade.
- If no ServerHello at all returns and the underlying error was due to the host beeing unreachable or the Handshake timimg out, we count that as an Error.
- In all other cases, we count the result as abort.

#### Cipher Suite
- For each TLS version that was determined to be supported, we analyze the supported Cipher Suites.
- We start by offering all CipherSuites that can be supported by each TLS version and then incrementally remove the selected CipherSuite from the list of offered CipherSuites for the next requests until no correct ServerHello is returned, the list is empty or the server wrongfully selected a CipherSuites we did not offer.
- If at least two supported CipherSuites were found, we constructed a separate ClientHello with only the first two found CipherSuites in reversed order.
- If the server now deviated from its selection and chooses the the 2nd CipherSuite, we derive that it supports the client preference, therefore making the resulting collection of CipherSuites a set rather than a list.
- If the analysis of the supported CipherSuite was not finished successfully, we also include the resulting error in our analysis.
- If a list of cipher suites appears in the analysis and the error field is empty, thie implies that the analysis finished successfully.
- The main reason for an incomplete analysis was that handshakes started timing out, maybe due to server-side rait limiting.
- List of cipher suites was taken from IANA.
- Every cipher suite starting wiht TLS_ is selected as long as it does not end with _SCSV.
- If the name contains _WIHT_, due to the naming convention of TLS1.2 and prior, we count it as a TLS1.2 or prior cipher suite.
- If _WITH_ is not part of the name, we cound it as TLS1.3, effectively giving us the original 5 suported suites as well as the recent additions to the standard.

#### Supported groups
- If the host supports TLS1.3, we offer all groups from IANA and again incrementally remove the selected group from the list of supported groups for next ClientHello. The unterlying logic is identical to that of the CipherSuite process, including the preference determination, result interpretation and potential error handling.

#### Error Behaviour
##### Unsupported TLS Version
- If missing suport for TLS version determined in previous steps, we again make valid ClientHello request for that particular version and observer error behaviour.
- To enforce the unsupported version, downgrading is prevented
- If ServerHello is returned, we count that as IgnoreErrorBehaviour
- If handshake failes due to aborted, closed or resetted connection, we count that as a TCP error.
- If underlying error is of "OpError" type, an error that is typically returned when something in Gos net package (where the TLS library is located) goes wrong and the contained operation is "remote error", we count that as a TLS error. We found a clear separation of these error types to be the biggest challenge for our implementation. We opted for the "remote error" check since that is that the library sets in case of a fatal server side TLS error. We do acknowledge that there might be some false classifications.

##### Unsupported CipherSuite
- Exactly same logic as with unsupported TLS versions
- We pick a supported cipher suite whose cipher suite analysis finished successfully, then extracted all unsupported CipherSuites and sent them in a ClientHello. The determination of the error type works exactly as for the unsupported TLS version.

##### Unsupported groups
- If TLS1.3 is supported, we pick the unsupported groups according to the same logic as the unsupported CipherSuite selection.

##### Number of ClientHello
- We keep a thread-safe map with the ip,domain-pair as key and the number of ClientHellos sent as the value that is increased everytime a ClientHello is sent

##### SCSV Support
- If two or more TLS versions are supported, the 2nd highest is selected and a valid ClientHello request for that TLS version is constructed, while the TLS_FALLBACK_SCSV is added to the cipher suites, which should formid the server to establish the connection since a higher TLS version is available.
- If the resulting OpError contains "remote error" in its .Op field and "tls: inappropriate fallback" in its Err field, SCSV is supported properly.

### Rate limiting
- Both a global rate limiter as well as rate limiter per IP address supported
- Worker processing an ip,domain-pair registers itself on the corresponding IP rate limiter
- Limiter for each IP address is kept in memory until no worker is registered on it and the limiter would immediately allow a new request
- Cleanup thread that repeatedly runs after a configurable amount of seconds checks for each IP rate limiter whether these conditions are met
- Effectively cleans up the rate limiter to keep memory footprint small
- Again might be overengineered, but this architecture allows for efficient processing of very large input files with many IP addresses

### Writing results to file
- Writer thread consumes each analysis in output channel and writes it into a csv file. Whenever a part of the analyis cannot be finished (e.g. analysis CipherSuites for an unsupported TLS version is not possible), the corresponding value is either set to "-" or to "Indeterminable", depending on the field.

## Deviations from DissecTLS
- No analysis on any form of TLS extensions was done (only the supported_versions extension was somehat taken into account)
- ALPNs were not considered
- No strict minimilization of ClientHellos sent
- DissecTLS avoided supported group analysis if server sent all supported groups in an extension, we did not, since we did not deal with extension
