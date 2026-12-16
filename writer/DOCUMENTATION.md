# Writer

The caller opens and prepares the output file. `WriteHeaders(file)` writes and flushes the CSV header, returning any write error. Call it before starting `WriteToCSV(file, analyses, wg)`, which writes one row per `model.Analysis` until `analyses` is closed; it does not open or close the file.

The columns are host IPv4/domain, ClientHello count, each TLS version's result, each version's cipher suites/preference/error, TLS 1.3 groups/preference/error, the three error-behavior results and SCSV support. Missing list values are written as `-`; lists are comma-joined and then escaped as a single CSV field by `encoding/csv`.

`WriteToCSV` logs row and final flush errors but does not return them. The caller must wait for its goroutine to finish before closing the file; a write error can leave incomplete output.
