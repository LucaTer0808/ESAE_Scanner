# Writer

The caller opens and prepares the output file. `WriteHeaders(file)` writes and flushes the CSV columns for `model.Analysis`, returning any write error. Call it before starting `WriteToCSV(analyses, file)`, which writes result rows and does not open or close the file.

The caller closes the file after `WriteToCSV` returns.
