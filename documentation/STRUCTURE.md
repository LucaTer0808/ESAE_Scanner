# ESAE_Scanner - Structural Outline

This Markdown File contains information about the broad structure of the ESAE_Scanner. The corresponding component diagram can be found in **structure.puml**.

The Architecture of the ESAE_Scanner and the modules/components model the flow of data as it passes through the application. Each of the following chapters describes one module.

## loader.go
Responsible for processing the Input-CSV composed of pairs of IPv4 addresses and domain names. Instead of loading the whole file into memory, it reads the input with a buffered reader, processing each line and sending the resulting pair **<IP: string, Domain: string>** into a buffered channel, the pairs channel. The channel has a fixed capacity and once it reaches its capacity limit, sending blocks, so the reading of new lines in the CSV is paused until capacity is freed. The capacity is simply set to the number of workers times 4. Every worker is supposed to be busy at all times as long as there are pairs to process. loader.go runs as a Goroutine so that it can read ahead concurrently to the workers. Once the whole CSV is read, the loader closes the pairs channel.

## scan.go
Responsible for doing the actual scanning. Its whole purpose is consuming the pairs in the pairs channel, passing around inputs and outputs between **builder.go**, **parser.go** and **analyzer.go** as well as sending the actual ClientHellos. After the finished analysis, the result per IP-Domain-Pair is sent into another buffered channel, the results channel, whose entries are then consumed by **writer.go**. To achieve high concurrency, we employ a configurable number of workers represented by Goroutines. Each worker uses the functionality of scan.go and scans and analyzes one IP-Domain-Pair from the pairs channel at a time. If the channel is empty, the worker waits for the next pair. Once the channel is closed by the loader and all remaining pairs are processed, the workers terminate. After all workers have terminated, the results channel is closed.

## builder.go
Takes in desired configuration values and builds a valid ClientHello request from it.

## parser.go
Takes the raw response of the server and converts the contained ServerHello into a processable data structure which enables easier analysis.

## analyzer.go
Takes the parsed ServerHello from **parser.go** and transforms it into an analysis result that can be mapped to a row in a CSV file which is structured according to the table under **Task 1** of the assignment. The result is returned to **scan.go**.

## writer.go
Takes each entry in the results channel and uses a buffered writer to write it into a separate row in the output.csv. writer.go is also implemented as a Goroutine and the only component writing to the output file. If the results channel is empty, it waits until a new analysis result is sent. Once the results channel is closed and all remaining results are written, the writer flushes its buffer, signaling the end of the program.

## More
Render [structure.puml](./structure.puml) for a graphical overview of the structure.
