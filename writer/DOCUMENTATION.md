# Writer

`WriteToCSV` is meant to be run as a goroutine consuming all messages from the channel that is provided. The file provided to 
write the CSV to is validated and upon successful validation the analysis objects received through the channel are written
to file. 

`main.go` starts the writer worker, which waits for the `sync.WaitGroup` to finish and to close the channel, flushing
to file and exiting. 
