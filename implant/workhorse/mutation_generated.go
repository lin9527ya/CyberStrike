package main

// mutationTable is replaced through `go build -overlay` by the Builder for
// mutation levels >= 2. The default empty table keeps legacy builds working.
var mutationTable = []byte{}
