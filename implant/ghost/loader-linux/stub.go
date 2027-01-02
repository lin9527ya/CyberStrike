//go:build !(linux && amd64)

// Placeholder so `go build ./...` works on non-Linux/amd64 hosts; the real
// Linux Ghost in-process ELF loader lives in main.go.
package main

func main() {}
