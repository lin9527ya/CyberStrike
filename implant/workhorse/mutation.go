package main

import (
	"crypto/sha256"
	"encoding/hex"
)

// mutationSalt and mutationLevel are injected at link time by the M5 Builder
// (-ldflags -X main.mutationSalt=... -X main.mutationLevel=...).
var mutationSalt = ""
var mutationLevel = "0"
var labFault = ""

func mutationFingerprint() string {
	h := sha256.New()
	h.Write([]byte(mutationSalt))
	h.Write([]byte{0})
	h.Write([]byte(mutationLevel))
	h.Write([]byte{0})
	h.Write(mutationTable)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func mutationSummary() string {
	if mutationSalt == "" && mutationLevel == "0" && len(mutationTable) == 0 {
		return "L0"
	}
	return "L" + mutationLevel + "/" + mutationFingerprint()
}

func mutatedAgentVersion() string {
	if mutationSalt == "" && mutationLevel == "0" && len(mutationTable) == 0 {
		return agentVersion
	}
	return agentVersion + "+" + mutationLevel + "." + mutationFingerprint()
}
