//go:build ghost

package main

import (
	"encoding/json"
	"errors"
)

func runP2PListen(_ map[string]json.RawMessage) (capabilityResult, error) {
	return capabilityResult{}, errors.New("p2p_listen is not available in the Ghost build profile")
}
