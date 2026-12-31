//go:build windows

package main

import (
	"encoding/json"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/beacon"
	"github.com/cyberstrike/cyberstrike/internal/coffload"
)

func runBOFInProcess(params map[string]json.RawMessage) (capabilityResult, error) {
	data, err := bofLoadData(params)
	if err != nil {
		return capabilityResult{}, err
	}
	args, err := bofLoadArgs(params)
	if err != nil {
		return capabilityResult{}, err
	}
	entry, err := stringParam(params, "entry", "go")
	if err != nil {
		return capabilityResult{}, err
	}
	if entry == "" {
		entry = "go"
	}
	api := beacon.New()
	defer api.Close()
	mod, err := coffload.LoadWithResolver(data, api.Resolve)
	if err != nil {
		return capabilityResult{}, err
	}
	defer mod.Close()
	ret, err := mod.CallBOF(entry, args)
	if err != nil {
		return capabilityResult{}, err
	}
	return capabilityResult{
		msg: &pb.BofResult{
			Entry: entry, ReturnValue: uint64(ret), Output: api.OutputString(),
		},
		typeName: "cyberstrike.v1.BofResult",
	}, nil
}
