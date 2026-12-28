package main

import (
	"os"
	"sort"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func runEnv() (capabilityResult, error) {
	raw := os.Environ()
	vars := make([]*pb.EnvVar, 0, len(raw))
	for _, kv := range raw {
		name, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		vars = append(vars, &pb.EnvVar{Name: name, Value: value})
	}
	sort.Slice(vars, func(i, j int) bool { return vars[i].GetName() < vars[j].GetName() })
	return capabilityResult{
		msg: &pb.EnvResult{Vars: vars}, typeName: "cyberstrike.v1.EnvResult",
	}, nil
}
