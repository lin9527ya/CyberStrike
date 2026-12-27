//go:build windows

package main

import (
	"os/user"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func platformWhoami() (capabilityResult, error) {
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	return capabilityResult{
		msg:      &pb.WhoamiResult{Username: username},
		typeName: "cyberstrike.v1.WhoamiResult",
	}, nil
}
