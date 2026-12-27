//go:build linux

package main

import (
	"os"
	"os/user"
	"strconv"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func platformWhoami() (capabilityResult, error) {
	uid := uint32(os.Getuid())
	username := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.Current(); err == nil && u.Username != "" {
		username = u.Username
	}
	groups, _ := os.Getgroups()
	groupIDs := make([]uint32, 0, len(groups))
	for _, g := range groups {
		groupIDs = append(groupIDs, uint32(g))
	}
	return capabilityResult{
		msg: &pb.WhoamiResult{
			Username: username, Uid: uid, Gid: uint32(os.Getgid()), Groups: groupIDs,
		},
		typeName: "cyberstrike.v1.WhoamiResult",
	}, nil
}
