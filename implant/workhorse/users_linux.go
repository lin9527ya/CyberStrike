//go:build linux

package main

import (
	"context"
	"os"
	"sort"
	"strconv"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func runUsers(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return capabilityResult{}, err
	}
	group, _ := os.ReadFile("/etc/group")
	users := parseLocalUsersLinux(string(passwd), string(group))
	return capabilityResult{
		msg: &pb.LocalUsersResult{Users: users}, typeName: "cyberstrike.v1.LocalUsersResult",
	}, nil
}

// parseLocalUsersLinux joins /etc/passwd and /etc/group into LocalUser rows.
// Users are administrators when uid == 0 or they belong to a conventional
// administrative group.
func parseLocalUsersLinux(passwd, group string) []*pb.LocalUser {
	gidToName := make(map[uint32]string)
	userGroups := make(map[string][]string)
	for _, line := range strings.Split(group, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		gid64, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		gidToName[uint32(gid64)] = f[0]
		if strings.TrimSpace(f[3]) == "" {
			continue
		}
		for _, member := range strings.Split(f[3], ",") {
			member = strings.TrimSpace(member)
			if member != "" {
				userGroups[member] = append(userGroups[member], f[0])
			}
		}
	}
	var users []*pb.LocalUser
	for _, line := range strings.Split(passwd, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid64, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		gid64, err := strconv.ParseUint(f[3], 10, 32)
		if err != nil {
			continue
		}
		uid, gid := uint32(uid64), uint32(gid64)
		u := &pb.LocalUser{
			Username: f[0], Uid: uid, Gid: gid, Home: f[5], Shell: f[6],
			Admin: uid == 0,
		}
		seen := make(map[string]bool)
		addGroup := func(name string) {
			if name == "" || seen[name] {
				return
			}
			seen[name] = true
			u.Groups = append(u.Groups, name)
			switch strings.ToLower(name) {
			case "sudo", "wheel", "admin", "root":
				u.Admin = true
			}
		}
		if name, ok := gidToName[gid]; ok {
			addGroup(name)
		}
		for _, name := range userGroups[f[0]] {
			addGroup(name)
		}
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].GetUid() != users[j].GetUid() {
			return users[i].GetUid() < users[j].GetUid()
		}
		return users[i].GetUsername() < users[j].GetUsername()
	})
	return users
}
