//go:build linux

package main

import (
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestParseLocalUsersLinux(t *testing.T) {
	passwd := `root:x:0:0:root:/root:/bin/bash
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:1001::/home/bob:/usr/sbin/nologin
`
	group := `root:x:0:
sudo:x:27:alice
wheel:x:10:
users:x:100:alice,bob
`
	users := parseLocalUsersLinux(passwd, group)
	if len(users) != 3 {
		t.Fatalf("users=%d, want 3", len(users))
	}
	byName := make(map[string]*pb.LocalUser, len(users))
	for _, u := range users {
		byName[u.GetUsername()] = u
	}
	if root := byName["root"]; root == nil || !root.GetAdmin() || root.GetUid() != 0 || root.GetHome() != "/root" {
		t.Fatalf("root = %+v", root)
	}
	alice := byName["alice"]
	if alice == nil || !alice.GetAdmin() || alice.GetUid() != 1000 || alice.GetGid() != 1000 {
		t.Fatalf("alice = %+v", alice)
	}
	if !testHasGroup(alice.GetGroups(), "sudo") || !testHasGroup(alice.GetGroups(), "users") {
		t.Fatalf("alice groups=%v, want sudo and users", alice.GetGroups())
	}
	if bob := byName["bob"]; bob == nil || bob.GetAdmin() || bob.GetShell() != "/usr/sbin/nologin" {
		t.Fatalf("bob = %+v", bob)
	}
}

func testHasGroup(groups []string, want string) bool {
	for _, g := range groups {
		if g == want {
			return true
		}
	}
	return false
}
