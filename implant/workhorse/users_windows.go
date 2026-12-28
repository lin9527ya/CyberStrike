//go:build windows

package main

import (
	"context"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	netUserInfoLevel0          = 0
	localGroupMembersInfoLevel = 3
	maxPreferredLength         = 0xFFFFFFFF
)

var (
	usersNetapi32               = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers = usersNetapi32.NewProc("NetLocalGroupGetMembers")
)

type userInfo0 struct {
	name *uint16
}

type localGroupMembersInfo3 struct {
	domainAndName *uint16
}

func runUsers(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	names, err := enumerateLocalUsers()
	if err != nil {
		return capabilityResult{}, err
	}
	admins := administratorMembers()
	users := make([]*pb.LocalUser, 0, len(names))
	for _, name := range names {
		u := &pb.LocalUser{Username: name}
		if _, ok := admins[strings.ToLower(name)]; ok {
			u.Admin = true
			u.Groups = []string{"Administrators"}
		}
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool {
		return strings.ToLower(users[i].GetUsername()) < strings.ToLower(users[j].GetUsername())
	})
	return capabilityResult{
		msg: &pb.LocalUsersResult{Users: users}, typeName: "cyberstrike.v1.LocalUsersResult",
	}, nil
}

// enumerateLocalUsers calls NetUserEnum at information level 0 (account names).
func enumerateLocalUsers() ([]string, error) {
	var buf *byte
	var entriesRead, totalEntries, resumeHandle uint32
	err := windows.NetUserEnum(nil, netUserInfoLevel0, 0, &buf, maxPreferredLength,
		&entriesRead, &totalEntries, &resumeHandle)
	if buf != nil {
		defer windows.NetApiBufferFree(buf)
	}
	if err != nil && entriesRead == 0 {
		return nil, err
	}
	names := make([]string, 0, entriesRead)
	if buf != nil {
		const size = unsafe.Sizeof(userInfo0{})
		base := unsafe.Pointer(buf)
		for i := uint32(0); i < entriesRead; i++ {
			info := (*userInfo0)(unsafe.Add(base, uintptr(i)*size))
			if info.name == nil {
				continue
			}
			if name := windows.UTF16PtrToString(info.name); name != "" {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

// administratorMembers returns the lower-cased account names in the built-in
// Administrators group (resolved through its well-known SID so localized
// Windows installs work).
func administratorMembers() map[string]struct{} {
	out := make(map[string]struct{})
	groupName := "Administrators"
	if sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
		if account, _, _, err := sid.LookupAccount(""); err == nil && account != "" {
			groupName = account
		}
	}
	groupPtr, err := syscall.UTF16PtrFromString(groupName)
	if err != nil {
		return out
	}
	var buf *byte
	var entriesRead, totalEntries, resumeHandle uint32
	r, _, _ := procNetLocalGroupGetMembers.Call(
		0,
		uintptr(unsafe.Pointer(groupPtr)),
		localGroupMembersInfoLevel,
		uintptr(unsafe.Pointer(&buf)),
		maxPreferredLength,
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		uintptr(unsafe.Pointer(&resumeHandle)),
	)
	if buf != nil {
		defer windows.NetApiBufferFree(buf)
	}
	if r != 0 || buf == nil {
		return out
	}
	const size = unsafe.Sizeof(localGroupMembersInfo3{})
	base := unsafe.Pointer(buf)
	for i := uint32(0); i < entriesRead; i++ {
		info := (*localGroupMembersInfo3)(unsafe.Add(base, uintptr(i)*size))
		if info.domainAndName == nil {
			continue
		}
		name := windows.UTF16PtrToString(info.domainAndName)
		if idx := strings.LastIndexByte(name, '\\'); idx >= 0 {
			name = name[idx+1:]
		}
		if name != "" {
			out[strings.ToLower(name)] = struct{}{}
		}
	}
	return out
}
