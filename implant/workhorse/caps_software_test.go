package main

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"
)

func TestParseAndFinalizeSoftwarePackages(t *testing.T) {
	dpkg := `Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.21-2
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Description: GNU Bourne Again SHell
 continuation line: ignored

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0
Architecture: amd64

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.5.0-2
Maintainer: Ubuntu Developers
`
	pkgs := parseDpkgStatus(dpkg)
	if len(pkgs) != 2 || pkgs[0].Name != "bash" || pkgs[0].Version != "5.2.21-2" ||
		!strings.HasPrefix(pkgs[0].Publisher, "Ubuntu Developers") || pkgs[0].Arch != "amd64" || pkgs[0].Source != "dpkg" {
		t.Fatalf("dpkg packages = %+v", pkgs)
	}
	apk := `P:alpine-baselayout
V:3.6.5-r0
A:x86_64
m:Natanael Copa <ncopa@alpinelinux.org>

P:busybox
V:1.36.1-r29
A:x86_64
`
	apkPkgs := parseApkInstalled(apk)
	if len(apkPkgs) != 2 || apkPkgs[0].Name != "alpine-baselayout" || apkPkgs[0].Source != "apk" || apkPkgs[1].Version != "1.36.1-r29" {
		t.Fatalf("apk packages = %+v", apkPkgs)
	}

	all := append(pkgs, apkPkgs...)
	all = append(all, pkgs[0]) // duplicate must be collapsed
	res := finalizeSoftwarePackages([]string{"dpkg", "apk", "dpkg"}, all, 2)
	if res["count"] != 2 || res["truncated"] != true {
		t.Fatalf("finalize result = %#v", res)
	}
	sources, _ := res["sources"].([]string)
	if len(sources) != 2 || sources[0] != "apk" || sources[1] != "dpkg" {
		t.Fatalf("sources = %#v", res["sources"])
	}
	list, _ := res["packages"].([]map[string]any)
	if len(list) != 2 || list[0]["name"] != "alpine-baselayout" || list[1]["name"] != "bash" {
		t.Fatalf("sorted packages = %#v", list)
	}
	if res2 := finalizeSoftwarePackages([]string{"x"}, []softwarePackage{{Name: "a"}, {Name: "a"}}, 10); res2["count"] != 1 || res2["truncated"] != false {
		t.Fatalf("dedup result = %#v", res2)
	}
}

func TestSoftwareEnumCapability(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"x"}`, `{"unknown":1}`} {
		if _, err := runCapability(ctx, "linux.software_enum", []byte(bad)); err == nil {
			t.Fatalf("invalid software_enum params accepted: %s", bad)
		}
	}
	res, err := runCapability(ctx, "linux.software_enum", []byte(`{"max_items":4}`))
	if err != nil {
		t.Fatalf("software_enum: %v", err)
	}
	if res.typeName != "google.protobuf.Struct" {
		t.Fatalf("payload type = %q", res.typeName)
	}
	st, ok := res.msg.(*structpb.Struct)
	if !ok {
		t.Fatalf("result msg = %T", res.msg)
	}
	m := st.AsMap()
	if m["supported"] != true || m["os"] != runtime.GOOS {
		t.Fatalf("result = %#v", m)
	}
	if runtime.GOOS == "linux" {
		sources, _ := m["sources"].([]any)
		foundDpkg := false
		for _, s := range sources {
			if s == "dpkg" {
				foundDpkg = true
			}
		}
		if !foundDpkg {
			t.Fatalf("linux sources missing dpkg: %#v", m["sources"])
		}
	}
	count, _ := m["count"].(float64)
	if count > 4 {
		t.Fatalf("count = %v exceeds max_items 4", count)
	}
	if runtime.GOOS == "windows" && count < 1 {
		t.Fatalf("windows software_enum returned no registry packages: %#v", m)
	}
}
