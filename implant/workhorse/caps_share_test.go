package main

import (
	"context"
	"runtime"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"
)

func TestParseShareFormats(t *testing.T) {
	smb := `# sample samba config
[global]
   workgroup = WORKGROUP
   server string = test

[public]
   path = /srv/public
   comment = Public files
   read only = no

[backup]
   path = /srv/backup
   comment = Nightly backup
   writable = yes
   available = no

[printers]
   path = /var/spool/samba
   printable = yes
   read only = yes
`
	shares := parseSambaShares(smb)
	if len(shares) != 3 {
		t.Fatalf("samba shares = %+v", shares)
	}
	if shares[0].Name != "public" || shares[0].Path != "/srv/public" || shares[0].Comment != "Public files" ||
		shares[0].Access != "rw" || shares[0].Type != "disk" || shares[0].Protocol != "smb" ||
		shares[0].Source != "samba" || !shares[0].Enabled {
		t.Fatalf("samba share 0 = %+v", shares[0])
	}
	if shares[1].Name != "backup" || shares[1].Access != "rw" || shares[1].Enabled {
		t.Fatalf("samba share 1 = %+v", shares[1])
	}
	if shares[2].Name != "printers" || shares[2].Type != "print" || shares[2].Access != "ro" || !shares[2].Enabled {
		t.Fatalf("samba share 2 = %+v", shares[2])
	}

	nfs := `# exported directories
/srv/export 10.0.0.0/8(rw,sync,no_subtree_check) 192.168.1.5(ro)
/data *(ro,root_squash)
`
	nfsShares := parseNFSExports(nfs)
	if len(nfsShares) != 3 {
		t.Fatalf("nfs shares = %+v", nfsShares)
	}
	n0 := nfsShares[0]
	if n0.Source != "nfs" || n0.Protocol != "nfs" || n0.Name != "/srv/export" || n0.Path != "/srv/export" ||
		n0.Clients != "10.0.0.0/8" || n0.Options != "rw,sync,no_subtree_check" || n0.Access != "rw" || n0.Type != "export" || !n0.Enabled {
		t.Fatalf("nfs share 0 = %+v", n0)
	}
	n1 := nfsShares[1]
	if n1.Clients != "192.168.1.5" || n1.Options != "ro" || n1.Access != "ro" {
		t.Fatalf("nfs share 1 = %+v", n1)
	}
	n2 := nfsShares[2]
	if n2.Path != "/data" || n2.Clients != "*" || n2.Access != "ro" || n2.Options != "ro,root_squash" {
		t.Fatalf("nfs share 2 = %+v", n2)
	}

	all := append(shares, nfsShares...)
	all = append(all, nfsShares[0])
	res := finalizeShares([]string{"samba", "nfs", "samba"}, all, 3)
	if res["count"] != 3 || res["truncated"] != true {
		t.Fatalf("finalize result = %#v", res)
	}
	sources, _ := res["sources"].([]string)
	if len(sources) != 2 || sources[0] != "nfs" || sources[1] != "samba" {
		t.Fatalf("sources = %#v", res["sources"])
	}
	list, _ := res["shares"].([]map[string]any)
	if len(list) != 3 || list[0]["source"] != "nfs" || list[1]["source"] != "nfs" || list[2]["source"] != "nfs" {
		t.Fatalf("sorted shares = %#v", list)
	}
	if list[0]["name"] != "/data" || list[1]["name"] != "/srv/export" || list[2]["name"] != "/srv/export" {
		t.Fatalf("sorted share names = %#v", list)
	}
	dedup := finalizeShares([]string{"samba"}, []shareEntry{shares[0], shares[0]}, 10)
	if dedup["count"] != 1 || dedup["truncated"] != false {
		t.Fatalf("dedup result = %#v", dedup)
	}
}

func TestShareEnumCapability(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"x"}`, `{"unknown":1}`} {
		if _, err := runCapability(ctx, "linux.share_enum", []byte(bad)); err == nil {
			t.Fatalf("invalid share_enum params accepted: %s", bad)
		}
	}
	res, err := runCapability(ctx, "linux.share_enum", []byte(`{"max_items":4}`))
	if err != nil {
		t.Fatalf("share_enum: %v", err)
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
	count, _ := m["count"].(float64)
	if count > 4 {
		t.Fatalf("count = %v exceeds max_items 4", count)
	}
	if runtime.GOOS == "windows" {
		if count < 1 {
			t.Fatalf("windows share_enum returned no shares: %#v", m)
		}
		sources, _ := m["sources"].([]any)
		found := false
		for _, s := range sources {
			if s == "windows_smb" {
				found = true
			}
		}
		if !found {
			t.Fatalf("windows share_enum sources missing windows_smb: %#v", m["sources"])
		}
	}
}
