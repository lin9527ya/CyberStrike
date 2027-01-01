package main

import (
	"context"
	"runtime"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"
)

func TestParseFirewallFormats(t *testing.T) {
	ufw := `### tuple ### allow tcp 22 0.0.0.0/0 any 10.0.0.0/8 in
-A ufw-user-input -p tcp --dport 22 -j ACCEPT
-A ufw-user-input -s 10.0.0.0/8 -p udp --dports 53 -j DROP
-A ufw-user-output -p tcp --dport 443 -j REJECT
`
	rules := parseIptablesFirewall(ufw, "ufw")
	if len(rules) != 3 {
		t.Fatalf("ufw rules = %+v", rules)
	}
	r0 := rules[0]
	if r0.Name != "ufw-user-input" || r0.Action != "allow" || r0.Direction != "in" ||
		r0.Protocol != "tcp" || r0.Port != "22" || r0.Remote != "any" || !r0.Enabled || r0.Source != "ufw" {
		t.Fatalf("ufw rule 0 = %+v", r0)
	}
	r1 := rules[1]
	if r1.Action != "deny" || r1.Protocol != "udp" || r1.Port != "53" || r1.Remote != "10.0.0.0/8" {
		t.Fatalf("ufw rule 1 = %+v", r1)
	}
	if rules[2].Action != "reject" || rules[2].Direction != "out" || rules[2].Port != "443" {
		t.Fatalf("ufw rule 2 = %+v", rules[2])
	}

	nft := `# sample ruleset
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    tcp dport 80 accept
    ip saddr 192.168.1.0/24 udp dport 53 drop
    iif "eth0" tcp dport 22 reject
  }
}
`
	nftRules := parseNftablesFirewall(nft)
	if len(nftRules) != 3 {
		t.Fatalf("nft rules = %+v", nftRules)
	}
	if nftRules[0].Action != "allow" || nftRules[0].Protocol != "tcp" || nftRules[0].Port != "80" || nftRules[0].Source != "nftables" {
		t.Fatalf("nft rule 0 = %+v", nftRules[0])
	}
	if nftRules[1].Action != "deny" || nftRules[1].Protocol != "udp" || nftRules[1].Port != "53" || nftRules[1].Remote != "192.168.1.0/24" {
		t.Fatalf("nft rule 1 = %+v", nftRules[1])
	}
	if nftRules[2].Action != "reject" || nftRules[2].Direction != "in" {
		t.Fatalf("nft rule 2 = %+v", nftRules[2])
	}

	win, ok := parseWindowsFirewallRule("rule-id-1",
		`v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|RemoteAddress=10.0.0.0/8|Name=RDP Lab|App=%%SystemRoot%%\System32\svchost.exe`)
	if !ok {
		t.Fatal("windows rule not parsed")
	}
	if win.Name != "RDP Lab" || win.Action != "allow" || win.Direction != "in" || win.Protocol != "tcp" ||
		win.Port != "3389" || win.Remote != "10.0.0.0/8" || !win.Enabled || win.Source != "windows_firewall" {
		t.Fatalf("windows rule = %+v", win)
	}
	win2, ok := parseWindowsFirewallRule("rule-id-2",
		`v2.30|Action=Block|Active=FALSE|Dir=Out|Protocol=17|LPort=*|RemoteAddress=*|Name=Blocked DNS`)
	if !ok {
		t.Fatal("windows rule 2 not parsed")
	}
	if win2.Name != "Blocked DNS" || win2.Action != "deny" || win2.Direction != "out" || win2.Protocol != "udp" ||
		win2.Port != "any" || win2.Remote != "any" || win2.Enabled {
		t.Fatalf("windows rule 2 = %+v", win2)
	}
	win3, ok := parseWindowsFirewallRule("fallback-name", `v2.30|Action=Allow|Dir=In|Protocol=256|Name=|LPort=80,443`)
	if !ok || win3.Name != "fallback-name" || win3.Protocol != "any" || win3.Port != "80,443" || !win3.Enabled {
		t.Fatalf("windows rule 3 = %+v ok=%v", win3, ok)
	}
	if _, ok := parseWindowsFirewallRule("x", "garbage-without-fields"); ok {
		t.Fatal("garbage windows rule accepted")
	}

	all := append(rules, nftRules...)
	all = append(all, win, win2, win)
	res := finalizeFirewallRules([]string{"ufw", "nftables", "ufw"}, all, 3)
	if res["count"] != 3 || res["truncated"] != true {
		t.Fatalf("finalize result = %#v", res)
	}
	sources, _ := res["sources"].([]string)
	if len(sources) != 2 || sources[0] != "nftables" || sources[1] != "ufw" {
		t.Fatalf("sources = %#v", res["sources"])
	}
	list, _ := res["rules"].([]map[string]any)
	if len(list) != 3 || list[0]["source"] != "nftables" || list[1]["source"] != "nftables" || list[2]["source"] != "nftables" {
		t.Fatalf("sorted rules = %#v", list)
	}
	dedup := finalizeFirewallRules([]string{"windows_firewall"}, []firewallRule{win, win}, 10)
	if dedup["count"] != 1 || dedup["truncated"] != false {
		t.Fatalf("dedup result = %#v", dedup)
	}
}

func TestFirewallEnumCapability(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"x"}`, `{"unknown":1}`} {
		if _, err := runCapability(ctx, "linux.firewall_enum", []byte(bad)); err == nil {
			t.Fatalf("invalid firewall_enum params accepted: %s", bad)
		}
	}
	res, err := runCapability(ctx, "linux.firewall_enum", []byte(`{"max_items":4}`))
	if err != nil {
		t.Fatalf("firewall_enum: %v", err)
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
			t.Fatalf("windows firewall_enum returned no rules: %#v", m)
		}
		sources, _ := m["sources"].([]any)
		found := false
		for _, s := range sources {
			if s == "windows_firewall" {
				found = true
			}
		}
		if !found {
			t.Fatalf("windows firewall_enum sources missing windows_firewall: %#v", m["sources"])
		}
	}
}
