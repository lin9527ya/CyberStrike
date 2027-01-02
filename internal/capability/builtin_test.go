package capability

import "testing"

func TestLookupAndValidate(t *testing.T) {
	if _, ok := Lookup("whoami"); !ok {
		t.Fatal("alias whoami not found")
	}
	if b, ok := Lookup("linux.cat"); !ok {
		t.Fatal("linux.cat not found")
	} else {
		if err := ValidateParams(b, []byte(`{}`)); err == nil {
			t.Fatal("cat without path should fail")
		}
		if err := ValidateParams(b, []byte(`{"path":"/etc/hostname","max_bytes":128}`)); err != nil {
			t.Fatalf("valid cat params rejected: %v", err)
		}
	}
	ls, _ := Lookup("linux.ls")
	if err := ValidateParams(ls, []byte(`{}`)); err != nil {
		t.Fatalf("ls default path rejected: %v", err)
	}
	if err := ValidateParams(ls, []byte(`not-json`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestM8BuiltinsLookupAndValidate(t *testing.T) {
	for alias, want := range map[string]string{
		"netstat": "linux.netstat", "users": "linux.users", "env": "linux.env",
		"sysinfo": "linux.sysinfo", "hash": "linux.hash", "exec": "linux.exec",
	} {
		b, ok := Lookup(alias)
		if !ok || b.ID != want {
			t.Fatalf("alias %q resolved to %q (ok=%v), want %q", alias, b.ID, ok, want)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("builtin %s fails linter: %v", b.ID, err)
		}
	}

	exec, _ := Lookup("linux.exec")
	if exec.NoiseTier != 3 || exec.AIAllowed || exec.Delivery.String() != "DELIVERY_SEMANTICS_AT_MOST_ONCE" {
		t.Fatalf("unexpected linux.exec metadata: %+v", exec)
	}
	if err := ValidateParams(exec, []byte(`{"argv":["/bin/echo","hi"]}`)); err != nil {
		t.Fatalf("valid exec params rejected: %v", err)
	}
	if err := ValidateParams(exec, []byte(`{"argv":["/bin/echo","hi"],"timeout_sec":600}`)); err != nil {
		t.Fatalf("valid exec timeout rejected: %v", err)
	}
	for _, bad := range []string{
		`{}`,
		`{"argv":[]}`,
		`{"argv":"echo"}`,
		`{"argv":[""]}`,
		`{"argv":["echo","x"],"timeout_sec":0}`,
		`{"argv":["echo","x"],"timeout_sec":601}`,
	} {
		if err := ValidateParams(exec, []byte(bad)); err == nil {
			t.Fatalf("invalid exec params accepted: %s", bad)
		}
	}

	hash, _ := Lookup("linux.hash")
	if err := ValidateParams(hash, []byte(`{}`)); err == nil {
		t.Fatal("hash without path should fail")
	}
	if err := ValidateParams(hash, []byte(`{"path":"/etc/hostname"}`)); err != nil {
		t.Fatalf("valid hash params rejected: %v", err)
	}
	netstat, _ := Lookup("linux.netstat")
	if len(netstat.OS) != 2 || netstat.OS[0] != "linux" || netstat.OS[1] != "windows" {
		t.Fatalf("netstat OS platforms = %v, want linux+windows", netstat.OS)
	}
}

func TestV2BuiltinsLookupAndValidate(t *testing.T) {
	for alias, want := range map[string]string{
		"reg":        "linux.reg",
		"cron":       "linux.cron",
		"cred_enum":  "linux.cred_enum",
		"port_check": "linux.port_check",
	} {
		b, ok := Lookup(alias)
		if !ok || b.ID != want {
			t.Fatalf("alias %q resolved to %q (ok=%v), want %q", alias, b.ID, ok, want)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("builtin %s fails linter: %v", b.ID, err)
		}
	}
	cred, _ := Lookup("linux.cred_enum")
	if cred.AIAllowed {
		t.Fatal("linux.cred_enum must not be AIAllowed")
	}
	reg, _ := Lookup("linux.reg")
	if err := ValidateParams(reg, []byte(`{}`)); err != nil {
		t.Fatalf("reg default params rejected: %v", err)
	}
	if err := ValidateParams(reg, []byte(`{"root":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"}`)); err != nil {
		t.Fatalf("reg valid root rejected: %v", err)
	}
	cron, _ := Lookup("linux.cron")
	if err := ValidateParams(cron, []byte(`{}`)); err != nil {
		t.Fatalf("cron default params rejected: %v", err)
	}
	pc, _ := Lookup("linux.port_check")
	if pc.NoiseTier != 2 {
		t.Fatalf("port_check noise tier = %d, want 2", pc.NoiseTier)
	}
	if err := ValidateParams(pc, []byte(`{}`)); err == nil {
		t.Fatal("port_check without target should fail")
	}
	if err := ValidateParams(pc, []byte(`{"target":"bad-target"}`)); err == nil {
		t.Fatal("port_check invalid target should fail")
	}
	if err := ValidateParams(pc, []byte(`{"target":"127.0.0.1:22","timeout_ms":10}`)); err == nil {
		t.Fatal("port_check timeout below min should fail")
	}
	if err := ValidateParams(pc, []byte(`{"target":"127.0.0.1:22","timeout_ms":500}`)); err != nil {
		t.Fatalf("port_check valid params rejected: %v", err)
	}
}

func TestM84HighNoisePackMatrix(t *testing.T) {
	known := knownCleanupSet()
	if !known["linux.persist_remove"] {
		t.Fatal("linux.persist_remove not recognized as a cleanup recipe")
	}
	for alias, want := range map[string]string{
		"token_enum":      "linux.token_enum",
		"cred_collect":    "linux.cred_collect",
		"persist_install": "linux.persist_install",
		"persist_remove":  "linux.persist_remove",
		"inject":          "linux.inject",
	} {
		b, ok := Lookup(alias)
		if !ok || b.ID != want {
			t.Fatalf("alias %q resolved to %q (ok=%v), want %q", alias, b.ID, ok, want)
		}
		if err := LintBuiltin(b, known); err != nil {
			t.Fatalf("builtin %s fails linter: %v", b.ID, err)
		}
		if b.NoiseTier < 3 || b.Delivery.String() != "DELIVERY_SEMANTICS_AT_MOST_ONCE" ||
			b.AIAllowed || b.LeaseMode.String() != "LEASE_MODE_EXCLUSIVE_MUTATE" ||
			len(b.EDRMatrix) == 0 || !b.RequiresCleanState || b.OutputNormalizer == "" {
			t.Fatalf("builtin %s violates M8-4 high-noise matrix: %+v", b.ID, b)
		}
		if b.MutatesState && (b.CleanupRecipeID == "" || len(b.CleanupParamMap) == 0) {
			t.Fatalf("stateful builtin %s lacks cleanup binding: %+v", b.ID, b)
		}
	}
	exec, _ := Lookup("linux.exec")
	if len(exec.EDRMatrix) == 0 || !exec.RequiresCleanState {
		t.Fatalf("linux.exec must satisfy strict high-noise metadata: %+v", exec)
	}

	token, _ := Lookup("linux.token_enum")
	if err := ValidateParams(token, []byte(`{}`)); err != nil {
		t.Fatalf("token_enum empty params rejected: %v", err)
	}
	collect, _ := Lookup("linux.cred_collect")
	for _, bad := range []string{`{}`, `{"path":""}`, `{"path":"/etc/passwd","max_bytes":0}`, `{"path":"/etc/passwd","max_bytes":524289}`} {
		if err := ValidateParams(collect, []byte(bad)); err == nil {
			t.Fatalf("cred_collect invalid params accepted: %s", bad)
		}
	}
	if err := ValidateParams(collect, []byte(`{"path":"/etc/passwd","max_bytes":1024}`)); err != nil {
		t.Fatalf("cred_collect valid params rejected: %v", err)
	}
	install, _ := Lookup("linux.persist_install")
	for _, bad := range []string{
		`{}`,
		`{"mechanism":"weird","name":"n","path":"/tmp/x","command":"true"}`,
		`{"mechanism":"file","name":"bad/name","path":"/tmp/x","command":"true"}`,
		`{"mechanism":"file","name":"n","path":"/","command":"true"}`,
		`{"mechanism":"file","name":"n","path":"/tmp/x","command":""}`,
		`{"mechanism":"run_key","name":"n","path":"/tmp/x","command":"true"}`,
	} {
		if err := ValidateParams(install, []byte(bad)); err == nil {
			t.Fatalf("persist_install invalid params accepted: %s", bad)
		}
	}
	for _, ok := range []string{
		`{"mechanism":"file","name":"n","path":"/tmp/x","command":"true"}`,
		`{"mechanism":"cron","name":"n","path":"/etc/cron.d/cs","command":"* * * * * /bin/true"}`,
		`{"mechanism":"run_key","name":"n","path":"HKCU\\Software\\CyberStrike","command":"cmd.exe"}`,
	} {
		if err := ValidateParams(install, []byte(ok)); err != nil {
			t.Fatalf("persist_install valid params rejected: %s: %v", ok, err)
		}
	}
	remove, _ := Lookup("linux.persist_remove")
	for _, bad := range []string{`{}`, `{"name":"n"}`, `{"path":"/tmp/x"}`, `{"name":"a/b","path":"/tmp/x"}`} {
		if err := ValidateParams(remove, []byte(bad)); err == nil {
			t.Fatalf("persist_remove invalid params accepted: %s", bad)
		}
	}
	if err := ValidateParams(remove, []byte(`{"name":"n","path":"/tmp/x"}`)); err != nil {
		t.Fatalf("persist_remove valid params rejected: %v", err)
	}
	inject, _ := Lookup("linux.inject")
	for _, bad := range []string{
		`{}`,
		`{"pid":0,"shellcode_base64":"ww=="}`,
		`{"pid":1}`,
		`{"pid":1,"shellcode_base64":"not-base64!"}`,
		`{"pid":1,"shellcode_base64":"ww==","timeout_ms":50}`,
		`{"pid":1,"shellcode_base64":"ww==","timeout_ms":60001}`,
	} {
		if err := ValidateParams(inject, []byte(bad)); err == nil {
			t.Fatalf("inject invalid params accepted: %s", bad)
		}
	}
	if err := ValidateParams(inject, []byte(`{"pid":1234,"shellcode_base64":"ww==","timeout_ms":1000}`)); err != nil {
		t.Fatalf("inject valid params rejected: %v", err)
	}
}

func TestCloudMetadataBuiltin(t *testing.T) {
	for _, alias := range []string{"cloud_metadata", "cloud-metadata", "linux.cloud_metadata"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.cloud_metadata" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.cloud_metadata fails linter: %v", err)
		}
		if b.NoiseTier != 3 || b.Delivery.String() != "DELIVERY_SEMANTICS_AT_MOST_ONCE" ||
			b.AIAllowed || b.LeaseMode.String() != "LEASE_MODE_EXCLUSIVE_MUTATE" ||
			len(b.EDRMatrix) == 0 || !b.RequiresCleanState || b.OutputNormalizer == "" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected cloud_metadata metadata: %+v", b)
		}
	}
	meta, _ := Lookup("linux.cloud_metadata")
	for _, ok := range []string{
		`{}`,
		`{"provider":"aws"}`,
		`{"provider":"auto","endpoint":"http://127.0.0.1:18080","timeout_ms":50}`,
		`{"provider":"gcp","endpoint":"http://169.254.169.254","timeout_ms":10000}`,
		`{"provider":"azure","endpoint":"http://[::1]:8080"}`,
	} {
		if err := ValidateParams(meta, []byte(ok)); err != nil {
			t.Fatalf("valid cloud_metadata params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"provider":"digitalocean"}`,
		`{"provider":5}`,
		`{"endpoint":"http://example.com"}`,
		`{"endpoint":"http://192.168.1.2"}`,
		`{"endpoint":"http://127.0.0.1/?x=1"}`,
		`{"endpoint":123}`,
		`{"timeout_ms":49}`,
		`{"timeout_ms":10001}`,
		`{"timeout_ms":"fast"}`,
		`{"unknown":true}`,
	} {
		if err := ValidateParams(meta, []byte(bad)); err == nil {
			t.Fatalf("invalid cloud_metadata params accepted: %s", bad)
		}
	}
}

func TestSoftwareEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"software_enum", "software-enum", "linux.software_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.software_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.software_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected software_enum metadata: %+v", b)
		}
	}
	sw, _ := Lookup("linux.software_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(sw, []byte(ok)); err != nil {
			t.Fatalf("valid software_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(sw, []byte(bad)); err == nil {
			t.Fatalf("invalid software_enum params accepted: %s", bad)
		}
	}
}

func TestFirewallEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"firewall_enum", "firewall-enum", "linux.firewall_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.firewall_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.firewall_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected firewall_enum metadata: %+v", b)
		}
	}
	fw, _ := Lookup("linux.firewall_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(fw, []byte(ok)); err != nil {
			t.Fatalf("valid firewall_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(fw, []byte(bad)); err == nil {
			t.Fatalf("invalid firewall_enum params accepted: %s", bad)
		}
	}
}

func TestShareEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"share_enum", "share-enum", "linux.share_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.share_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.share_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected share_enum metadata: %+v", b)
		}
	}
	sh, _ := Lookup("linux.share_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(sh, []byte(ok)); err != nil {
			t.Fatalf("valid share_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(sh, []byte(bad)); err == nil {
			t.Fatalf("invalid share_enum params accepted: %s", bad)
		}
	}
}

func TestDriverEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"driver_enum", "driver-enum", "linux.driver_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.driver_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.driver_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected driver_enum metadata: %+v", b)
		}
	}
	drv, _ := Lookup("linux.driver_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(drv, []byte(ok)); err != nil {
			t.Fatalf("valid driver_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(drv, []byte(bad)); err == nil {
			t.Fatalf("invalid driver_enum params accepted: %s", bad)
		}
	}
}

func TestDiskEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"disk_enum", "disk-enum", "linux.disk_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.disk_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.disk_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected disk_enum metadata: %+v", b)
		}
	}
	dsk, _ := Lookup("linux.disk_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(dsk, []byte(ok)); err != nil {
			t.Fatalf("valid disk_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(dsk, []byte(bad)); err == nil {
			t.Fatalf("invalid disk_enum params accepted: %s", bad)
		}
	}
}

func TestArpEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"arp_enum", "arp-enum", "arp", "linux.arp_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.arp_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.arp_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected arp_enum metadata: %+v", b)
		}
	}
	arp, _ := Lookup("linux.arp_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(arp, []byte(ok)); err != nil {
			t.Fatalf("valid arp_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(arp, []byte(bad)); err == nil {
			t.Fatalf("invalid arp_enum params accepted: %s", bad)
		}
	}
}

func TestRouteEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"route_enum", "route-enum", "route", "linux.route_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.route_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.route_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected route_enum metadata: %+v", b)
		}
	}
	rt, _ := Lookup("linux.route_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(rt, []byte(ok)); err != nil {
			t.Fatalf("valid route_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(rt, []byte(bad)); err == nil {
			t.Fatalf("invalid route_enum params accepted: %s", bad)
		}
	}
}

func TestModuleEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"module_enum", "module-enum", "modules", "linux.module_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.module_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.module_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected module_enum metadata: %+v", b)
		}
	}
	mod, _ := Lookup("linux.module_enum")
	for _, ok := range []string{`{}`, `{"pid":0}`, `{"pid":1234}`, `{"max_items":1}`, `{"max_items":512}`, `{"pid":4294967295,"max_items":8}`} {
		if err := ValidateParams(mod, []byte(ok)); err != nil {
			t.Fatalf("valid module_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"pid":-1}`, `{"pid":4294967296}`, `{"pid":"self"}`, `{"unknown":true}`} {
		if err := ValidateParams(mod, []byte(bad)); err == nil {
			t.Fatalf("invalid module_enum params accepted: %s", bad)
		}
	}
}

func TestInterfaceEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"interface_enum", "interface-enum", "ifconfig", "linux.interface_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.interface_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.interface_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected interface_enum metadata: %+v", b)
		}
	}
	ifc, _ := Lookup("linux.interface_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(ifc, []byte(ok)); err != nil {
			t.Fatalf("valid interface_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(ifc, []byte(bad)); err == nil {
			t.Fatalf("invalid interface_enum params accepted: %s", bad)
		}
	}
}

func TestDNSEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"dns_enum", "dns-enum", "dns", "linux.dns_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.dns_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.dns_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 2 || b.OS[0] != "linux" || b.OS[1] != "windows" {
			t.Fatalf("unexpected dns_enum metadata: %+v", b)
		}
	}
	dnsCap, _ := Lookup("linux.dns_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(dnsCap, []byte(ok)); err != nil {
			t.Fatalf("valid dns_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(dnsCap, []byte(bad)); err == nil {
			t.Fatalf("invalid dns_enum params accepted: %s", bad)
		}
	}
}

func TestUnixSocketEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"unix_socket_enum", "unix-socket-enum", "unix_sockets", "linux.unix_socket_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.unix_socket_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.unix_socket_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected unix_socket_enum metadata: %+v", b)
		}
	}
	ux, _ := Lookup("linux.unix_socket_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(ux, []byte(ok)); err != nil {
			t.Fatalf("valid unix_socket_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(ux, []byte(bad)); err == nil {
			t.Fatalf("invalid unix_socket_enum params accepted: %s", bad)
		}
	}
}

func TestSystemdUnitEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"systemd_unit_enum", "systemd-unit-enum", "systemd_units", "linux.systemd_unit_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.systemd_unit_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.systemd_unit_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected systemd_unit_enum metadata: %+v", b)
		}
	}
	sd, _ := Lookup("linux.systemd_unit_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(sd, []byte(ok)); err != nil {
			t.Fatalf("valid systemd_unit_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(sd, []byte(bad)); err == nil {
			t.Fatalf("invalid systemd_unit_enum params accepted: %s", bad)
		}
	}
}

func TestSuidEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"suid_enum", "suid-enum", "suid", "linux.suid_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.suid_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.suid_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected suid_enum metadata: %+v", b)
		}
	}
	suid, _ := Lookup("linux.suid_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(suid, []byte(ok)); err != nil {
			t.Fatalf("valid suid_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(suid, []byte(bad)); err == nil {
			t.Fatalf("invalid suid_enum params accepted: %s", bad)
		}
	}
}

func TestSysctlEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"sysctl_enum", "sysctl-enum", "sysctl", "linux.sysctl_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.sysctl_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.sysctl_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected sysctl_enum metadata: %+v", b)
		}
	}
	sysctl, _ := Lookup("linux.sysctl_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(sysctl, []byte(ok)); err != nil {
			t.Fatalf("valid sysctl_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(sysctl, []byte(bad)); err == nil {
			t.Fatalf("invalid sysctl_enum params accepted: %s", bad)
		}
	}
}

func TestPamEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"pam_enum", "pam-enum", "pam", "linux.pam_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.pam_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.pam_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected pam_enum metadata: %+v", b)
		}
	}
	pam, _ := Lookup("linux.pam_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(pam, []byte(ok)); err != nil {
			t.Fatalf("valid pam_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(pam, []byte(bad)); err == nil {
			t.Fatalf("invalid pam_enum params accepted: %s", bad)
		}
	}
}

func TestKernelConfigEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"kernel_config_enum", "kernel-config-enum", "kconfig", "linux.kernel_config_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.kernel_config_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.kernel_config_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected kernel_config_enum metadata: %+v", b)
		}
	}
	kc, _ := Lookup("linux.kernel_config_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(kc, []byte(ok)); err != nil {
			t.Fatalf("valid kernel_config_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(kc, []byte(bad)); err == nil {
			t.Fatalf("invalid kernel_config_enum params accepted: %s", bad)
		}
	}
}

func TestContainerEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"container_enum", "container-enum", "container", "linux.container_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.container_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.container_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected container_enum metadata: %+v", b)
		}
	}
	ce, _ := Lookup("linux.container_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(ce, []byte(ok)); err != nil {
			t.Fatalf("valid container_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(ce, []byte(bad)); err == nil {
			t.Fatalf("invalid container_enum params accepted: %s", bad)
		}
	}
}

func TestBofAsyncBuiltinAndInProcessFlag(t *testing.T) {
	for _, alias := range []string{"bof_async", "bof-async", "linux.bof_async"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.bof_async" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.bof_async fails linter: %v", err)
		}
		if b.NoiseTier != 3 || b.Delivery.String() != "DELIVERY_SEMANTICS_AT_MOST_ONCE" ||
			b.AIAllowed || b.LeaseMode.String() != "LEASE_MODE_EXCLUSIVE_MUTATE" ||
			len(b.EDRMatrix) == 0 || !b.RequiresCleanState || b.OutputNormalizer == "" {
			t.Fatalf("unexpected linux.bof_async governance metadata: %+v", b)
		}
	}
	asyncCap, _ := Lookup("linux.bof_async")
	for _, ok := range []string{
		`{"action":"list"}`,
		`{"action":"poll","job_id":"bofjob-abc123","offset":0}`,
		`{"action":"stop","job_id":"bofjob-abc123"}`,
		`{"path":"/tmp/x.o"}`,
		`{"coff_base64":"AA==","args_base64":"AAAAAA==","entry":"go","timeout_ms":1000}`,
		`{"action":"start","path":"/tmp/x.o","timeout_ms":1800000}`,
	} {
		if err := ValidateParams(asyncCap, []byte(ok)); err != nil {
			t.Fatalf("valid linux.bof_async params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"action":"explode"}`,
		`{"action":"start"}`,
		`{"action":"poll"}`,
		`{"action":"poll","job_id":"bad id"}`,
		`{"action":"poll","job_id":"j1","path":"/tmp/x.o"}`,
		`{"action":"stop","job_id":"j1","offset":0}`,
		`{"action":"list","job_id":"j1"}`,
		`{"action":"poll","job_id":"j1","offset":-1}`,
		`{"action":"poll","job_id":"j1","offset":1048577}`,
		`{"path":"/tmp/x.o","timeout_ms":999}`,
		`{"path":"/tmp/x.o","timeout_ms":1800001}`,
		`{"path":"/tmp/x.o","entry":"bad entry"}`,
		`{"path":"/tmp/x.o","args_base64":"***"}`,
		`{"coff_base64":"***"}`,
		`{"action":"list","bogus":1}`,
	} {
		if err := ValidateParams(asyncCap, []byte(bad)); err == nil {
			t.Fatalf("invalid linux.bof_async params accepted: %s", bad)
		}
	}
	bof, _ := Lookup("linux.bof")
	if err := ValidateParams(bof, []byte(`{"path":"/tmp/x.o","in_process":true}`)); err != nil {
		t.Fatalf("in_process true rejected: %v", err)
	}
	if err := ValidateParams(bof, []byte(`{"path":"/tmp/x.o","in_process":false}`)); err != nil {
		t.Fatalf("in_process false rejected: %v", err)
	}
	if err := ValidateParams(bof, []byte(`{"path":"/tmp/x.o","in_process":"yes"}`)); err == nil {
		t.Fatal("non-boolean in_process accepted")
	}
}

func TestFileCapEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"file_cap_enum", "file-cap-enum", "filecaps", "getcap", "linux.file_cap_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.file_cap_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.file_cap_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected file_cap_enum metadata: %+v", b)
		}
	}
	fc, _ := Lookup("linux.file_cap_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(fc, []byte(ok)); err != nil {
			t.Fatalf("valid file_cap_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(fc, []byte(bad)); err == nil {
			t.Fatalf("invalid file_cap_enum params accepted: %s", bad)
		}
	}
}

func TestSudoersEnumBuiltin(t *testing.T) {
	for _, alias := range []string{"sudoers_enum", "sudoers-enum", "sudoers", "linux.sudoers_enum"} {
		b, ok := Lookup(alias)
		if !ok || b.ID != "linux.sudoers_enum" {
			t.Fatalf("alias %q resolved to %q (ok=%v)", alias, b.ID, ok)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("linux.sudoers_enum fails linter: %v", err)
		}
		if b.NoiseTier != 1 || b.AIAllowed != true || b.LeaseMode.String() != "LEASE_MODE_SHARED_READ" ||
			len(b.OS) != 1 || b.OS[0] != "linux" {
			t.Fatalf("unexpected sudoers_enum metadata: %+v", b)
		}
	}
	su, _ := Lookup("linux.sudoers_enum")
	for _, ok := range []string{`{}`, `{"max_items":1}`, `{"max_items":512}`} {
		if err := ValidateParams(su, []byte(ok)); err != nil {
			t.Fatalf("valid sudoers_enum params rejected: %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"max_items":0}`, `{"max_items":513}`, `{"max_items":"many"}`, `{"unknown":true}`} {
		if err := ValidateParams(su, []byte(bad)); err == nil {
			t.Fatalf("invalid sudoers_enum params accepted: %s", bad)
		}
	}
}
