package main

import (
	"strings"
	"testing"
)

func TestBuildRejectsGoImplantLanguage(t *testing.T) {
	saved := buildFlags
	defer func() { buildFlags = saved }()

	buildFlags.listener = "listener-test"
	buildFlags.out = "payload-test"
	buildFlags.implantLang = "go"
	err := buildCmd.RunE(buildCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "Go 构建路径已删除") {
		t.Fatalf("explicit --implant-lang go error = %v, want Go build path removed", err)
	}

	buildFlags.implantLang = ""
	t.Setenv("CYBERSTRIKE_IMPLANT_LANG", "go")
	err = buildCmd.RunE(buildCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "Go 构建路径已删除") {
		t.Fatalf("CYBERSTRIKE_IMPLANT_LANG=go error = %v, want Go build path removed", err)
	}

	buildFlags.implantLang = "python"
	t.Setenv("CYBERSTRIKE_IMPLANT_LANG", "")
	err = buildCmd.RunE(buildCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "only rust is supported") {
		t.Fatalf("unknown language error = %v, want only rust", err)
	}
}
