// Package web embeds the zero-build governance console served by Teamserver.
// It consumes the same Protobuf messages through a Connect-compatible unary
// JSON endpoint mounted at /cyberstrike.v1.ControlService/<Method>.
package web

import "embed"

//go:embed public/*
var Assets embed.FS
