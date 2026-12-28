// Package web embeds the npm-built CyberStrike operator workbench (Vite +
// React + TypeScript + Tailwind, built into web/dist). It is served by
// Teamserver under /ui/ and consumes the Connect-compatible unary JSON
// endpoint mounted at /cyberstrike.v1.ControlService/<Method>.
package web

import "embed"

//go:embed all:dist
var Assets embed.FS
