//go:build linux && amd64

#include "textflag.h"
#include "funcdata.h"

// func callMS(fn, args, n uintptr) uintptr
// The 32-byte local frame is the shadow space required by the Microsoft x64
// ABI. The callee receives args in RCX and n in RDX.
TEXT ·callMS(SB), NOSPLIT, $32-32
	NO_LOCAL_POINTERS
	MOVQ fn+0(FP), AX
	MOVQ args+8(FP), CX
	MOVQ n+16(FP), DX
	CALL AX
	MOVQ AX, ret+24(FP)
	RET
