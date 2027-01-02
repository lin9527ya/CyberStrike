//go:build linux && amd64 && cgo

package main

/*
#include <stdint.h>
*/
import "C"

import "unsafe"

//export csGhostLoaderTextSleep
func csGhostLoaderTextSleep(rangesPtr unsafe.Pointer, count C.int, sleepMs C.uint64_t) C.int {
	if rangesPtr == nil || count <= 0 {
		return -1
	}
	ranges := unsafe.Slice((*textRange)(rangesPtr), int(count))
	if err := protectTextRangesSleep(ranges, uint64(sleepMs)); err != nil {
		return -1
	}
	return 0
}
