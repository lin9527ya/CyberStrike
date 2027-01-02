//go:build linux && amd64 && cgo

package main

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>

typedef int (*cs_ghost_entry_t)(void);

static int cs_call_ghost_entry(const char *path) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        return -1;
    }
    cs_ghost_entry_t fn = (cs_ghost_entry_t)dlsym(h, "ghost_entry");
    if (!fn) {
        return -2;
    }
    return fn();
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

func sharedLoaderSupported() bool { return true }

func callSharedCore(path string) (int, error) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	rc := int(C.cs_call_ghost_entry(cpath))
	if rc < 0 {
		return rc, fmt.Errorf("shared ghost core load failed (%d)", rc)
	}
	return rc, nil
}
