package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"sync"
	"time"
	"unsafe"

	"qsign/internal/libserver"
)

var state struct {
	sync.Mutex
	instance *libserver.Instance
	lastErr  string
}

//export qsign_web_start
func qsign_web_start(configPath, repoRoot, addr, engine *C.char) C.int {
	state.Lock()
	defer state.Unlock()
	if state.instance != nil {
		state.lastErr = "qsign web server already started"
		return -1
	}
	inst, err := libserver.Start(libserver.Options{
		ConfigPath: goString(configPath),
		RepoRoot:   goString(repoRoot),
		Addr:       goString(addr),
		Engine:     goString(engine),
		Web:        true,
	})
	if err != nil {
		state.lastErr = err.Error()
		return -1
	}
	state.instance = inst
	state.lastErr = ""
	return 0
}

//export qsign_web_stop
func qsign_web_stop() C.int {
	state.Lock()
	inst := state.instance
	state.instance = nil
	state.Unlock()
	if inst == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := inst.Stop(ctx); err != nil {
		state.Lock()
		state.lastErr = err.Error()
		state.Unlock()
		return -1
	}
	return 0
}

//export qsign_web_addr
func qsign_web_addr() *C.char {
	state.Lock()
	defer state.Unlock()
	if state.instance == nil {
		return C.CString("")
	}
	return C.CString(state.instance.Addr())
}

//export qsign_web_last_error
func qsign_web_last_error() *C.char {
	state.Lock()
	defer state.Unlock()
	return C.CString(state.lastErr)
}

//export qsign_web_free
func qsign_web_free(ptr *C.char) {
	C.free(unsafe.Pointer(ptr))
}

func goString(s *C.char) string {
	if s == nil {
		return ""
	}
	return C.GoString(s)
}

func main() {}
