package emulator

import (
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
)

func TestJNILocalFrameDispatcherNestedLifecycle(t *testing.T) {
	e, call := referenceDispatcher()
	root := call(jniFindClass, 128)
	if call(19, 1) != 0 {
		t.Fatal("PushLocalFrame failed")
	}
	outer := call(jniNewLocalRef, root)
	if call(19, 0) != 0 || call(26, 16) != 0 {
		t.Fatal("nested push/ensure failed")
	}
	inner := call(jniFindClass, 128)
	global := call(jniNewGlobalRef, inner)
	deleted := call(jniNewLocalRef, inner)
	call(jniDeleteLocalRef, deleted)
	promoted := call(20, inner)
	if promoted == 0 || promoted == inner || call(jniIsSameObject, promoted, global) != 1 {
		t.Fatal("PopLocalFrame did not promote result to fresh local")
	}
	if call(232, inner) != 0 || call(232, deleted) != 0 || call(232, outer) != 1 || call(232, global) != 2 {
		t.Fatal("inner cleanup corrupted lifetime")
	}
	call(20, 0)
	if call(232, promoted) != 0 || call(232, outer) != 0 || call(232, root) != 1 || call(232, global) != 2 {
		t.Fatal("promoted local did not belong to parent frame")
	}
	if call(20, root) != 0 || e.vm.Deref(dvm.Ref(root)) == nil {
		t.Fatal("unmatched pop damaged implicit root")
	}
}

func TestJNILocalFrameDispatcherResultSources(t *testing.T) {
	for _, source := range []string{"parent", "global", "stale", "null"} {
		t.Run(source, func(t *testing.T) {
			e, call := referenceDispatcher()
			root := uint64(dvm.NewString(e.vm, "object"))
			result := root
			switch source {
			case "global":
				result = call(jniNewGlobalRef, root)
			case "stale":
				result = call(jniNewLocalRef, root)
				call(jniDeleteLocalRef, result)
			case "null":
				result = 0
			}
			call(19, 2)
			child := call(jniNewLocalRef, root)
			got := call(20, result)
			if call(232, child) != 0 || call(232, root) != 1 {
				t.Fatal("incorrect cleanup")
			}
			if source == "stale" || source == "null" {
				if got != 0 {
					t.Fatal("invalid result became live")
				}
			} else if got == result || call(232, got) != 1 || call(jniIsSameObject, got, root) != 1 {
				t.Fatal("external result not promoted")
			}
		})
	}
}

func TestJNILocalFrameDispatcherCapacityFailures(t *testing.T) {
	e, call := referenceDispatcher()
	call(19, 2)
	local := call(jniFindClass, 128)
	for _, slot := range []int{19, 26} {
		if int32(call(slot, 0xffffffff)) != -1 || e.vm.ExceptionCheck() {
			t.Fatal("negative capacity must fail without exception")
		}
		if int32(call(slot, uint64(dvm.MaxLocalCapacity)+1)) != -4 || !e.vm.ExceptionCheck() {
			t.Fatal("oversized capacity must report OOM")
		}
		if e.vm.ExceptionOccurred().Class.Name != "java/lang/OutOfMemoryError" {
			t.Fatal("wrong exception class")
		}
		e.vm.ExceptionClear()
		if call(slot, 0x100000001) != 0 {
			t.Fatal("jint was not truncated to 32 bits")
		}
		if slot == 19 {
			call(20, 0)
		}
	}
	call(20, 0)
	if call(232, local) != 0 {
		t.Fatal("failed push changed frame stack")
	}
}

func TestJNILocalFrameDispatcherThreadStates(t *testing.T) {
	e, call := referenceDispatcher()
	root := call(jniFindClass, 128)
	call(19, 1)
	main := call(jniNewLocalRef, root)
	mainState := e.vm.SwapLocalRefState(nil)
	workerRoot := call(jniFindClass, 128)
	call(19, 1)
	worker := call(jniNewLocalRef, workerRoot)
	global := call(jniNewGlobalRef, worker)
	workerState := e.vm.SwapLocalRefState(mainState)
	call(20, 0)
	if call(232, main) != 0 || call(232, worker) != 1 {
		t.Fatal("main pop affected worker frame")
	}
	mainState = e.vm.SwapLocalRefState(workerState)
	promoted := call(20, worker)
	workerState = e.vm.SwapLocalRefState(mainState)
	e.vm.ClearLocalRefState(workerState)
	if call(232, promoted) != 0 || call(232, workerRoot) != 0 || call(232, root) != 1 || call(232, global) != 2 {
		t.Fatal("thread teardown did not isolate locals/globals")
	}
}

func TestJNILocalFrameDispatcherPendingExceptionSurvives(t *testing.T) {
	e, call := referenceDispatcher()
	call(19, 1)
	ref := e.vm.NewObject(e.vm.ResolveClass("java/lang/Throwable"), "pending")
	obj := e.vm.Deref(ref)
	e.vm.ThrowException(obj)
	call(20, 0)
	if e.vm.Deref(ref) != nil || !e.vm.ExceptionCheck() || e.vm.ExceptionOccurred() != obj {
		t.Fatal("frame pop lost exception object or retained its local")
	}
}
