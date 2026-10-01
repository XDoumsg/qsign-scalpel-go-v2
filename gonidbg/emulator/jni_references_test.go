package emulator

import (
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
)

func referenceDispatcher() (*Emulator, func(int, ...uint64) uint64) {
	b := &arrayRegionBackend{regs: map[emu.Reg]uint64{}, memory: make([]byte, 4096)}
	copy(b.memory[128:], "example/Widget\x00")
	vm := dvm.NewVM()
	e := &Emulator{be: b, vm: vm, classMeta: vm.ResolveClass("java/lang/Class")}
	return e, func(slot int, args ...uint64) uint64 {
		for i, arg := range args {
			b.regs[emu.RegX1+emu.Reg(i)] = arg
		}
		e.handleJNI(slot, b)
		return b.regs[emu.RegX0]
	}
}

func TestJNIReferenceDispatcherLifecycle(t *testing.T) {
	e, call := referenceDispatcher()
	original := uint64(dvm.NewString(e.vm, "same value"))
	distinct := uint64(dvm.NewString(e.vm, "same value"))
	global := call(jniNewGlobalRef, original)
	local := call(jniNewLocalRef, global)
	if original == global || original == local || global == local || global == 0 || local == 0 {
		t.Fatal("aliases must be fresh non-null handles")
	}
	for _, tc := range []struct{ ref, kind uint64 }{{original, 1}, {local, 1}, {global, 2}, {0, 0}, {0x6fffffff, 0}} {
		if got := call(232, tc.ref); got != tc.kind {
			t.Fatalf("GetObjectRefType(%x)=%d want %d", tc.ref, got, tc.kind)
		}
	}
	for _, tc := range []struct{ a, b, want uint64 }{{original, local, 1}, {global, local, 1}, {original, distinct, 0}, {0, 0, 1}, {original, 0, 0}, {0, original, 0}, {0x6fffffff, 0x6fffffff, 0}} {
		if call(jniIsSameObject, tc.a, tc.b) != tc.want {
			t.Fatalf("IsSameObject(%x,%x)", tc.a, tc.b)
		}
	}
	call(jniDeleteGlobalRef, local)
	call(jniDeleteLocalRef, global)
	if call(232, local) != 1 || call(232, global) != 2 {
		t.Fatal("wrong-kind delete invalidated alias")
	}
	call(jniDeleteLocalRef, original)
	call(jniDeleteLocalRef, original)
	if call(232, original) != 0 || call(jniIsSameObject, original, original) != 0 || call(jniIsSameObject, original, 0) != 0 {
		t.Fatal("stale handle still valid")
	}
	if call(jniIsSameObject, global, local) != 1 {
		t.Fatal("source deletion invalidated aliases")
	}
	call(jniDeleteGlobalRef, global)
	if call(232, global) != 0 || call(232, local) != 1 {
		t.Fatal("global deletion invalidated local")
	}
	call(jniDeleteLocalRef, local)
	for _, ref := range []uint64{0, original, global, local, 0x6fffffff} {
		if call(jniNewLocalRef, ref) != 0 || call(jniNewGlobalRef, ref) != 0 {
			t.Fatal("null/stale reference cloned")
		}
		call(jniDeleteGlobalRef, ref)
		call(jniDeleteLocalRef, ref)
	}
}

func TestJNIFindClassSurvivesHandleDeletion(t *testing.T) {
	e, call := referenceDispatcher()
	first := call(jniFindClass, 128)
	obj := e.vm.Deref(dvm.Ref(first))
	if obj == nil || e.derefClass(first).Name != "example/Widget" {
		t.Fatal("FindClass failed")
	}
	global := call(jniNewGlobalRef, first)
	call(jniDeleteLocalRef, first)
	second := call(jniFindClass, 128)
	if second == first || call(232, second) != 1 || call(jniIsSameObject, second, global) != 1 {
		t.Fatal("cached class did not return fresh local")
	}
	call(jniDeleteLocalRef, second)
	call(jniDeleteGlobalRef, global)
	third := call(jniFindClass, 128)
	if e.vm.Deref(dvm.Ref(third)) != obj || call(232, third) != 1 {
		t.Fatal("class cache lost persistent identity")
	}
	instance := e.vm.NewObject(e.derefClass(third), nil)
	fromObject := call(jniGetObjectClass, uint64(instance))
	if fromObject == third || call(jniIsSameObject, third, fromObject) != 1 {
		t.Fatal("GetObjectClass identity differs")
	}
}

func TestJNIObjectArraysOwnObjects(t *testing.T) {
	for _, kind := range []string{"new", "legacy", "objects"} {
		t.Run(kind, func(t *testing.T) {
			e, call := referenceDispatcher()
			initial := uint64(dvm.NewString(e.vm, "initial"))
			obj := e.vm.Deref(dvm.Ref(initial))
			var array uint64
			switch kind {
			case "new":
				array = call(jniNewObjectArray, 2, 0, initial)
			case "legacy":
				array = uint64(e.vm.NewObject(e.vm.ResolveClass("[Ljava/lang/Object;"), []dvm.Ref{dvm.Ref(initial), 0}))
			case "objects":
				array = uint64(e.vm.NewObject(e.vm.ResolveClass("[Ljava/lang/Object;"), []*dvm.Object{obj, nil}))
			}
			first := call(jniGetObjectArrayElement, array, 0)
			second := call(jniGetObjectArrayElement, array, 0)
			if first == initial || second == first || call(232, first) != 1 || call(jniIsSameObject, first, second) != 1 {
				t.Fatal("Get must return fresh local")
			}
			call(jniDeleteLocalRef, first)
			call(jniDeleteLocalRef, second)
			call(jniDeleteLocalRef, initial)
			again := call(jniGetObjectArrayElement, array, 0)
			if e.vm.Deref(dvm.Ref(again)) != obj {
				t.Fatal("deletion invalidated array element")
			}
			replacement := uint64(dvm.NewString(e.vm, "replacement"))
			replacementObj := e.vm.Deref(dvm.Ref(replacement))
			call(jniSetObjectArrayElement, array, 1, replacement)
			call(jniDeleteLocalRef, replacement)
			got := call(jniGetObjectArrayElement, array, 1)
			if e.vm.Deref(dvm.Ref(got)) != replacementObj {
				t.Fatal("Set retained external handle")
			}
			call(jniSetObjectArrayElement, array, 0, 0)
			if call(jniGetObjectArrayElement, array, 0) != 0 || call(jniGetArrayLength, array) != 2 {
				t.Fatal("null or length regression")
			}
		})
	}
}

func TestJNINewObjectArrayOwnsInitializerBeforeFirstGet(t *testing.T) {
	e, call := referenceDispatcher()
	initial := uint64(dvm.NewString(e.vm, "initial"))
	obj := e.vm.Deref(dvm.Ref(initial))
	array := call(jniNewObjectArray, 1, 0, initial)
	call(jniDeleteLocalRef, initial)
	got := call(jniGetObjectArrayElement, array, 0)
	if e.vm.Deref(dvm.Ref(got)) != obj {
		t.Fatal("initializer lost before first Get")
	}
}
