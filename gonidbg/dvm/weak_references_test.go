package dvm

import "testing"

func TestWeakGlobalReferenceLifecycle(t *testing.T) {
	vm := NewVM()
	source := NewString(vm, "retained")
	obj := vm.Deref(source)
	weak := vm.NewWeakGlobalRef(source)
	weak2 := vm.NewWeakGlobalRef(weak)
	global := vm.NewGlobalRef(weak)
	local := vm.NewLocalRef(weak)
	seen := map[Ref]bool{}
	for ref, kind := range map[Ref]ObjectRefType{source: LocalRefType, weak: WeakGlobalRefType, weak2: WeakGlobalRefType, global: GlobalRefType, local: LocalRefType} {
		if ref == 0 || seen[ref] || vm.GetObjectRefType(ref) != kind || vm.Deref(ref) != obj || !vm.IsSameObject(source, ref) {
			t.Fatalf("invalid alias %x, kind %d", ref, kind)
		}
		seen[ref] = true
	}
	if len(seen) != 5 {
		t.Fatal("reference creation reused handles")
	}
	vm.DeleteLocalRef(weak)
	vm.DeleteGlobalRef(weak)
	vm.DeleteWeakGlobalRef(local)
	vm.DeleteWeakGlobalRef(global)
	if vm.GetObjectRefType(weak) != WeakGlobalRefType || vm.GetObjectRefType(local) != LocalRefType || vm.GetObjectRefType(global) != GlobalRefType {
		t.Fatal("wrong-kind delete invalidated a reference")
	}
	vm.DeleteLocalRef(source)
	vm.DeleteLocalRef(local)
	vm.DeleteGlobalRef(global)
	if vm.Deref(weak) != obj || !vm.IsSameObject(weak, weak2) {
		t.Fatal("weak references must retain the object without simulated Java GC")
	}
	promoted := vm.NewGlobalRef(weak)
	vm.DeleteWeakGlobalRef(weak)
	vm.DeleteWeakGlobalRef(weak)
	if vm.Deref(promoted) != obj || vm.Deref(weak2) != obj || vm.GetObjectRefType(weak) != InvalidRefType {
		t.Fatal("weak deletion affected an alias")
	}
	vm.DeleteWeakGlobalRef(weak2)
	for _, ref := range []Ref{0, source, weak, weak2, -1, 0x6fffffff} {
		if vm.NewWeakGlobalRef(ref) != 0 || vm.NewLocalRef(ref) != 0 || vm.NewGlobalRef(ref) != 0 || vm.GetObjectRefType(ref) != InvalidRefType {
			t.Fatalf("invalid reference %x cloned or classified as live", ref)
		}
		vm.DeleteWeakGlobalRef(ref)
	}
}

func TestWeakGlobalSurvivesLocalFramesAndThreadCleanup(t *testing.T) {
	vm := NewVM()
	main := vm.SwapLocalRefState(nil)
	if vm.PushLocalFrame(1) != 0 {
		t.Fatal("PushLocalFrame failed")
	}
	source := NewString(vm, "worker")
	obj := vm.Deref(source)
	weak := vm.NewWeakGlobalRef(source)
	promoted := vm.PopLocalFrame(weak)
	if vm.Deref(source) != nil || vm.GetObjectRefType(promoted) != LocalRefType || vm.Deref(promoted) != obj || vm.GetObjectRefType(weak) != WeakGlobalRefType {
		t.Fatal("PopLocalFrame lost weak object or failed to promote it")
	}
	worker := vm.SwapLocalRefState(main)
	vm.ClearLocalRefState(worker)
	if vm.Deref(promoted) != nil || vm.Deref(weak) != obj || vm.GetObjectRefType(weak) != WeakGlobalRefType {
		t.Fatal("thread local cleanup affected weak global")
	}
	local := vm.NewLocalRef(weak)
	vm.DeleteWeakGlobalRef(weak)
	if vm.Deref(local) != obj {
		t.Fatal("new thread's local lost object after weak deletion")
	}
}

func TestWeakGlobalReferenceHandleExhaustion(t *testing.T) {
	vm := NewVM()
	source := NewString(vm, "value")
	vm.nextRef = 0x6fffffff
	last := vm.NewWeakGlobalRef(source)
	if last != 0x6fffffff || vm.GetObjectRefType(last) != WeakGlobalRefType || vm.NewWeakGlobalRef(source) != 0 {
		t.Fatal("weak reference crossed member-ID range")
	}
}
