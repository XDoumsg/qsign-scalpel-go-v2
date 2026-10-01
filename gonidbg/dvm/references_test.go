package dvm

import "testing"

func TestReferenceAliasesHaveIndependentLifetimes(t *testing.T) {
	vm := NewVM()
	source := NewByteArray(vm, []byte{1, 2})
	obj := vm.Deref(source)
	global := vm.NewGlobalRef(source)
	local := vm.NewLocalRef(global)
	global2 := vm.NewGlobalRef(global)
	if source == global || global == local || global2 == global || local == 0 {
		t.Fatal("reference creation did not return distinct live handles")
	}
	for ref, kind := range map[Ref]ObjectRefType{source: LocalRefType, local: LocalRefType, global: GlobalRefType, global2: GlobalRefType} {
		if vm.GetObjectRefType(ref) != kind || vm.Deref(ref) != obj || !vm.IsSameObject(source, ref) {
			t.Fatalf("alias %x has wrong type or identity", ref)
		}
	}
	vm.DeleteLocalRef(source)
	vm.DeleteLocalRef(source) // duplicate deletion must not affect aliases
	if vm.Deref(source) != nil || vm.GetObjectRefType(source) != InvalidRefType {
		t.Fatal("deleted local remains live")
	}
	vm.Deref(global).Value.([]byte)[0] = 9
	if vm.Deref(local).Value.([]byte)[0] != 9 {
		t.Fatal("aliases do not share the same object")
	}
	vm.DeleteGlobalRef(global)
	if vm.Deref(global) != nil || vm.Deref(local) != obj || vm.Deref(global2) != obj {
		t.Fatal("global deletion affected a surviving alias")
	}
	vm.DeleteLocalRef(local)
	vm.DeleteGlobalRef(global2)
	if len(vm.objs) != 0 {
		t.Fatalf("reference table retains %d deleted entries", len(vm.objs))
	}
	fresh := vm.Box(obj)
	if fresh == source || fresh == local || fresh == global || fresh == global2 {
		t.Fatal("deleted handle was reused")
	}
}

func TestReferenceNullInvalidAndWrongKind(t *testing.T) {
	vm := NewVM()
	if vm.Box(nil) != 0 {
		t.Fatal("nil must box to JNI null")
	}
	local := NewString(vm, "hello")
	global := vm.NewGlobalRef(local)
	vm.DeleteGlobalRef(local)
	vm.DeleteLocalRef(global)
	if vm.Deref(local) == nil || vm.Deref(global) == nil {
		t.Fatal("wrong-kind deletion released a live handle")
	}
	stale := vm.NewLocalRef(local)
	vm.DeleteLocalRef(stale)
	for _, ref := range []Ref{0, -1, 0x123456, stale} {
		if vm.NewLocalRef(ref) != 0 || vm.NewGlobalRef(ref) != 0 || vm.GetObjectRefType(ref) != InvalidRefType {
			t.Fatalf("invalid handle %x produced a reference or valid type", ref)
		}
		vm.DeleteLocalRef(ref)
		vm.DeleteGlobalRef(ref)
	}
	if !vm.IsSameObject(0, 0) || vm.IsSameObject(local, 0) || vm.IsSameObject(0, global) || vm.IsSameObject(stale, 0) || vm.IsSameObject(stale, stale) {
		t.Fatal("incorrect null or stale-reference identity")
	}
	if vm.IsSameObject(local, NewString(vm, "hello")) {
		t.Fatal("distinct objects with equal payloads compare identical")
	}
	if !vm.IsSameObject(local, vm.Box(vm.Deref(local))) {
		t.Fatal("boxing the same object lost identity")
	}
}

func TestDeletingThrowableReferencePreservesPendingException(t *testing.T) {
	vm := NewVM()
	ref := vm.NewObject(vm.ResolveClass("java/lang/Throwable"), "message")
	obj := vm.Deref(ref)
	vm.ThrowException(obj)
	vm.DeleteLocalRef(ref)
	if !vm.ExceptionCheck() || vm.ExceptionOccurred() != obj {
		t.Fatal("deleting throwable handle cleared pending exception")
	}
	occurred := vm.Box(vm.ExceptionOccurred())
	vm.ExceptionClear()
	if vm.Deref(occurred) != obj {
		t.Fatal("clearing exception invalidated its local reference")
	}
}

func TestReferenceExhaustionDoesNotReuseHandlesOrMemberIDs(t *testing.T) {
	vm := NewVM()
	ref := NewString(vm, "retained")
	obj := vm.Deref(ref)
	vm.nextRef = 0x6fff_ffff
	last := vm.NewGlobalRef(ref)
	if last != 0x6fff_ffff || vm.NewLocalRef(ref) != 0 || vm.Box(obj) != 0 {
		t.Fatal("reference allocation crossed member-ID boundary")
	}
	if vm.Deref(ref) != obj || vm.Deref(last) != obj {
		t.Fatal("exhaustion corrupted existing references")
	}
}
