package dvm

import "testing"

func TestLocalFrameTracksAllLocalAllocations(t *testing.T) {
	vm := NewVM()
	root := NewString(vm, "root")
	if vm.PushLocalFrame(1) != 0 {
		t.Fatal("push failed")
	}
	obj := &Object{Class: vm.ResolveClass("example/Object")}
	refs := []Ref{vm.Box(obj), vm.NewObject(obj.Class, nil), NewString(vm, "string"), NewByteArray(vm, []byte{1}), vm.NewLocalRef(root)}
	global := vm.NewGlobalRef(refs[0])
	vm.DeleteLocalRef(refs[1])
	if len(vm.local.cur.refs) != len(refs)-1 {
		t.Fatal("deleted local retained by frame")
	}
	vm.PopLocalFrame(0)
	for _, ref := range refs {
		if vm.Deref(ref) != nil {
			t.Fatalf("frame retained %x", ref)
		}
	}
	if vm.Deref(root) == nil || vm.Deref(global) != obj {
		t.Fatal("pop invalidated outer/global")
	}
}

func TestLocalFrameCapacityHandleExhaustion(t *testing.T) {
	vm := NewVM()
	vm.nextRef = 0x6fff_ffff
	before := vm.local.cur
	if vm.PushLocalFrame(2) != -4 || vm.local.cur != before || !vm.ExceptionCheck() {
		t.Fatal("failed push changed frame or lacked OOM")
	}
	vm.ExceptionClear()
	if vm.EnsureLocalCapacity(2) != -4 || !vm.ExceptionCheck() {
		t.Fatal("ensure ignored exhausted handle space")
	}
	vm.ExceptionClear()
	if vm.PushLocalFrame(1) != 0 || vm.EnsureLocalCapacity(1) != 0 {
		t.Fatal("last handle capacity rejected")
	}
	last := NewString(vm, "last")
	if last != 0x6fff_ffff || vm.EnsureLocalCapacity(1) != -4 {
		t.Fatal("handle-space boundary ignored")
	}
	vm.ExceptionClear()
	if vm.PopLocalFrame(last) != 0 || !vm.ExceptionCheck() {
		t.Fatal("failed promotion must report OOM")
	}
	if vm.Deref(last) != nil || vm.EnsureLocalCapacity(1) != -4 {
		t.Fatal("pop recycled exhausted handle IDs")
	}
}
