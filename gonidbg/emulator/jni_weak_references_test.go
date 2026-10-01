package emulator

import (
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
)

func TestJNIWeakGlobalReferenceSlots(t *testing.T) {
	for slot, name := range map[int]string{226: "NewWeakGlobalRef", 227: "DeleteWeakGlobalRef", 232: "GetObjectRefType"} {
		count := 0
		for _, supported := range supportedJNISlots() {
			if supported == slot {
				count++
			}
		}
		if count != 1 || jniLabel(slot) != name {
			t.Fatalf("JNI slot %d: registered %d times, label %q", slot, count, jniLabel(slot))
		}
	}
}

func TestJNIWeakGlobalReferenceDispatcher(t *testing.T) {
	e, call := referenceDispatcher()
	if call(19, 1) != 0 {
		t.Fatal("PushLocalFrame failed")
	}
	source := uint64(dvm.NewString(e.vm, "retained"))
	obj := e.vm.Deref(dvm.Ref(source))
	weak := call(226, source)
	weak2 := call(226, weak)
	if weak == 0 || weak == source || weak2 == weak || call(232, weak) != 3 || call(232, weak2) != 3 || call(jniIsSameObject, weak, source) != 1 {
		t.Fatal("weak global creation or type incorrect")
	}
	local := call(20, weak)
	global := call(jniNewGlobalRef, weak)
	if call(232, source) != 0 || call(232, local) != 1 || call(232, global) != 2 || call(jniIsSameObject, local, weak) != 1 {
		t.Fatal("weak reference did not survive frame pop or convert to strong aliases")
	}
	call(jniDeleteLocalRef, weak)
	call(jniDeleteGlobalRef, weak)
	call(227, local)
	call(227, global)
	if call(232, weak) != 3 || call(232, local) != 1 || call(232, global) != 2 {
		t.Fatal("wrong-kind delete invalidated a reference")
	}
	call(jniDeleteLocalRef, local)
	call(jniDeleteGlobalRef, global)
	if e.vm.Deref(dvm.Ref(weak)) != obj || call(jniIsSameObject, weak, weak2) != 1 {
		t.Fatal("weak reference lost object after all strong handles deleted")
	}
	local = call(jniNewLocalRef, weak)
	call(227, weak)
	call(227, weak)
	if call(232, weak) != 0 || call(232, weak2) != 3 || e.vm.Deref(dvm.Ref(local)) != obj {
		t.Fatal("weak delete affected aliases")
	}
	call(227, weak2)
	for _, ref := range []uint64{0, source, weak, weak2, 0x6fffffff} {
		if call(226, ref) != 0 || call(232, ref) != 0 {
			t.Fatalf("invalid reference %x cloned or classified as live", ref)
		}
		call(227, ref)
	}
}
