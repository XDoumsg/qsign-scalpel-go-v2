package emulator

import (
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
)

func TestJNIObjectArrayComponentAndStore(t *testing.T) {
	b := &arrayRegionBackend{regs: make(map[emu.Reg]uint64)}
	e := &Emulator{be: b, vm: dvm.NewVM()}
	iface := e.vm.ResolveClass("pkg/I")
	iface.AccessFlags = dvm.AccInterface
	iface.Super = e.vm.ResolveClass("java/lang/Object") // DEX interface superclass.
	child := e.vm.ResolveClass("pkg/Child")
	child.Interfaces = []*dvm.Class{iface}
	initial := e.vm.NewObject(child, "initial")
	component := e.classRef(iface.Name)
	b.regs[emu.RegX1], b.regs[emu.RegX2], b.regs[emu.RegX3] = 1, uint64(component), uint64(initial)
	e.handleJNI(jniNewObjectArray, b)
	array := dvm.Ref(int32(b.regs[emu.RegX0]))
	obj := e.vm.Deref(array)
	if obj == nil || obj.Class.Name != "[Lpkg/I;" || obj.Class.Component != iface {
		t.Fatal("component metadata lost")
	}
	wrong := dvm.NewString(e.vm, "wrong")
	b.regs[emu.RegX1], b.regs[emu.RegX2], b.regs[emu.RegX3] = uint64(array), 0, uint64(wrong)
	e.handleJNI(jniSetObjectArrayElement, b)
	if ex := e.vm.ExceptionOccurred(); ex == nil || ex.Class.Name != "java/lang/ArrayStoreException" {
		t.Fatalf("exception=%v", ex)
	}
	if obj.Value.([]*dvm.Object)[0] != e.vm.Deref(initial) {
		t.Fatal("failed store mutated array")
	}
	e.vm.ExceptionClear()
	b.regs[emu.RegX3] = 0
	e.handleJNI(jniSetObjectArrayElement, b)
	if e.vm.ExceptionCheck() || obj.Value.([]*dvm.Object)[0] != nil {
		t.Fatal("null store failed")
	}
	b.regs[emu.RegX1] = uint64(component)
	e.handleJNI(10, b)
	if b.regs[emu.RegX0] != 0 {
		t.Fatal("interface superclass must be null")
	}
	b.regs[emu.RegX1], b.regs[emu.RegX2] = uint64(e.classRef(child.Name)), uint64(component)
	e.handleJNI(11, b)
	if b.regs[emu.RegX0] != 1 {
		t.Fatal("IsAssignableFrom interface failed")
	}
	b.regs[emu.RegX1], b.regs[emu.RegX2], b.regs[emu.RegX3] = 0, uint64(component), uint64(wrong)
	e.handleJNI(jniNewObjectArray, b)
	if ex := e.vm.ExceptionOccurred(); b.regs[emu.RegX0] != 0 || ex == nil || ex.Class.Name != "java/lang/ArrayStoreException" {
		t.Fatal("incompatible initial value accepted")
	}
}

func TestJNIArrayCreationBounds(t *testing.T) {
	for _, slot := range []int{jniNewObjectArray, jniNewByteArray} {
		for _, arg := range []uint64{0, 2, 0xdeadbeef00000002, 0xffffffff, ^uint64(0), 0x80000000} {
			b := &arrayRegionBackend{regs: make(map[emu.Reg]uint64)}
			e := &Emulator{be: b, vm: dvm.NewVM()}
			init := dvm.NewString(e.vm, "initial")
			b.regs[emu.RegX1], b.regs[emu.RegX3] = arg, uint64(init)
			e.handleJNI(slot, b)
			ref := dvm.Ref(int32(b.regs[emu.RegX0]))
			if int32(arg) < 0 {
				ex := e.vm.ExceptionOccurred()
				if ref != 0 || ex == nil || ex.Class.Name != "java/lang/NegativeArraySizeException" {
					t.Fatalf("slot=%d arg=%x ref=%d exception=%v", slot, arg, ref, ex)
				}
				continue
			}
			if e.vm.ExceptionCheck() || e.vm.Deref(ref) == nil {
				t.Fatalf("creation failed: slot=%d arg=%x", slot, arg)
			}
			switch a := e.vm.Deref(ref).Value.(type) {
			case []*dvm.Object:
				if len(a) != int(arg&0xffffffff) {
					t.Fatal("wrong object array length")
				}
				for _, v := range a {
					if v != e.vm.Deref(init) {
						t.Fatal("initial element lost")
					}
				}
			case []byte:
				if len(a) != int(arg&0xffffffff) {
					t.Fatal("wrong byte array length")
				}
				for _, v := range a {
					if v != 0 {
						t.Fatal("nonzero byte")
					}
				}
			default:
				t.Fatal("unexpected array type")
			}
		}
	}
}

func TestJNIObjectArrayElementBounds(t *testing.T) {
	for _, objects := range []bool{false, true} {
		for _, slot := range []int{jniGetObjectArrayElement, jniSetObjectArrayElement} {
			for _, tc := range []struct {
				index           uint64
				kind, exception string
			}{
				{index: 0}, {index: 1}, {index: 0xdeadbeef00000001},
				{index: 2, exception: "ArrayIndexOutOfBoundsException"},
				{index: 0xffffffff, exception: "ArrayIndexOutOfBoundsException"},
				{index: ^uint64(0), exception: "ArrayIndexOutOfBoundsException"},
				{index: 0x7fffffff, exception: "ArrayIndexOutOfBoundsException"},
				{kind: "empty", exception: "ArrayIndexOutOfBoundsException"},
				{kind: "null", exception: "NullPointerException"},
				{kind: "unknown", exception: "NullPointerException"},
				{kind: "wrong", exception: "IllegalArgumentException"},
			} {
				b := &arrayRegionBackend{regs: make(map[emu.Reg]uint64)}
				e := &Emulator{be: b, vm: dvm.NewVM()}
				value := dvm.NewString(e.vm, "value")
				refs := []dvm.Ref{value, 0}
				ptrs := []*dvm.Object{e.vm.Deref(value), nil}
				if tc.kind == "empty" {
					refs, ptrs = nil, nil
				}
				var data any = refs
				if objects {
					data = ptrs
				}
				array := e.vm.NewObject(e.vm.ResolveClass("[Ljava/lang/Object;"), data)
				switch tc.kind {
				case "null":
					array = 0
				case "unknown":
					array = 42
				case "wrong":
					array = value
				}
				b.regs[emu.RegX1], b.regs[emu.RegX2], b.regs[emu.RegX3] = uint64(array), tc.index, uint64(value)
				e.handleJNI(slot, b)
				if tc.exception != "" {
					ex := e.vm.ExceptionOccurred()
					if ex == nil || ex.Class.Name != "java/lang/"+tc.exception || b.regs[emu.RegX0] != 0 {
						t.Fatalf("slot=%d index=%x kind=%s exception=%v", slot, tc.index, tc.kind, ex)
					}
					if len(refs) != 0 && (refs[0] != value || refs[1] != 0 || ptrs[0] != e.vm.Deref(value) || ptrs[1] != nil) {
						t.Fatal("failed access mutated array")
					}
					continue
				}
				if e.vm.ExceptionCheck() {
					t.Fatal("unexpected exception")
				}
				i := int(int32(tc.index))
				if slot == jniGetObjectArrayElement {
					var want *dvm.Object
					if i == 0 {
						want = e.vm.Deref(value)
					}
					if e.vm.Deref(dvm.Ref(int32(b.regs[emu.RegX0]))) != want {
						t.Fatal("wrong object identity")
					}
				} else if objects {
					if ptrs[i] != e.vm.Deref(value) {
						t.Fatal("set failed")
					}
				} else if e.vm.Deref(array).Value.([]*dvm.Object)[i] != e.vm.Deref(value) {
					t.Fatal("set failed")
				}
			}
		}
	}
}
