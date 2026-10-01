package dvm

import (
	"encoding/binary"
	"testing"
)

func TestLoadDexClassInterfaces(t *testing.T) {
	// Minimal metadata-only DEX: interface Child extends Parent and class Impl
	// implements Child. Definitions deliberately follow the referencing class.
	descriptors := []string{"Lpkg/Impl;", "Lpkg/Child;", "Lpkg/Parent;", "Ljava/lang/Object;"}
	d := make([]byte, 112+4*4+4*4+3*32+16)
	copy(d, "dex\n035\x00")
	put := func(off int, v uint32) { binary.LittleEndian.PutUint32(d[off:], v) }
	put(56, 4)
	put(60, 112)
	put(64, 4)
	put(68, 128)
	put(96, 3)
	put(100, 144)
	for i, descriptor := range descriptors {
		put(112+i*4, uint32(len(d)))
		put(128+i*4, uint32(i))
		d = append(d, byte(len(descriptor)))
		d = append(d, descriptor...)
		d = append(d, 0)
	}
	for i := 0; i < 3; i++ {
		base := 144 + i*32
		put(base, uint32(i))
		put(base+8, 3)
		flags := uint32(1)
		if i > 0 {
			flags |= AccInterface | 0x400
		}
		put(base+4, flags)
		if i < 2 {
			off := 240 + i*8
			put(base+12, uint32(off))
			put(off, 1)
			binary.LittleEndian.PutUint16(d[off+4:], uint16(i+1))
		}
	}
	vm := NewVM()
	preexisting := vm.ResolveClass("pkg/Impl")
	array := vm.ResolveClass("[Lpkg/Impl;")
	n, err := vm.LoadDex(d)
	if err != nil || n != 3 {
		t.Fatalf("LoadDex: n=%d err=%v", n, err)
	}
	impl, _ := vm.LookupClass("pkg/Impl")
	child, _ := vm.LookupClass("pkg/Child")
	parent, _ := vm.LookupClass("pkg/Parent")
	if impl != preexisting || array.Component != impl {
		t.Fatal("class identity changed during DEX load")
	}
	if impl.AccessFlags != 1 || impl.IsInterface() || !child.IsInterface() || child.AccessFlags != 0x601 {
		t.Fatal("access flags lost")
	}
	if len(impl.Interfaces) != 1 || impl.Interfaces[0] != child || len(child.Interfaces) != 1 || child.Interfaces[0] != parent {
		t.Fatal("interface metadata lost")
	}
	if impl.Super == nil || impl.Super.Name != "java/lang/Object" {
		t.Fatal("superclass metadata lost")
	}
}

func TestResolvePrimitiveAndReferenceNameCollision(t *testing.T) {
	vm := NewVM()
	primitive := vm.ResolveDescriptor("I")
	reference := vm.ResolveClass("I")
	if !primitive.IsPrimitive() || reference.IsPrimitive() || primitive == reference {
		t.Fatal("primitive and reference class namespaces collided")
	}
	if vm.ResolveClass("[I").Component != primitive || vm.ResolveClass("[LI;").Component != reference {
		t.Fatal("array descriptor resolved the wrong component kind")
	}
}

func TestResolveArrayComponent(t *testing.T) {
	vm := NewVM()
	for _, name := range []string{"[I", "[Ljava/lang/String;", "[[I", "[[Ljava/lang/String;"} {
		array := vm.ResolveClass(name)
		if array.Component == nil || vm.ArrayClass(array.Component) != array {
			t.Fatalf("array class not interned: %s", name)
		}
		if array.Super.Name != "java/lang/Object" || len(array.Interfaces) != 2 {
			t.Fatalf("array hierarchy missing: %s", name)
		}
	}
}
