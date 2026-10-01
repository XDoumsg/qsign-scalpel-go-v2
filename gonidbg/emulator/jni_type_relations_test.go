package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestJNIAssignableInterfacesAndArrays(t *testing.T) {
	vm := dvm.NewVM()
	root := vm.ResolveClass("java/lang/Object")
	iface := vm.ResolveClass("pkg/I")
	iface.AccessFlags = dvm.AccInterface
	extended := vm.ResolveClass("pkg/J")
	extended.AccessFlags = dvm.AccInterface
	extended.Interfaces = []*dvm.Class{iface}
	base := vm.ResolveClass("pkg/Base", root)
	base.Interfaces = []*dvm.Class{extended}
	child := vm.ResolveClass("pkg/Child", base)
	other := vm.ResolveClass("pkg/Other", root)
	for _, tc := range []struct {
		source, target *dvm.Class
		want           bool
	}{
		{child, iface, true}, {extended, iface, true}, {iface, extended, false},
		{iface, root, true}, {child, other, false},
		{vm.ArrayClass(child), vm.ArrayClass(iface), true},
		{vm.ArrayClass(base), vm.ArrayClass(child), false},
		{vm.ResolveClass("[I"), vm.ResolveClass("[J"), false},
		{vm.ResolveClass("[I"), vm.ArrayClass(root), false},
		{vm.ResolveClass("[[I"), vm.ArrayClass(root), true},
		{vm.ResolveClass("[[I"), vm.ResolveClass("[[Ljava/lang/Object;"), false},
		{vm.ResolveClass("[I"), vm.ResolveClass("java/lang/Cloneable"), true},
		{vm.ResolveClass("[I"), vm.ResolveClass("java/io/Serializable"), true},
		{vm.ResolveDescriptor("I"), root, false},
		{vm.ResolveClass("I"), root, true},
		{vm.ResolveClass("[LI;"), vm.ArrayClass(root), true},
		{vm.ResolveClass("[LI;"), vm.ResolveClass("[I"), false},
		{vm.ResolveClass("[I"), vm.ResolveClass("[LI;"), false},
	} {
		if got := jniAssignable(tc.source, tc.target); got != tc.want {
			t.Errorf("%s -> %s = %v, want %v", tc.source, tc.target, got, tc.want)
		}
	}
	iface.Interfaces = []*dvm.Class{extended}
	if jniAssignable(child, other) {
		t.Fatal("interface cycle matched unrelated type")
	}
}

func TestJNIAssignableSuperclassDirection(t *testing.T) {
	root := &dvm.Class{Name: "java/lang/Object"}
	base := &dvm.Class{Name: "Base", Super: root}
	child := &dvm.Class{Name: "Child", Super: base}
	other := &dvm.Class{Name: "Other"}
	for _, tc := range []struct {
		a, b *dvm.Class
		want bool
	}{{child, base, true}, {base, child, false}, {child, root, true}, {child, other, false}, {child, child, true}, {nil, root, false}, {child, nil, false}} {
		if got := jniAssignable(tc.a, tc.b); got != tc.want {
			t.Fatalf("%v -> %v=%v", tc.a, tc.b, got)
		}
	}
	base.Super = child
	if jniAssignable(child, other) {
		t.Fatal("cyclic unrelated class matched")
	}
}
