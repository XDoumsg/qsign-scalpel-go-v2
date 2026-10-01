//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestNativeJNITypeRelations(t *testing.T) {
	testJNITypeRelations(t, []string{"unicorn", "dynarmic"})
}
func testJNITypeRelations(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			readptr := func(p uint64) uint64 {
				b, err := e.be.MemRead(p, 8)
				if err != nil {
					t.Fatal(err)
				}
				return binary.LittleEndian.Uint64(b)
			}
			env := e.JNIEnv()
			table := readptr(env)
			call := func(slot int, args ...uint64) uint64 {
				v, err := e.CallFunc(readptr(table+uint64(slot)*8), append([]uint64{env}, args...)...)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			root := e.vm.ResolveClass("java/lang/Object")
			base := e.vm.ResolveClass("probe/Base", root)
			child := e.vm.ResolveClass("probe/Child", base)
			childRef := uint64(e.classRef(child.Name))
			parentRef := call(10, childRef)
			if e.derefClass(parentRef) != base {
				t.Fatal("GetSuperclass skipped immediate parent")
			}
			if call(11, childRef, parentRef) != 1 || call(11, parentRef, childRef) != 0 {
				t.Fatal("parent/assignability disagreement")
			}
			if e.derefClass(call(10, parentRef)) != root || call(10, uint64(e.classRef(root.Name))) != 0 {
				t.Fatal("root superclass chain incorrect")
			}
			e.vm.DeleteLocalRef(dvm.Ref(parentRef))
			if e.derefClass(call(10, childRef)) != base {
				t.Fatal("deleted parent local invalidated class")
			}
			str := uint64(dvm.NewString(e.vm, "type-probe"))
			sc := uint64(e.classRef("java/lang/String"))
			oc := uint64(e.classRef("java/lang/Object"))
			other := uint64(e.classRef("java/lang/Integer"))
			for _, tc := range []struct {
				slot       int
				a, b, want uint64
			}{{32, str, sc, 1}, {32, str, oc, 1}, {32, str, other, 0}, {32, 0, other, 1}, {11, sc, oc, 1}, {11, oc, sc, 0}, {11, sc, other, 0}, {11, sc, sc, 1}} {
				if got := call(tc.slot, tc.a, tc.b); got != tc.want {
					t.Fatalf("slot %d (%d,%d)=%d want %d", tc.slot, tc.a, tc.b, got, tc.want)
				}
			}
		})
	}
}
