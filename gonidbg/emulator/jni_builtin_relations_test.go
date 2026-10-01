package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
	"testing"
)

func TestJNIBuiltinMetadataRelations(t *testing.T) {
	vm := dvm.NewVM()
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"java/lang/Integer", "java/lang/Number", true},
		{"java/lang/Integer", "java/io/Serializable", true},
		{"java/lang/Number", "java/lang/Integer", false},
		{"java/lang/String", "java/lang/CharSequence", true},
		{"java/lang/String", "java/lang/Number", false},
		{"java/lang/ArrayIndexOutOfBoundsException", "java/lang/RuntimeException", true},
		{"java/lang/OutOfMemoryError", "java/lang/Exception", false},
		{"java/lang/OutOfMemoryError", "java/lang/Throwable", true},
		{"java/util/ArrayList", "java/lang/Iterable", true},
		{"java/util/List", "java/util/ArrayList", false},
		{"[Ljava/lang/Integer;", "[Ljava/lang/Number;", true},
		{"[Ljava/lang/String;", "[Ljava/lang/CharSequence;", true},
	} {
		t.Run(tc.from+"->"+tc.to, func(t *testing.T) {
			if got := jniAssignable(vm.ResolveClass(tc.from), vm.ResolveClass(tc.to)); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	for _, name := range []string{"java/lang/CharSequence", "java/io/Serializable", "java/util/List"} {
		c := vm.ResolveClass(name)
		if c.AccessFlags&dvm.AccInterface == 0 || c.Super != nil {
			t.Fatalf("incorrect interface %s", name)
		}
	}
}

func TestJNIBuiltinExplicitMetadataPreserved(t *testing.T) {
	vm := dvm.NewVM()
	custom := vm.ResolveClass("test/ExplicitParent")
	c := vm.ResolveClass("java/lang/Integer", custom)
	if c.Super != custom || vm.ResolveClass(c.Name) != c {
		t.Fatal("explicit parent overwritten")
	}
	vm2 := dvm.NewVM()
	c2 := vm2.ResolveClass("java/lang/Integer", nil)
	if c2.Super != nil {
		t.Fatal("explicit nil parent overwritten")
	}
}
