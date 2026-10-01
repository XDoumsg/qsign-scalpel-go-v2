package emulator

import (
	"fmt"

	"github.com/sisi0318/gonidbg/dvm"
)

func (e *Emulator) throwJNIArrayException(class, message string) {
	ref := e.vm.NewObject(e.vm.ResolveClass(class), message)
	e.vm.ThrowException(e.vm.Deref(ref))
}

func (e *Emulator) newJNIObjectArray(length, componentRef, initial uint64) dvm.Ref {
	n, ok := e.jniArrayLength(length)
	if !ok {
		return 0
	}
	component := e.derefClass(componentRef)
	// Preserve the historical null-component Object[] convention used by hosts.
	if component == nil {
		if dvm.Ref(int32(componentRef)) != 0 {
			e.throwJNIArrayException("java/lang/IllegalArgumentException", "invalid array component class")
			return 0
		}
		component = e.vm.ResolveClass("java/lang/Object")
	}
	if component.IsPrimitive() {
		e.throwJNIArrayException("java/lang/IllegalArgumentException", "object array requires a reference component")
		return 0
	}
	cls := e.vm.ArrayClass(component)
	value := e.vm.Deref(dvm.Ref(int32(initial)))
	if !e.objectArrayCanStore(cls, value) {
		return 0
	}
	objects := make([]*dvm.Object, n)
	for i := range objects {
		objects[i] = value
	}
	return e.vm.NewObject(cls, objects)
}

func (e *Emulator) objectArrayCanStore(cls *dvm.Class, value *dvm.Object) bool {
	if value == nil {
		return true
	}
	if cls != nil && cls.Component != nil && jniAssignable(value.Class, cls.Component) {
		return true
	}
	e.throwJNIArrayException("java/lang/ArrayStoreException", "value is not assignable to array component")
	return false
}

// JNI jsize is signed 32-bit; the upper register bits are not part of it.
func (e *Emulator) jniArrayLength(arg uint64) (int, bool) {
	n := int32(arg)
	if n < 0 {
		e.throwJNIArrayException("java/lang/NegativeArraySizeException", fmt.Sprintf("negative array length: %d", n))
		return 0, false
	}
	return int(n), true
}

// objectArrayObjects adopts legacy handle-backed arrays on first successful
// element access. The array then owns objects, independently of JNI aliases.
// Legacy handles must still be live when adopted; deleted handles resolve to nil.
func (e *Emulator) objectArrayObjects(obj *dvm.Object) []*dvm.Object {
	if objects, ok := obj.Value.([]*dvm.Object); ok {
		return objects
	}
	refs := obj.Value.([]dvm.Ref)
	objects := make([]*dvm.Object, len(refs))
	for i, ref := range refs {
		objects[i] = e.vm.Deref(ref)
	}
	obj.Value = objects
	return objects
}

func (e *Emulator) objectArrayElement(array, index uint64) (*dvm.Object, int, bool) {
	obj := e.vm.Deref(dvm.Ref(int32(array)))
	if obj == nil {
		e.throwJNIArrayException("java/lang/NullPointerException", "object array element requires an array")
		return nil, 0, false
	}
	var length int
	switch a := obj.Value.(type) {
	case []dvm.Ref:
		length = len(a)
	case []*dvm.Object:
		length = len(a)
	default:
		e.throwJNIArrayException("java/lang/IllegalArgumentException", "object array element requires an object array")
		return nil, 0, false
	}
	i := int32(index)
	if i < 0 || int64(i) >= int64(length) {
		e.throwJNIArrayException("java/lang/ArrayIndexOutOfBoundsException", fmt.Sprintf("object array index=%d length=%d", i, length))
		return nil, 0, false
	}
	return obj, int(i), true
}
