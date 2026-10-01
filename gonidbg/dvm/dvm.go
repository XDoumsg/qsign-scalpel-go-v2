// Package dvm is the fake Dalvik/ART runtime: the JavaVM + JNIEnv the native
// library talks to. It is unidbg's single biggest value-add and the bulk of a
// Go port's hand-written code.
//
// How it works (same shape as unidbg):
//   - A JNIEnv struct lives in guest memory; each of its ~232 function-pointer
//     slots points at an SVC trampoline. When the .so calls e.g.
//     CallStaticObjectMethodV, the SVC traps to the host, we read the args from
//     registers/varargs, look up the target by its "class->method(sig)" string,
//     and invoke a Jni callback (below). The return value is boxed back into a
//     guest jobject handle.
//   - Objects never live in guest memory; they are Go values held in a
//     registry and referenced by opaque integer handles (jobject/jclass/jstring
//     are just those handles). This is exactly unidbg's DvmObject model.
package dvm

import (
	"fmt"
	"sync"
)

// Ref is an opaque guest-side handle (jobject/jclass/jstring/jarray).
type Ref int32

// Object is any boxed Java value.
type Object struct {
	Class *Class
	Value any // Go-side payload: string, []byte, int64, *Class, or arbitrary
}

type refKind uint8

const (
	refLocal refKind = iota
	refGlobal
	refWeakGlobal
)

type objectRef struct {
	obj   *Object
	kind  refKind
	frame *localRefFrame
}

// Class is a resolved Java class plus its registered methods/fields.
type Class struct {
	Name        string
	Super       *Class
	Interfaces  []*Class           // Directly implemented or extended interfaces.
	AccessFlags uint32             // DEX/JVM class access flags, including ACC_INTERFACE.
	Component   *Class             // Array component, including primitive descriptor classes.
	primitive   bool               // Explicit kind; a reference class may also be named I or B.
	methods     map[string]*Method // key: "name(sig)"
	fields      map[string]*Field
}

type Method struct {
	ID        Ref
	Name, Sig string
	Static    bool
}

type Field struct {
	ID        Ref
	Name, Sig string
	Static    bool
}

// Jni is the host callback surface, mirroring unidbg's AbstractJni. The host app
// overrides a handful of these; everything else falls through to defaults
// (embed AbstractJni so you only implement what your .so actually calls).
//
// The "...V" suffix is unidbg's: it is the variadic dispatch path (Call*MethodV
// with a decoded VaList), which is what the JNIEnv trampoline routes to.
type Jni interface {
	// AcceptMethod decides whether a RegisterNatives entry is accepted. Return
	// false to make the emulator treat that native method as unresolved (it then
	// can't be invoked) — used to force specific methods to fall through. Default
	// (AbstractJni) returns true.
	AcceptMethod(vm *VM, cls *Class, sig string, static bool) bool

	// Call<Type>MethodV — instance method dispatch.
	CallObjectMethodV(vm *VM, obj *Object, sig string, args *VaList) *Object
	CallBooleanMethodV(vm *VM, obj *Object, sig string, args *VaList) bool
	CallIntMethodV(vm *VM, obj *Object, sig string, args *VaList) int32
	CallLongMethodV(vm *VM, obj *Object, sig string, args *VaList) int64
	CallVoidMethodV(vm *VM, obj *Object, sig string, args *VaList)

	// CallStatic<Type>MethodV — static method dispatch.
	CallStaticObjectMethodV(vm *VM, cls *Class, sig string, args *VaList) *Object
	CallStaticIntMethodV(vm *VM, cls *Class, sig string, args *VaList) int32
	CallStaticVoidMethodV(vm *VM, cls *Class, sig string, args *VaList)

	// Field access.
	GetObjectField(vm *VM, obj *Object, sig string) *Object
	GetIntField(vm *VM, obj *Object, sig string) int32
	SetObjectField(vm *VM, obj *Object, sig string, val *Object)
	GetStaticObjectField(vm *VM, cls *Class, sig string) *Object
	GetStaticIntField(vm *VM, cls *Class, sig string) int32

	// NewObjectV constructs an instance (jobject) — return a boxed Object to
	// override the default (an empty instance of cls).
	NewObjectV(vm *VM, cls *Class, sig string, args *VaList) *Object
}

// VM is the JavaVM: class registry + handle table.
// LocalRefState is the per-native-thread local-reference state. It is opaque
// to callers so a scheduler can save and restore it around a guest thread slice.
type LocalRefState struct {
	root *localRefFrame
	cur  *localRefFrame
}

type localRefFrame struct {
	refs     map[Ref]struct{}
	capacity int
	parent   *localRefFrame
}

type VM struct {
	mu            sync.Mutex
	classes       map[string]*Class
	primitives    map[string]*Class // Separate namespace from reference class names.
	objs          map[Ref]objectRef
	nextRef       Ref
	nextID        Ref
	jni           Jni
	local         *LocalRefState
	pendingExc    bool
	pendingExcObj *Object
}

func NewVM() *VM {
	root := &localRefFrame{capacity: 16}
	return &VM{
		classes: map[string]*Class{},
		objs:    map[Ref]objectRef{},
		nextRef: 0x100, // start handles away from 0/low ints
		nextID:  0x7000_0001,
		local:   &LocalRefState{root: root, cur: root},
	}
}

func (vm *VM) SetJni(j Jni) { vm.jni = j }
func (vm *VM) Jni() Jni     { return vm.jni }

// ResolveClass registers (or returns) a class by JNI name ("a/b/C").
func (vm *VM) ResolveClass(name string, super ...*Class) *Class {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.resolveClassLocked(name, super...)
}

func (vm *VM) resolveClassLocked(name string, super ...*Class) *Class {
	if c, ok := vm.classes[name]; ok {
		return c
	}
	c := &Class{Name: name, methods: map[string]*Method{}, fields: map[string]*Field{}}
	if len(super) > 0 {
		c.Super = super[0]
	}
	vm.classes[name] = c
	vm.applyBuiltinClassDefaultsLocked(c, len(super) == 0)
	if len(name) > 1 && name[0] == '[' {
		c.Component = vm.resolveDescriptorLocked(name[1:])
		c.Super = vm.resolveClassLocked("java/lang/Object")
		c.Interfaces = []*Class{vm.resolveClassLocked("java/lang/Cloneable"), vm.resolveClassLocked("java/io/Serializable")}
	}
	return c
}

// NewObject boxes a Go value as an instance of cls and returns a local handle.
func (vm *VM) NewObject(cls *Class, value any) Ref {
	return vm.Box(&Object{Class: cls, Value: value})
}

// Box registers an already-constructed Object and returns a fresh local handle.
// A nil object is represented by the JNI null reference (0).
func (vm *VM) Box(o *Object) Ref {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.newRefLocked(o, refLocal)
}

// Deref resolves a handle back to its object (nil for 0/unknown).
func (vm *VM) Deref(r Ref) *Object {
	if r == 0 {
		return nil
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.objs[r].obj
}

// ThrowException records a pending JNI exception and returns the boxed object.
func (vm *VM) ThrowException(obj *Object) *Object {
	if vm == nil {
		return obj
	}
	vm.mu.Lock()
	vm.pendingExc = true
	vm.pendingExcObj = obj
	vm.mu.Unlock()
	return obj
}

// ExceptionCheck reports whether a JNI exception is pending.
func (vm *VM) ExceptionCheck() bool {
	if vm == nil {
		return false
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.pendingExc
}

// ExceptionOccurred returns a placeholder throwable when an exception is pending.
func (vm *VM) ExceptionOccurred() *Object {
	if vm == nil {
		return nil
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.pendingExcObj
}

// ExceptionClear clears the pending JNI exception flag.
func (vm *VM) ExceptionClear() {
	if vm == nil {
		return
	}
	vm.mu.Lock()
	vm.pendingExc = false
	vm.pendingExcObj = nil
	vm.mu.Unlock()
}

// MethodID / FieldID interning, keyed by "name(sig)".
func (c *Class) MethodID(vm *VM, name, sig string, static bool) *Method {
	key := name + sig
	if m, ok := c.methods[key]; ok {
		return m
	}
	vm.mu.Lock()
	id := vm.nextID
	vm.nextID++
	vm.mu.Unlock()
	m := &Method{ID: id, Name: name, Sig: sig, Static: static}
	c.methods[key] = m
	return m
}

// FieldID interns a field by name + type descriptor (e.g. "Ljava/lang/String;").
func (c *Class) FieldID(vm *VM, name, sig string, static bool) *Field {
	key := name + ":" + sig
	if f, ok := c.fields[key]; ok {
		return f
	}
	vm.mu.Lock()
	id := vm.nextID
	vm.nextID++
	vm.mu.Unlock()
	f := &Field{ID: id, Name: name, Sig: sig, Static: static}
	c.fields[key] = f
	return f
}

// Methods returns the class's registered methods (e.g. after LoadDex).
func (c *Class) Methods() []*Method {
	out := make([]*Method, 0, len(c.methods))
	for _, m := range c.methods {
		out = append(out, m)
	}
	return out
}

// Fields returns the class's registered fields.
func (c *Class) Fields() []*Field {
	out := make([]*Field, 0, len(c.fields))
	for _, f := range c.fields {
		out = append(out, f)
	}
	return out
}

// LookupClass returns an already-registered class (without creating one).
func (vm *VM) LookupClass(name string) (*Class, bool) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	c, ok := vm.classes[name]
	return c, ok
}

// Classes returns every registered class (e.g. all classes loaded from a DEX).
func (vm *VM) Classes() []*Class {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	out := make([]*Class, 0, len(vm.classes))
	for _, c := range vm.classes {
		out = append(out, c)
	}
	return out
}

func (c *Class) String() string { return c.Name }

// Helpers to build common boxed values, matching the host app's usage.
func NewString(vm *VM, s string) Ref {
	return vm.NewObject(vm.ResolveClass("java/lang/String"), s)
}
func NewByteArray(vm *VM, b []byte) Ref {
	return vm.NewObject(vm.ResolveClass("[B"), b)
}
func NewLong(vm *VM, v int64) Ref {
	return vm.NewObject(vm.ResolveClass("java/lang/Long"), v)
}
func NewInteger(vm *VM, v int32) Ref {
	return vm.NewObject(vm.ResolveClass("java/lang/Integer"), v)
}

// MethodSig formats the "class->method(sig)" key the way unidbg dispatches and
// the host app's switch statements expect.
func MethodSig(cls *Class, nameSig string) string {
	return fmt.Sprintf("%s->%s", cls.Name, nameSig)
}
