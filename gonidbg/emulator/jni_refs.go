package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
)

func (e *Emulator) callInstanceInfo(b emu.Backend, isV bool) (*dvm.Object, string, *dvm.VaList) {
	obj := e.vm.Deref(dvm.Ref(int32(e.jarg(b, 1))))
	mr := e.methods[dvm.Ref(int32(e.jarg(b, 2)))]
	if obj == nil || mr == nil {
		return nil, "", nil
	}
	var args []uint64
	if isV {
		args = e.decodeVaList(e.jarg(b, 3), 8)
	} else {
		args = []uint64{e.jarg(b, 3), e.jarg(b, 4), e.jarg(b, 5), e.jarg(b, 6), e.jarg(b, 7)}
	}
	return obj, mr.cls.Name + "->" + mr.m.Name + mr.m.Sig, dvm.NewVaList(e.vm, args)
}

func (e *Emulator) classRef(name string) dvm.Ref {
	if r, ok := e.classRefs[name]; ok {
		return e.vm.NewLocalRef(r)
	}
	cls := e.vm.ResolveClass(name)
	r := e.vm.NewObject(e.classMeta, cls)
	if e.classRefs == nil {
		e.classRefs = make(map[string]dvm.Ref)
	}
	// Keep a private global reference so deleting any returned local cannot
	// invalidate the cache or change the identity of this java.lang.Class.
	e.classRefs[name] = e.vm.NewGlobalRef(r)
	return r
}

func (e *Emulator) derefClass(ref uint64) *dvm.Class {
	o := e.vm.Deref(dvm.Ref(int32(ref)))
	if o == nil {
		return nil
	}
	if c, ok := o.Value.(*dvm.Class); ok {
		return c
	}
	return nil
}
