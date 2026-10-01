package dvm

// ObjectRefType uses the JNI jobjectRefType values.
type ObjectRefType int32

const (
	InvalidRefType ObjectRefType = iota
	LocalRefType
	GlobalRefType
	WeakGlobalRefType
)

// newRefLocked allocates a distinct handle without reusing deleted handles.
// The caller must hold vm.mu. Keep object handles below the member-ID range.
func (vm *VM) newRefLocked(obj *Object, kind refKind) Ref {
	if obj == nil || vm.nextRef <= 0 || vm.nextRef >= 0x7000_0000 {
		return 0
	}
	r := vm.nextRef
	vm.nextRef++
	entry := objectRef{obj: obj, kind: kind}
	if kind == refLocal {
		entry.frame = vm.local.cur
		if entry.frame.refs == nil {
			entry.frame.refs = make(map[Ref]struct{})
		}
		entry.frame.refs[r] = struct{}{}
	}
	vm.objs[r] = entry
	return r
}

// NewLocalRef creates an independently deletable local reference to the same
// object in the active thread's current frame. Null and invalid handles return 0.
func (vm *VM) NewLocalRef(r Ref) Ref {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.newRefLocked(vm.objs[r].obj, refLocal)
}

// NewGlobalRef keeps the object reachable independently of the source handle.
// Null and invalid handles return 0.
func (vm *VM) NewGlobalRef(r Ref) Ref {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.newRefLocked(vm.objs[r].obj, refGlobal)
}

// NewWeakGlobalRef creates an independently deletable weak global handle.
// This VM does not simulate Java GC, so the handle keeps its object alive like
// a global reference, while retaining the JNI weak-global reference type.
// Null and invalid handles return 0.
func (vm *VM) NewWeakGlobalRef(r Ref) Ref {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.newRefLocked(vm.objs[r].obj, refWeakGlobal)
}

// DeleteWeakGlobalRef releases only a weak global handle, preserving aliases.
func (vm *VM) DeleteWeakGlobalRef(r Ref) {
	vm.deleteRef(r, refWeakGlobal)
}

// DeleteLocalRef releases only a local handle, not its object or other aliases.
// Null, stale, and wrong-kind handles are ignored. JNI does not define use of
// invalid/wrong-kind handles; ignoring them is this VM's defensive policy.
func (vm *VM) DeleteLocalRef(r Ref) {
	vm.deleteRef(r, refLocal)
}

// DeleteGlobalRef releases only a global handle, preserving any other aliases.
func (vm *VM) DeleteGlobalRef(r Ref) {
	vm.deleteRef(r, refGlobal)
}

func (vm *VM) deleteRef(r Ref, kind refKind) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if entry, ok := vm.objs[r]; ok && entry.kind == kind {
		delete(vm.objs, r)
		if entry.frame != nil {
			delete(entry.frame.refs, r)
		}
	}
}

// GetObjectRefType reports the kind of a live handle, or InvalidRefType for
// null/unknown/deleted handles. Stale-handle classification is a VM extension.
func (vm *VM) GetObjectRefType(r Ref) ObjectRefType {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	entry, ok := vm.objs[r]
	if !ok {
		return InvalidRefType
	}
	switch entry.kind {
	case refLocal:
		return LocalRefType
	case refGlobal:
		return GlobalRefType
	case refWeakGlobal:
		return WeakGlobalRefType
	default:
		return InvalidRefType
	}
}

// IsSameObject compares Java object identity rather than handle values or
// payload equality. Two null references compare equal; invalid nonzero handles
// never compare equal, including with themselves or null.
func (vm *VM) IsSameObject(a, b Ref) bool {
	if a == 0 || b == 0 {
		return a == b
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	left, right := vm.objs[a].obj, vm.objs[b].obj
	return left != nil && right != nil && left == right
}
