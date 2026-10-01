package dvm

// MaxLocalCapacity bounds explicit capacity requests without allocating guest-
// controlled amounts of host memory. Locals may grow beyond a frame's requested
// capacity, as JNI permits; handles remain bounded by the VM's handle space.
const MaxLocalCapacity int32 = 65536

// SwapLocalRefState switches local-reference ownership for the cooperative guest
// scheduler. Pass nil for a thread's first slice; save the returned state and
// swap it back when the slice ends. States belong to the VM that created them.
func (vm *VM) SwapLocalRefState(state *LocalRefState) *LocalRefState {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	previous := vm.local
	if state == nil {
		root := &localRefFrame{capacity: 16}
		state = &LocalRefState{root: root, cur: root}
	}
	vm.local = state
	return previous
}

// ClearLocalRefState releases all locals in a terminated thread, including its
// root frame. Switch away from that thread before calling this method. Globals,
// object payloads, and pending exception objects survive local handle cleanup.
func (vm *VM) ClearLocalRefState(state *LocalRefState) {
	if state == nil {
		return
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	for f := state.cur; f != nil; f = f.parent {
		vm.clearLocalFrameLocked(f)
	}
	state.cur = state.root
}

func (vm *VM) clearLocalFrameLocked(frame *localRefFrame) {
	for ref := range frame.refs {
		delete(vm.objs, ref)
	}
	frame.refs = nil
}

func (vm *VM) localCapacityLocked(capacity int32) int32 {
	if capacity < 0 {
		return -1 // JNI_ERR: invalid argument, no exception required
	}
	if capacity > MaxLocalCapacity || vm.nextRef <= 0 || int64(capacity) > 0x7000_0000-int64(vm.nextRef) {
		cls := vm.classes["java/lang/OutOfMemoryError"]
		if cls == nil {
			cls = &Class{Name: "java/lang/OutOfMemoryError", methods: map[string]*Method{}, fields: map[string]*Field{}}
			vm.classes[cls.Name] = cls
		}
		vm.pendingExc = true
		vm.pendingExcObj = &Object{Class: cls, Value: "JNI local reference capacity exhausted"}
		return -4 // JNI_ENOMEM
	}
	return 0
}

// EnsureLocalCapacity guarantees space for capacity additional local handles in
// the current frame under the VM's dynamically growing reference-table model.
// A negative request returns JNI_ERR; unfulfillable requests set OutOfMemoryError.
func (vm *VM) EnsureLocalCapacity(capacity int32) int32 {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if status := vm.localCapacityLocked(capacity); status != 0 {
		return status
	}
	f := vm.local.cur
	if needed := len(f.refs) + int(capacity); needed > f.capacity {
		f.capacity = needed
	}
	return 0
}

// PushLocalFrame creates a nested frame; references in older frames remain
// valid. Zero capacity is accepted as an empty frame. Failed pushes change no
// frame state, so a subsequent pop still refers to the previously active frame.
func (vm *VM) PushLocalFrame(capacity int32) int32 {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if status := vm.localCapacityLocked(capacity); status != 0 {
		return status
	}
	vm.local.cur = &localRefFrame{capacity: int(capacity), parent: vm.local.cur}
	return 0
}

// PopLocalFrame invalidates all locals in the active nested frame, then creates
// a fresh local in the enclosing frame for result's object. Null/stale results
// yield null. With no pushed frame it returns null and preserves root locals.
func (vm *VM) PopLocalFrame(result Ref) Ref {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	f := vm.local.cur
	if f.parent == nil {
		return 0
	}
	obj := vm.objs[result].obj
	vm.clearLocalFrameLocked(f)
	vm.local.cur = f.parent
	if obj != nil && vm.localCapacityLocked(1) != 0 {
		return 0
	}
	return vm.newRefLocked(obj, refLocal)
}
