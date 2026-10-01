package dvm

// AccInterface is the DEX/JVM ACC_INTERFACE class flag.
const AccInterface uint32 = 0x0200

func (c *Class) IsInterface() bool { return c != nil && c.AccessFlags&AccInterface != 0 }

// IsPrimitive uses explicit kind metadata, not the ambiguous class name.
func (c *Class) IsPrimitive() bool { return c != nil && c.primitive }

// ResolveDescriptor resolves a DEX/JVM descriptor. Unlike ResolveClass("I"),
// ResolveDescriptor("I") denotes int; ResolveDescriptor("LI;") denotes class I.
func (vm *VM) ResolveDescriptor(descriptor string) *Class {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.resolveDescriptorLocked(descriptor)
}

func (vm *VM) resolveDescriptorLocked(descriptor string) *Class {
	if len(descriptor) == 1 {
		switch descriptor[0] {
		case 'Z', 'B', 'C', 'S', 'I', 'J', 'F', 'D', 'V':
			if vm.primitives == nil {
				vm.primitives = make(map[string]*Class)
			}
			if c := vm.primitives[descriptor]; c != nil {
				return c
			}
			c := &Class{Name: descriptor, primitive: true, methods: map[string]*Method{}, fields: map[string]*Field{}}
			vm.primitives[descriptor] = c
			return c
		}
	}
	if len(descriptor) > 2 && descriptor[0] == 'L' && descriptor[len(descriptor)-1] == ';' {
		return vm.resolveClassLocked(descriptor[1 : len(descriptor)-1])
	}
	return vm.resolveClassLocked(descriptor)
}

// ArrayClass interns the array type without losing the component's metadata.
func (vm *VM) ArrayClass(component *Class) *Class {
	if component == nil {
		component = vm.ResolveClass("java/lang/Object")
	}
	name := component.Name
	if !component.IsPrimitive() && (len(name) == 0 || name[0] != '[') {
		name = "L" + name + ";"
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	cls := vm.resolveClassLocked("[" + name)
	cls.Component = component
	return cls
}
