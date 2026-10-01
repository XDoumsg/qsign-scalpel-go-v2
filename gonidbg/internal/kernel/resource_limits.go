package kernel

// ResourceLimit is the guest's ARM64 rlimit64 pair. Limits belong to the
// process Context shared by its threads, never to the host process.
type ResourceLimit struct {
	Soft uint64
	Hard uint64
}

const (
	RLimitStack  = 3
	RLimitNoFile = 7
	RLimitAS     = 9
)

// ResourceLimit returns a supported process limit, lazily using guest defaults.
func (c *Context) ResourceLimit(resource uint32) (ResourceLimit, bool) {
	if limit, ok := c.resourceLimits[resource]; ok {
		return limit, true
	}
	switch resource {
	case RLimitStack:
		return ResourceLimit{8 << 20, 8 << 20}, true
	case RLimitNoFile:
		return ResourceLimit{1024, 4096}, true
	case RLimitAS:
		return ResourceLimit{^uint64(0), ^uint64(0)}, true
	default:
		return ResourceLimit{}, false
	}
}

// StackLimit exposes the process soft stack limit to guest stack allocators.
func (c *Context) StackLimit() uint64 {
	limit, _ := c.ResourceLimit(RLimitStack)
	return limit.Soft
}

// CanAllocateAddressSpace checks a proposed allocation against RLIMIT_AS.
// The cooperative caller must allocate before yielding; this does not reserve.
func (c *Context) CanAllocateAddressSpace(size uint64) bool {
	if size > ^uint64(0)-4095 {
		return false
	}
	return c.addressSpaceAllows(pageUp(size), 0, 0)
}

// addressSpaceAllows evaluates final virtual size before any destructive map
// operation. removeAddr/removeSize credit ranges replaced by MAP_FIXED or
// mremap. All mapped pages count, including PROT_NONE, loader and stack pages.
func (c *Context) addressSpaceAllows(add, removeAddr, removeSize uint64) bool {
	limit, _ := c.ResourceLimit(RLimitAS)
	var used, removed uint64
	if removeSize != 0 && removeAddr > ^uint64(0)-removeSize {
		return false
	}
	if c.Mem != nil {
		for _, r := range c.Mem.Regions() {
			if r.Size > ^uint64(0)-used {
				return false
			}
			used += r.Size
			if removeSize != 0 {
				lo, hi := r.Addr, r.End()
				if lo < removeAddr {
					lo = removeAddr
				}
				if hi > removeAddr+removeSize {
					hi = removeAddr + removeSize
				}
				if hi > lo {
					removed += hi - lo
				}
			}
		}
	}
	// Reducing or replacing existing pages must remain possible after lowering
	// the limit beneath current use; it must not revoke existing mappings.
	if add <= removed {
		return true
	}
	growth := add - removed
	return used <= limit.Soft && growth <= limit.Soft-used
}
