package kernel

// InheritThreadState snapshots the calling thread's kernel bookkeeping before
// a cooperative child becomes runnable. Signal delivery is not modeled here.
func (c *Context) InheritThreadState(parent, child int) {
	c.signalMasks.inherit(int64(parent), int64(child))
	name, ok := c.prctl.names[int64(parent)]
	if !ok {
		name = c.prctl.initialName
	}
	if c.prctl.names == nil {
		c.prctl.names = make(map[int64][16]byte)
	}
	c.prctl.names[int64(child)] = name
}

// ForgetThreadState releases bookkeeping when a cooperative worker terminates.
func (c *Context) ForgetThreadState(tid int) {
	c.signalMasks.forget(int64(tid))
	delete(c.prctl.names, int64(tid))
}
