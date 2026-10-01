package emulator

import (
	"fmt"
	"strings"
)

// ProcMaps renders live virtual mappings. Kernel file mappings share stat inode
// identity, including loader modules registered through an explicit guest path.
// Unresolved loader identities remain zero. Names never use host Image.Path.
// The kernel accepts only MAP_PRIVATE, so mmap entries use p. Anonymous
// mappings have no sharing-mode ledger; shared mappings/writeback are unsupported.
func (e *Emulator) ProcMaps() string {
	if e == nil || e.mem == nil {
		return ""
	}
	var out strings.Builder
	for _, r := range e.mem.Regions() {
		perm := []byte("---p")
		if r.Prot&1 != 0 {
			perm[0] = 'r'
		}
		if r.Prot&2 != 0 {
			perm[1] = 'w'
		}
		if r.Prot&4 != 0 {
			perm[2] = 'x'
		}
		name := ""
		offset := uint64(0)
		inode := uint64(0)
		if strings.HasPrefix(r.Desc, "[") {
			name = r.Desc
		}
		if m := e.ModuleForAddress(r.Addr); m != nil {
			name = moduleGuestName(m)
			if m.fileIdentity != nil {
				var deleted bool
				name, inode, deleted = m.fileIdentity.Snapshot()
				if deleted {
					name += " (deleted)"
				}
			}
			for _, s := range m.Img.Segments {
				lo, hi, valid := moduleSegmentRange(m.Base, s)
				if valid && r.Addr >= lo && r.Addr < hi {
					if pageDown(s.Off) > ^uint64(0)-(r.Addr-lo) {
						break
					}
					offset = pageDown(s.Off) + (r.Addr - lo)
					break
				}
			}
		}
		if path, fileOffset, fileInode, deleted, ok := e.kctx.FileMappingIdentityAt(r.Addr); ok {
			name, offset, inode = path, fileOffset, fileInode
			if deleted {
				name += " (deleted)"
			}
		}
		fmt.Fprintf(&out, "%08x-%08x %s %08x 00:00 %d", r.Addr, r.End(), perm, offset, inode)
		if name != "" {
			fmt.Fprintf(&out, " %s", name)
		}
		out.WriteByte('\n')
	}
	return out.String()
}
