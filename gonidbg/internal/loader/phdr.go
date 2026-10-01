package loader

// MappedPHDR returns an image-relative virtual address for the complete file
// program-header table. It must be present in file-backed PT_LOAD bytes; BSS
// coverage is insufficient. The caller adds load bias and checks live mappings.
func (img *Image) MappedPHDR() (uint64, bool) {
	if img == nil || img.PHEntrySize == 0 || len(img.ProgramHeaders) == 0 {
		return 0, false
	}
	size := uint64(len(img.ProgramHeaders)) * uint64(img.PHEntrySize)
	if img.PHOffset+size < img.PHOffset {
		return 0, false
	}
	for _, s := range img.Segments {
		if img.PHOffset < s.Off {
			continue
		}
		delta := img.PHOffset - s.Off
		if delta > s.FileSz || size > s.FileSz-delta || delta > s.MemSz || size > s.MemSz-delta {
			continue
		}
		if s.Vaddr > ^uint64(0)-delta || s.Vaddr+delta > ^uint64(0)-size {
			continue
		}
		return s.Vaddr + delta, true
	}
	return 0, false
}
