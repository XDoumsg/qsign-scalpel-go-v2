# D05/D10 regular-file identity slice

Implemented a kernel-owned regular-file namespace and shared inode object. Independent opens retain separate offsets but share contents and inode. Rename moves the namespace entry; replacing a target marks the old target object deleted. Unlink leaves a tombstone hiding the resolver path and preserves the referenced object. Recreating the same path allocates another inode. Private mmap retains the object after fd closure, rename, unlink, and fd reuse. fstat/newfstatat/statx report the same regular inode; fstat reports zero links after deletion. ProcMaps emits that inode and `(deleted)` for kernel file mappings. Device remains synthetic 00:00 and matches zero st_dev.

Dynamic /proc and /sys opens retain individual content snapshots and share identity. Regular resolver files retain initial contents in the object; writes/truncation update all regular opens. Resolver permission denials remain authoritative for path lookup. Legacy missing same-name rename probe behavior remains, but known deleted entries cannot become placeholders.

Validation: pure Go target tests cover rename replacement, unlink/recreate, read-only/read-write sharing, statx inode, deleted nlink, closed-fd private mapping MADV_DONTNEED, dynamic snapshots, and syscall-to-proc-maps inode/deleted rendering. No native engine or sign execution was performed. Native file-maps expectations were updated to obtain inode from fstat rather than hardcoding zero; those tests were not executed.

Remaining scope:

- Loader-only ELF mappings still have inode zero. LoadModule does not open a kernel file descriptor or register backing identity; a loader-to-VFS registration bridge is still needed to share inode with guest stat, including identity after rename/unlink.
- Direct VFS.Read/Exists consumers bypass the kernel mutation namespace; syscall consumers use it. Directory identity/mutation, hard links, symlinks, mounts and real device numbers remain unmodeled.
- No shared mmap/page cache/writeback, SIGBUS after truncation, or write-to-existing-private-page coherence model.
- Full openat/renameat/unlinkat flags, permission/parent-directory validation, and AT_EMPTY_PATH metadata remain incomplete. Directory mutation is rejected, not implemented.
- Existing general syscall output-pointer checking and legacy rename-probe compatibility are outside this slice.

This records an implementation slice, not acceptance or native validation.
