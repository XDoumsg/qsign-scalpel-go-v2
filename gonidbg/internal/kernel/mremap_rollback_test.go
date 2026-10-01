package kernel

import (
	"errors"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

type remapFaultBackend struct {
	*testBackend
	source                                            uint64
	readFail, writeFail, sourceUnmapFail, cleanupFail bool
}

func (b *remapFaultBackend) MemRead(a, n uint64) ([]byte, error) {
	if b.readFail && a == b.source {
		return nil, errors.New("read fault")
	}
	return b.testBackend.MemRead(a, n)
}
func (b *remapFaultBackend) MemWrite(a uint64, p []byte) error {
	if b.writeFail && a != b.source {
		return errors.New("copy fault")
	}
	return b.testBackend.MemWrite(a, p)
}
func (b *remapFaultBackend) MemUnmap(a, n uint64) error {
	if (a == b.source && b.sourceUnmapFail) || (a != b.source && b.cleanupFail) {
		return errors.New("unmap fault")
	}
	return b.testBackend.MemUnmap(a, n)
}
func TestMremapMoveRollbackFailures(t *testing.T) {
	for _, mode := range []string{"read", "write", "source-unmap", "cleanup"} {
		t.Run(mode, func(t *testing.T) {
			b := &remapFaultBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Mem: memory.NewSpace()}
			a := sysMmap(c, [6]uint64{0, 4096, 3, 0x22})
			if a < 0 {
				t.Fatal(a)
			}
			b.source = uint64(a)
			if err := c.Mem.Map(b.source+4096, 4096, 1, "blocker"); err != nil {
				t.Fatal(err)
			}
			signalPut(t, b.testBackend, b.source, 0x12345678)
			want := int64(-EFAULT)
			switch mode {
			case "read":
				b.readFail = true
			case "write":
				b.writeFail = true
			case "source-unmap":
				b.sourceUnmapFail = true
				want = -12
			case "cleanup":
				b.writeFail = true
				b.cleanupFail = true
			}
			if got := sysMremap(c, [6]uint64{b.source, 4096, 8192, 1}); got != want {
				t.Fatalf("got %d want %d", got, want)
			}
			b.readFail = false
			if signalGet(t, b.testBackend, b.source) != 0x12345678 {
				t.Fatal("source changed")
			}
			if r, ok := c.Mem.Find(b.source); !ok || r.Size != 4096 || r.Prot != 3 {
				t.Fatal("source ledger changed")
			}
			expected := 2
			if mode == "cleanup" {
				expected = 3
			} // Failed backend cleanup must retain its ledger.
			if len(c.Mem.Regions()) != expected {
				t.Fatalf("regions=%v", c.Mem.Regions())
			}
		})
	}
}
