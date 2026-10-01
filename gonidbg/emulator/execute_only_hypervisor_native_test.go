//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeHypervisorExecuteOnly(t *testing.T) {
	e, err := New(Config{Engine: "hypervisor", AssetRoot: "../assets"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	code := e.Alloc(4096, ProtAll)
	load := e.Alloc(4096, ProtAll)
	if err := e.be.MemWrite(code, []byte{0x40, 5, 0x80, 0xd2, 0xc0, 3, 0x5f, 0xd6}); err != nil {
		t.Fatal(err)
	}
	if err := e.be.MemWrite(load, []byte{0, 0, 0x40, 0xf9, 0xc0, 3, 0x5f, 0xd6}); err != nil {
		t.Fatal(err)
	}
	if err := e.be.MemProtect(code, 4096, ProtExec); err != nil {
		t.Fatal(err)
	}
	if got, err := e.CallFunc(code); err != nil || got != 42 {
		t.Fatalf("execute-only code=%d err=%v", got, err)
	}
	if _, err := e.CallFunc(load, code); err == nil {
		t.Fatal("data read from execute-only page succeeded")
	}
	if err := e.be.MemProtect(code, 4096, ProtWrite); err == nil {
		t.Fatal("unsupported write-only permission accepted")
	}
	if got, err := e.CallFunc(code); err != nil || got != 42 {
		t.Fatalf("rejected protect changed page: %d %v", got, err)
	}
}
