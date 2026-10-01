//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeHypervisorUnmappedHostPageFault(t *testing.T) {
	e, err := New(Config{Engine: "hypervisor", AssetRoot: "../assets"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	code := e.Alloc(4096, ProtAll)
	if err := e.be.MemWrite(code, []byte{0, 0, 0x40, 0xf9, 0xc0, 3, 0x5f, 0xd6}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CallFunc(code, 0xdead0000); err == nil {
		t.Fatal("unmapped host page load succeeded")
	}
}

func TestNativeGuestWriteAndExecutePermissionsHypervisor(t *testing.T) {
	testGuestWriteAndExecutePermissions(t, []string{"hypervisor"})
}

func TestNativeGuestReadPermissionsHypervisor(t *testing.T) {
	testGuestReadPermissions(t, []string{"hypervisor"})
}
