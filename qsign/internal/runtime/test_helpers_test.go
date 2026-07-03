package runtime

import "testing"

func assertRuntimePanicsWithMissingFilesystem(t *testing.T, fn func()) MissingFilesystemEnvironmentError {
	t.Helper()
	var recovered any
	func() {
		defer func() {
			recovered = recover()
		}()
		fn()
	}()
	if recovered == nil {
		t.Fatal("expected panic")
	}
	err, ok := recovered.(MissingFilesystemEnvironmentError)
	if !ok {
		t.Fatalf("panic = %T %[1]v, want MissingFilesystemEnvironmentError", recovered)
	}
	return err
}
