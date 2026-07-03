package jni

import "testing"

func assertPanics(t *testing.T, fn func()) any {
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
	return recovered
}
