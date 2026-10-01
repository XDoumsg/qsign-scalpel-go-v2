package vfs

import "testing"

func TestMapsGeneratorRefreshAndOverride(t *testing.T) {
	v := New("", 1, 0, "test")
	current := "first\n"
	v.SetMapsGenerator(func() string { return current })
	data, err := v.Read("/proc/self/maps")
	if err != nil || string(data) != current {
		t.Fatalf("%s %v", data, err)
	}
	current = "second\n"
	data, err = v.Read("/proc/self/maps")
	if err != nil || string(data) != current {
		t.Fatalf("stale: %s %v", data, err)
	}
	v.SetFallback(func(p string) ([]byte, bool, error) {
		if p == "/proc/self/maps" {
			return []byte("fixture"), true, nil
		}
		return nil, false, nil
	})
	data, err = v.Read("/proc/self/maps")
	if err != nil || string(data) != "fixture" {
		t.Fatalf("override lost: %s %v", data, err)
	}
}
