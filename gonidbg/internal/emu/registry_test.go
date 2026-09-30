package emu

import (
	"strings"
	"testing"
)

func TestResolveKVMSelection(t *testing.T) {
	// Exercise selection without creating a VM or requiring /dev/kvm. Restore
	// compiled-in factories so this test is also safe in engine-tagged builds.
	savedRegistry, savedOrder := registry, regOrder
	t.Cleanup(func() { registry, regOrder = savedRegistry, savedOrder })
	factory := func() (Backend, error) { return nil, nil }
	for _, tc := range []struct {
		name      string
		available []string
		requested string
		env       string
		want      string
		wantErr   string
	}{
		{name: "explicit", available: []string{"unicorn", "kvm"}, requested: "kvm", want: "kvm"},
		{name: "case insensitive", available: []string{"kvm"}, requested: "KVM", want: "kvm"},
		{name: "environment", available: []string{"unicorn", "kvm"}, env: " kvm ", want: "kvm"},
		{name: "explicit overrides environment", available: []string{"unicorn", "kvm"}, requested: "unicorn", env: "kvm", want: "unicorn"},
		{name: "dual default unchanged", available: []string{"kvm", "dynarmic", "unicorn"}, want: "unicorn"},
		{name: "dynarmic preference unchanged", available: []string{"kvm", "dynarmic"}, want: "dynarmic"},
		{name: "kvm only", available: []string{"kvm"}, want: "kvm"},
		{name: "not compiled", available: []string{"unicorn"}, requested: "kvm", wantErr: "rebuild with -tags kvm"},
		{name: "no engines", requested: "kvm", wantErr: "rebuild with -tags kvm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry, regOrder = map[string]Factory{}, nil
			for _, name := range tc.available {
				Register(name, factory)
			}
			t.Setenv("GONIDBG_ENGINE", tc.env)
			got, err := Resolve(tc.requested)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Resolve(%q) = %q, %v; want error containing %q", tc.requested, got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Resolve(%q) = %q, %v; want %q", tc.requested, got, err, tc.want)
			}
		})
	}
}
