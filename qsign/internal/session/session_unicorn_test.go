//go:build unicorn

package session

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/qq"
	"qsign/internal/sign"
)

func TestManagerSessionSignMatchesBaselineShape(t *testing.T) {
	if os.Getenv("GONIDBG_UNICORN") == "" {
		t.Skip("GONIDBG_UNICORN is required for unicorn integration test")
	}

	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	cfg, err := config.Load(filepath.Join(repoRoot, "KQUnidbg", "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerOptions{
		RepoRoot: repoRoot,
		Config:   cfg,
		Engine:   "unicorn",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	sess, err := manager.Get(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "fa88ca2833f243c5",
		GUID:      "123456789123456789123456789123456789",
		Qimei36:   "",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	result, err := sess.Sign(context.Background(), sign.Request{
		Cmd:    "wtlogin.login",
		Buffer: []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F},
		Seq:    10001,
		UIN:    "1911085102",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasNonEmptyPart() {
		t.Fatal("expected non-empty SignResult part")
	}

	baseline := loadBaseline(t, repoRoot)
	if len(result.Extra) == 0 {
		t.Fatal("expected non-empty extra")
	}
	if len(sess.Packets()) != len(baseline.Packets) {
		t.Fatalf("packet count = %d, baseline = %d", len(sess.Packets()), len(baseline.Packets))
	}
}

func TestManagerSessionOptionalWrappersReturnBytes(t *testing.T) {
	if os.Getenv("GONIDBG_UNICORN") == "" {
		t.Skip("GONIDBG_UNICORN is required for unicorn integration test")
	}

	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	cfg, err := config.Load(filepath.Join(repoRoot, "KQUnidbg", "qsign", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerOptions{
		RepoRoot: repoRoot,
		Config:   cfg,
		Engine:   "unicorn",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	envData := env.Data{
		UIN:       10086,
		AndroidID: "fa88ca2833f243c5",
		GUID:      "123456789123456789123456789123456789",
		Qimei36:   "",
	}
	sess, err := manager.Get(context.Background(), envData, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}

	salt := []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}
	cases := []struct {
		name string
		call func() ([]byte, error)
	}{
		{
			name: "energy",
			call: func() ([]byte, error) {
				return sess.Energy(context.Background(), qq.EnergyRequest{Data: "wtlogin.login", Salt: salt})
			},
		},
		{
			name: "getEst",
			call: func() ([]byte, error) {
				return sess.GetEst(context.Background())
			},
		},
		{
			name: "getXwDebugID",
			call: func() ([]byte, error) {
				return sess.GetXwDebugID(context.Background(), "1911085102")
			},
		},
		{
			name: "byteData",
			call: func() ([]byte, error) {
				return sess.ByteData(context.Background(), qq.ByteDataRequest{
					UIN:  "1911085102",
					Data: "wtlogin.login",
					Salt: salt,
					GUID: envData.GUID,
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := tc.call()
			if err != nil {
				t.Fatal(err)
			}
			if len(result) == 0 {
				t.Fatal("expected non-empty byte result")
			}
		})
	}
}

type baselineFile struct {
	Result struct {
		Extra string `json:"extra"`
	} `json:"result"`
	Packets []struct {
		Cmd        string `json:"cmd"`
		DataHex    string `json:"dataHex"`
		CallbackID int64  `json:"callbackId"`
	} `json:"packets"`
}

func loadBaseline(t *testing.T, repoRoot string) baselineFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "docs", "baselines", "qsign-9.1.16-smoke.json"))
	if err != nil {
		t.Fatal(err)
	}
	var baseline baselineFile
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	return baseline
}
