package main

import (
	"encoding/json"
	"github.com/sisi0318/gonidbg/dvm"
	"os"
	"qsign/internal/runtime"
	"strings"
	"testing"
)

func TestCompareWithBaselineReportsRandomSeedDiagnostics(t *testing.T) {
	data, err := os.ReadFile("../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	var baseline baselineCompare
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	output := signJSON{
		Input: smokeInput{
			Version:    baseline.Input.Version,
			Qua:        baseline.Input.Qua,
			Epoch:      1673390476,
			RandomSeed: "seed-a",
		},
		Result: baseline.Result,
		Debug: debugJSON{
			Detection:   baseline.Detection,
			RandomReads: []runtime.RandomRead{{Path: "/dev/urandom"}, {Path: "/dev/urandom"}},
		},
		Packets: append([]packetJSON(nil), baseline.Packets...),
	}
	output.Packets[0].DataHex = "00010203"
	cmp, err := compareWithBaseline(output, "../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	if cmp.Matches["packets"] {
		t.Fatal("expected packet mismatch")
	}
	joined := strings.Join(cmp.Notes, "\n")
	if !strings.Contains(joined, `packet bodies differ with QSIGN_RANDOM_SEED="seed-a"`) {
		t.Fatalf("missing random seed note: %s", joined)
	}
	if !strings.Contains(joined, "Go /dev/urandom reads observed: 2") {
		t.Fatalf("missing random read count note: %s", joined)
	}
}

func TestSummarizeHex(t *testing.T) {
	summary := summarizeHex("000102030405", 8)
	if summary.ByteLength != 6 {
		t.Fatalf("byte length = %d", summary.ByteLength)
	}
	if summary.PrefixHex != "00010203" {
		t.Fatalf("prefix = %q", summary.PrefixHex)
	}
	if summary.SHA256 != "17e88db187afd62c16e5debf3e6527cd006bc012bc90b51a810cd80c2d511f43" {
		t.Fatalf("sha256 = %q", summary.SHA256)
	}
}

func TestSummarizeGlobalBytes(t *testing.T) {
	summary := summarizeGlobalBytes([]byte{0x00, 0x01, 0x02, 0x03}, 6)
	if summary == nil {
		t.Fatal("expected byte summary")
	}
	if summary.ByteLength != 4 || summary.PrefixHex != "000102" {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.SHA256 != "054edec1d0211f624fed0cbca9d4f9400b0e491c43742af2c5b0abebf0c990d8" {
		t.Fatalf("sha256 = %q", summary.SHA256)
	}

	vm := dvm.NewVM()
	obj := &dvm.Object{Class: vm.ResolveClass("[B"), Value: []byte{0xff, 0x00}}
	summary = summarizeGlobalBytes(obj, 96)
	if summary == nil || summary.ByteLength != 2 || summary.PrefixHex != "ff00" {
		t.Fatalf("object summary = %+v", summary)
	}
	if got := summarizeGlobalBytes("not-bytes", 96); got != nil {
		t.Fatalf("unexpected summary = %+v", got)
	}
}

func TestEstInfoDebugFieldsMarshal(t *testing.T) {
	match := true
	out := bytesJSON{
		OK:   true,
		Mode: "est",
		Result: byteResult{
			Hex:    "01020304",
			Length: 4,
		},
		Debug: debugJSON{
			EstInfo:              "AQIDBA==",
			EstInfoMatchesResult: &match,
		},
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if !strings.Contains(got, `"estInfo":"AQIDBA=="`) {
		t.Fatalf("missing estInfo in %s", got)
	}
	if !strings.Contains(got, `"estInfoMatchesResult":true`) {
		t.Fatalf("missing estInfoMatchesResult in %s", got)
	}
}
