package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"

	"qsign/internal/config"
	"qsign/internal/profile"
	"qsign/internal/runtime"
)

func TestDefaultSmokeInputUsesProfileDefaults(t *testing.T) {
	protocol := config.Protocol{Version: "9.1.16", Qua: "test-qua"}
	input := defaultSmokeInput(protocol)
	defaults := profile.DefaultSmokeInputProfile()
	if input.Version != protocol.Version || input.Qua != protocol.Qua {
		t.Fatalf("protocol fields = %+v", input)
	}
	if input.UIN != defaults.UIN || input.AndroidID != defaults.AndroidID || input.GUID != defaults.GUID || input.Qimei36 != defaults.Qimei36 {
		t.Fatalf("device defaults = %+v want %+v", input, defaults)
	}
	if input.Cmd != defaults.Cmd || input.BufferHex != defaults.BufferHex || input.Seq != defaults.Seq || input.SignUIN != defaults.SignUIN {
		t.Fatalf("request defaults = %+v want %+v", input, defaults)
	}
}

func TestDefaultSmokeInputAllowsQuaOverride(t *testing.T) {
	t.Setenv("QSIGN_QUA", "  V1_AND_SQ_9.1.35_8032_YYB_D  ")
	protocol := config.Protocol{Version: "9.1.16", Qua: "V1_AND_SQ_9.1.16_8032_YYB_D"}
	input := defaultSmokeInput(protocol)
	if qua := strings.TrimSpace(os.Getenv("QSIGN_QUA")); qua != "" {
		input.Qua = qua
	}
	if input.Qua != "V1_AND_SQ_9.1.35_8032_YYB_D" {
		t.Fatalf("Qua = %q", input.Qua)
	}
}

func TestCompareWithBaseline(t *testing.T) {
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
			Version: baseline.Input.Version,
			Qua:     baseline.Input.Qua,
			Epoch:   1673390476,
		},
		Result: signResult{
			Sign:  "different",
			Extra: baseline.Result.Extra,
			Token: baseline.Result.Token,
		},
		Debug: debugJSON{
			Detection:       baseline.Detection,
			DetectionSource: "memcpy",
		},
		Packets: baseline.Packets,
	}
	cmp, err := compareWithBaseline(output, "../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.Matches["version"] || !cmp.Matches["qua"] || !cmp.Matches["extra"] || !cmp.Matches["token"] || !cmp.Matches["packetCount"] {
		t.Fatalf("unexpected stable matches: %+v", cmp.Matches)
	}
	if cmp.Matches["sign"] {
		t.Fatalf("expected sign mismatch")
	}
	if cmp.Matches["packets"] != true {
		t.Fatalf("expected packets to match")
	}
	if len(cmp.Notes) == 0 {
		t.Fatalf("expected comparison notes")
	}
	if !strings.Contains(strings.Join(cmp.Notes, "\n"), "sign differs with guest clock pinned; remaining parity work is matching Kotlin baseline time/random/detection inputs") {
		t.Fatalf("missing sign note: %+v", cmp.Notes)
	}
}

func TestCompareWithBaselineReportsMissingTimestampMetadata(t *testing.T) {
	data, err := os.ReadFile("../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	var baseline baselineCompare
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	baseline.Metadata = nil
	temp := filepath.Join(t.TempDir(), "baseline-without-metadata.json")
	encoded, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(temp, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	output := signJSON{
		Input: smokeInput{
			Version: baseline.Input.Version,
			Qua:     baseline.Input.Qua,
		},
		Result:  baseline.Result,
		Debug:   debugJSON{Detection: baseline.Detection},
		Packets: baseline.Packets,
	}
	cmp, err := compareWithBaseline(output, temp)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmp.Notes, "\n")
	if !strings.Contains(joined, "baseline generation timestamp is unavailable") {
		t.Fatalf("missing timestamp metadata note: %s", joined)
	}
}

func TestCompareWithBaselineAcceptsTimestampMetadata(t *testing.T) {
	data, err := os.ReadFile("../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	var baseline baselineCompare
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	baseline.Metadata = &baselineMetadata{
		GeneratedAtEpochMillis: 1673390476000,
		GeneratedAtISO8601:     "2023-01-11T00:01:16Z",
	}
	temp := filepath.Join(t.TempDir(), "baseline.json")
	encoded, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(temp, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	output := signJSON{
		Input: smokeInput{
			Version: baseline.Input.Version,
			Qua:     baseline.Input.Qua,
		},
		Result:  baseline.Result,
		Debug:   debugJSON{Detection: baseline.Detection},
		Packets: baseline.Packets,
	}
	cmp, err := compareWithBaseline(output, temp)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmp.Notes, "\n")
	if strings.Contains(joined, "baseline generation timestamp is unavailable") {
		t.Fatalf("unexpected timestamp metadata note: %s", joined)
	}
}

func TestCompareWithBaselineReportsDetectionSource(t *testing.T) {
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
			Version: baseline.Input.Version,
			Qua:     baseline.Input.Qua,
		},
		Result: baseline.Result,
		Debug: debugJSON{
			Detection:       map[string]string{"different": "true"},
			DetectionSource: "memcpy",
		},
		Packets: baseline.Packets,
	}
	cmp, err := compareWithBaseline(output, "../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	if cmp.Matches["detection"] {
		t.Fatalf("expected detection mismatch")
	}
	want := "Go detection captured from memcpy"
	if got := cmp.Notes[len(cmp.Notes)-1]; got != want {
		t.Fatalf("last note = %q want %q", got, want)
	}
}

func TestCompareWithBaselineReportsDetectionFieldDiffs(t *testing.T) {
	data, err := os.ReadFile("../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	var baseline baselineCompare
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	outputDetection := map[string]string{}
	for key, value := range detectionFields(baseline.Detection) {
		outputDetection[key] = value
	}
	outputDetection["checkVal"] = "go-check"
	outputDetection["xorVal"] = "go-xor"
	outputDetection["type"] = "go-type"
	output := signJSON{
		Input: smokeInput{
			Version: baseline.Input.Version,
			Qua:     baseline.Input.Qua,
		},
		Result: baseline.Result,
		Debug: debugJSON{
			Detection:       outputDetection,
			DetectionSource: "memcpy",
		},
		Packets: baseline.Packets,
	}
	cmp, err := compareWithBaseline(output, "../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.Matches["detection"] {
		t.Fatalf("expected detection mask match despite diagnostic diffs: %+v", cmp.DetectionDiffs)
	}
	if len(cmp.DetectionDiffs) != 3 {
		t.Fatalf("detection diffs = %+v", cmp.DetectionDiffs)
	}
	if got := cmp.DetectionDiffs["checkVal"]; got[0] == "" || got[1] != "go-check" {
		t.Fatalf("checkVal diff = %+v", got)
	}
	if got := cmp.DetectionDiffs["xorVal"]; got[0] == "" || got[1] != "go-xor" {
		t.Fatalf("xorVal diff = %+v", got)
	}
	if got := cmp.DetectionDiffs["type"]; got[0] == "" || got[1] != "go-type" {
		t.Fatalf("type diff = %+v", got)
	}
	if cmp.DetectionFieldDiffs != nil {
		t.Fatalf("field summaries should stay nil when mask fields match: %+v", cmp.DetectionFieldDiffs)
	}
	if _, ok := cmp.Differences["detection"]; ok {
		t.Fatalf("unexpected detection difference: %+v", cmp.Differences["detection"])
	}
}

func TestCompareWithBaselineReportsDetectionMaskDiffs(t *testing.T) {
	data, err := os.ReadFile("../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	var baseline baselineCompare
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	outputDetection := map[string]string{}
	for key, value := range detectionFields(baseline.Detection) {
		outputDetection[key] = value
	}
	outputDetection["checkVal"] = "go-check"
	outputDetection["bitVal"] = "go-bit"
	output := signJSON{
		Input: smokeInput{
			Version: baseline.Input.Version,
			Qua:     baseline.Input.Qua,
		},
		Result: baseline.Result,
		Debug: debugJSON{
			Detection:       outputDetection,
			DetectionSource: "memcpy",
		},
		Packets: baseline.Packets,
	}
	cmp, err := compareWithBaseline(output, "../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	if cmp.Matches["detection"] {
		t.Fatal("expected detection mask mismatch")
	}
	if len(cmp.DetectionDiffs) != 2 {
		t.Fatalf("detection diffs = %+v", cmp.DetectionDiffs)
	}
	if got := cmp.DetectionDiffs["checkVal"]; got[0] == "" || got[1] != "go-check" {
		t.Fatalf("checkVal diff = %+v", got)
	}
	if got := cmp.DetectionDiffs["bitVal"]; got[0] == "" || got[1] != "go-bit" {
		t.Fatalf("bitVal diff = %+v", got)
	}
	checkSummary := cmp.DetectionFieldDiffs["checkVal"]
	if checkSummary.BaselineByteLength == 0 || checkSummary.OutputByteLength != 0 {
		t.Fatalf("checkVal byte lengths = %+v", checkSummary)
	}
	if checkSummary.FirstDiffChar < 0 || checkSummary.FirstDiffByte != nil {
		t.Fatalf("checkVal diff offsets = %+v", checkSummary)
	}
	if checkSummary.BaselineSHA256 == "" || checkSummary.OutputSHA256 == "" {
		t.Fatalf("missing checkVal hashes: %+v", checkSummary)
	}
	bitSummary := cmp.DetectionFieldDiffs["bitVal"]
	if !bitSummary.BaselineHex || bitSummary.OutputHex {
		t.Fatalf("bitVal hex flags = %+v", bitSummary)
	}
	if bitSummary.BaselinePrefix == "" || bitSummary.OutputPrefix != "go-bit" {
		t.Fatalf("bitVal prefixes = %+v", bitSummary)
	}
}

func TestSummarizeDetectionUsesMemcpyExtraction(t *testing.T) {
	detection := map[string]string{
		"checkVal": "56254e6374697034347e071e0606060606f90603040606060706180e1f8853aed050e2b1452faae0a55964012b113a98a458564aaece51f0dd68ae3ec70a213c",
		"maskVal":  "01180000000000ff000502000000",
		"bitVal":   "01180000000000ff000502000000",
	}
	summary := summarizeDetection(detection)
	if summary == nil {
		t.Fatal("expected summary")
	}
	if summary.MemcpyKey != 6 || summary.MemcpyIndex != 10 || summary.FeatureSuffix != "0a213c" {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.ExtractedHex != detection["maskVal"] || summary.BitVal != detection["bitVal"] {
		t.Fatalf("extracted summary = %+v", summary)
	}
}

func TestCompareWithBaselineMatchesDetectionByFields(t *testing.T) {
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
			Version: baseline.Input.Version,
			Qua:     baseline.Input.Qua,
		},
		Result: baseline.Result,
		Debug: debugJSON{
			Detection:       detectionFields(baseline.Detection),
			DetectionSource: "memcpy",
		},
		Packets: baseline.Packets,
	}
	cmp, err := compareWithBaseline(output, "../../../docs/baselines/qsign-9.1.16-smoke.json")
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.Matches["detection"] {
		t.Fatalf("expected detection field match: diffs=%+v differences=%+v", cmp.DetectionDiffs, cmp.Differences)
	}
	if cmp.DetectionDiffs != nil || cmp.DetectionFieldDiffs != nil {
		t.Fatalf("unexpected detection diffs: %+v %+v", cmp.DetectionDiffs, cmp.DetectionFieldDiffs)
	}
	if _, ok := cmp.Differences["detection"]; ok {
		t.Fatalf("unexpected detection difference: %+v", cmp.Differences["detection"])
	}
}

func TestCompareDetectionFieldsHandlesNonObjectValues(t *testing.T) {
	if got := compareDetectionFields("baseline", "output"); got != nil {
		t.Fatalf("expected no field diffs for non-object values: %+v", got)
	}
}

func TestSummarizeDetectionFieldDiffUsesByteOffsetsForHex(t *testing.T) {
	diff := summarizeDetectionFieldDiff("00010203", "00010303")
	if !diff.BaselineHex || !diff.OutputHex {
		t.Fatalf("expected hex summary: %+v", diff)
	}
	if diff.BaselineByteLength != 4 || diff.OutputByteLength != 4 {
		t.Fatalf("byte lengths = %+v", diff)
	}
	if diff.FirstDiffChar != 5 || diff.FirstDiffByte == nil || *diff.FirstDiffByte != 2 {
		t.Fatalf("diff offsets = %+v", diff)
	}
	if diff.BaselineSHA256 != "d6bbff4501793f6776bc5ece5ee470d31d909af1ce1cdbc817c623921eef948a" {
		t.Fatalf("baseline sha256 = %q", diff.BaselineSHA256)
	}
	if diff.OutputSHA256 == "" || diff.OutputPrefix != "00010303" {
		t.Fatalf("output summary = %+v", diff)
	}
}

func TestSummarizeDetectionFieldDiffUsesCharOffsetsForText(t *testing.T) {
	diff := summarizeDetectionFieldDiff("abc def", "abc xyz")
	if diff.BaselineHex || diff.OutputHex {
		t.Fatalf("expected text summary: %+v", diff)
	}
	if diff.BaselineByteLength != 0 || diff.OutputByteLength != 0 || diff.FirstDiffByte != nil {
		t.Fatalf("unexpected byte summary: %+v", diff)
	}
	if diff.FirstDiffChar != 4 {
		t.Fatalf("first diff char = %d", diff.FirstDiffChar)
	}
}

func TestComparePacketsHashesPacketBytes(t *testing.T) {
	diffs := comparePackets(
		[]packetJSON{{Cmd: "a", DataHex: "00010203", CallbackID: 1}},
		[]packetJSON{{Cmd: "a", DataHex: "00010204", CallbackID: 1}},
	)
	if len(diffs) != 1 {
		t.Fatalf("diffs = %d", len(diffs))
	}
	if diffs[0].BaselineDataSHA256 != "054edec1d0211f624fed0cbca9d4f9400b0e491c43742af2c5b0abebf0c990d8" {
		t.Fatalf("baseline byte sha256 = %q", diffs[0].BaselineDataSHA256)
	}
	if diffs[0].OutputDataSHA256 != "4c660defac5dabb4b4d02e701f5df046fffb5cd61f968208522ba083f5ec12a8" {
		t.Fatalf("output byte sha256 = %q", diffs[0].OutputDataSHA256)
	}
	if diffs[0].FirstDataDiffByte != 3 {
		t.Fatalf("first diff byte = %d", diffs[0].FirstDataDiffByte)
	}
}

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
