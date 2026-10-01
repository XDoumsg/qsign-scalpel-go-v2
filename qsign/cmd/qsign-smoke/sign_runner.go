package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"qsign/internal/config"
	"qsign/internal/profile"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/tracejson"
	"strings"
)

func runSign(ctx context.Context, cfg *config.Config, protocol config.Protocol, input smokeInput, mode string, controls profile.RuntimeControls, trace *tracejson.Sink) (signJSON, error) {
	manager, err := session.NewManager(session.ManagerOptions{
		RepoRoot:   "..",
		Config:     cfg,
		Engine:     smokeEngine(),
		Verbose:    controls.Verbose,
		Epoch:      input.Epoch,
		RandomSeed: input.RandomSeed,
		UID:        input.UID,
		PID:        controls.PID,
		PPID:       controls.PPID,
		InitSlices: smokeThreadSlices(mode, "QSIGN_INIT_THREAD_SLICES", 0),
		PreSlices:  smokeThreadSlices(mode, "QSIGN_PRE_SIGN_THREAD_SLICES", 0),
		PostSlices: smokeThreadSlices(mode, "QSIGN_POST_SIGN_THREAD_SLICES", 0),
		Trace:      trace,
	})
	if err != nil {
		return signJSON{}, fmt.Errorf("create manager: %w", err)
	}
	defer manager.Close()

	sess, err := manager.Fetch(ctx, input.Env(protocol), protocol.Version)
	if err != nil {
		return signJSON{}, fmt.Errorf("create session: %w", err)
	}
	if sess.Runtime != nil {
		stopTraceHooks, err := installSmokeTraceHooks(sess.Runtime)
		if err != nil {
			return signJSON{}, fmt.Errorf("install trace hooks: %w", err)
		}
		defer stopTraceHooks()
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("QSIGN_BLOCK_URANDOM_BEFORE_SIGN")), "true") && sess.Runtime != nil {
		sess.Runtime.BlockUrandom()
	}
	req, err := input.SignRequest()
	if err != nil {
		return signJSON{}, fmt.Errorf("build sign request: %w", err)
	}
	result, err := sess.Sign(ctx, req)
	if err != nil {
		return signJSON{}, err
	}
	packets := sess.Packets()
	globals := sess.Globals()
	out := signJSON{
		Input: input,
		OK:    true,
		Result: signResult{
			Sign:            hex.EncodeToString(result.Sign),
			Extra:           hex.EncodeToString(result.Extra),
			Token:           hex.EncodeToString(result.Token),
			HasNonEmptyPart: result.HasNonEmptyPart(),
		},
		Packets: make([]packetJSON, len(packets)),
	}
	if detection, ok := globals["Detection"]; ok {
		out.Debug.Detection = detection
		out.Debug.DetectionSummary = summarizeDetection(detection)
	}
	if source, ok := globals["Detection.source"].(string); ok {
		out.Debug.DetectionSource = source
	}
	if inputHex, ok := globals["FEBound.transform.inputHex"].(string); ok {
		out.Debug.FEBoundTransformInput = inputHex
		out.Debug.FEBoundTransformInputSummary = summarizeHex(inputHex, 96)
	}
	if reads, ok := globals["RandomReads"]; ok {
		out.Debug.RandomReads = reads
	}
	if summary := summarizeGlobalBytes(globals["est_data"], 96); summary != nil {
		out.Debug.EstDataSummary = summary
	}
	for i, packet := range packets {
		out.Packets[i] = packetJSON{
			Cmd:        packet.Cmd,
			DataHex:    packet.DataHex,
			CallbackID: packet.CallbackID,
		}
	}
	return out, nil
}

func runBytesMode(ctx context.Context, cfg *config.Config, protocol config.Protocol, input smokeInput, mode string, controls profile.RuntimeControls) (bytesJSON, error) {
	manager, err := session.NewManager(session.ManagerOptions{
		RepoRoot:   "..",
		Config:     cfg,
		Engine:     smokeEngine(),
		Verbose:    controls.Verbose,
		Epoch:      input.Epoch,
		RandomSeed: input.RandomSeed,
		UID:        input.UID,
		PID:        controls.PID,
		PPID:       controls.PPID,
		InitSlices: smokeThreadSlices(mode, "QSIGN_INIT_THREAD_SLICES", 0),
		PreSlices:  smokeThreadSlices(mode, "QSIGN_PRE_SIGN_THREAD_SLICES", 0),
		PostSlices: smokeThreadSlices(mode, "QSIGN_POST_SIGN_THREAD_SLICES", 0),
	})
	if err != nil {
		return bytesJSON{}, fmt.Errorf("create manager: %w", err)
	}
	defer manager.Close()

	sess, err := manager.Fetch(ctx, input.Env(protocol), protocol.Version)
	if err != nil {
		return bytesJSON{}, fmt.Errorf("create session: %w", err)
	}

	salt, err := hex.DecodeString(input.BufferHex)
	if err != nil {
		return bytesJSON{}, fmt.Errorf("decode salt: %w", err)
	}
	var result []byte
	switch mode {
	case "energy-json":
		result, err = sess.Energy(ctx, qq.EnergyRequest{Data: input.Cmd, Salt: salt})
	case "est-json":
		result, err = sess.GetEst(ctx)
	case "xwdebug-json":
		result, err = sess.GetXwDebugID(ctx, input.SignUIN)
	case "bytedata-json":
		result, err = sess.ByteData(ctx, qq.ByteDataRequest{
			UIN:  input.SignUIN,
			Data: input.Cmd,
			Salt: salt,
			GUID: input.GUID,
		})
	default:
		err = fmt.Errorf("unsupported bytes mode %q", mode)
	}
	if err != nil {
		return bytesJSON{}, err
	}
	var estInfo string
	var estInfoMatchesResult *bool
	if mode == "est-json" {
		estInfo, err = sess.EstInfo(ctx)
		if err != nil {
			return bytesJSON{}, err
		}
		match := estInfo == base64.StdEncoding.EncodeToString(result)
		estInfoMatchesResult = &match
	}
	out := bytesJSON{
		Input: input,
		OK:    true,
		Mode:  strings.TrimSuffix(mode, "-json"),
		Result: byteResult{
			Hex:    hex.EncodeToString(result),
			Length: len(result),
		},
	}
	globals := sess.Globals()
	if detection, ok := globals["Detection"]; ok {
		out.Debug.Detection = detection
		out.Debug.DetectionSummary = summarizeDetection(detection)
	}
	if source, ok := globals["Detection.source"].(string); ok {
		out.Debug.DetectionSource = source
	}
	if inputHex, ok := globals["FEBound.transform.inputHex"].(string); ok {
		out.Debug.FEBoundTransformInput = inputHex
		out.Debug.FEBoundTransformInputSummary = summarizeHex(inputHex, 96)
	}
	if reads, ok := globals["RandomReads"]; ok {
		out.Debug.RandomReads = reads
	}
	if summary := summarizeGlobalBytes(globals["est_data"], 96); summary != nil {
		out.Debug.EstDataSummary = summary
	}
	out.Debug.EstInfo = estInfo
	out.Debug.EstInfoMatchesResult = estInfoMatchesResult
	return out, nil
}

func compareWithBaseline(output signJSON, path string) (*comparison, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var baseline baselineCompare
	if err := json.Unmarshal(data, &baseline); err != nil {
		return nil, err
	}
	baselineDetection := canonicalJSON(baseline.Detection)
	outputDetection := canonicalJSON(output.Debug.Detection)
	detectionDiffs := compareDetectionFields(baseline.Detection, output.Debug.Detection)
	packetDiffs := comparePackets(baseline.Packets, output.Packets)
	detectionMaskMatches := detectionMaskFieldsMatch(baseline.Detection, output.Debug.Detection)
	matches := map[string]bool{
		"version":     output.Input.Version == baseline.Input.Version,
		"qua":         output.Input.Qua == baseline.Input.Qua,
		"sign":        output.Result.Sign == baseline.Result.Sign,
		"extra":       output.Result.Extra == baseline.Result.Extra,
		"token":       output.Result.Token == baseline.Result.Token,
		"packetCount": len(output.Packets) == len(baseline.Packets),
		"detection":   detectionMaskMatches,
		"packets":     packetsMatch(packetDiffs),
	}
	differences := make(map[string][2]string)
	if !matches["sign"] {
		differences["sign"] = [2]string{baseline.Result.Sign, output.Result.Sign}
	}
	if !matches["extra"] {
		differences["extra"] = [2]string{baseline.Result.Extra, output.Result.Extra}
	}
	if !matches["token"] {
		differences["token"] = [2]string{baseline.Result.Token, output.Result.Token}
	}
	if !matches["packetCount"] {
		differences["packetCount"] = [2]string{fmt.Sprintf("%d", len(baseline.Packets)), fmt.Sprintf("%d", len(output.Packets))}
	}
	if !matches["packets"] {
		differences["packets"] = [2]string{"see compare.packetDiffs", "see compare.packetDiffs"}
	}
	detectionFieldDiffs := map[string]detectionFieldDiff(nil)
	if !matches["detection"] {
		differences["detection"] = [2]string{baselineDetection, outputDetection}
		detectionFieldDiffs = summarizeDetectionFieldDiffs(detectionDiffs)
	}
	notes := []string{}
	if baseline.Metadata == nil || (baseline.Metadata.GeneratedAtEpochMillis == 0 && baseline.Metadata.GeneratedAtISO8601 == "") {
		notes = append(notes, "baseline generation timestamp is unavailable; regenerate the Kotlin baseline with metadata to trace exact run time")
	}
	if !matches["sign"] {
		if output.Input.Epoch != 0 {
			notes = append(notes, "sign differs with guest clock pinned; remaining parity work is matching Kotlin baseline time/random/detection inputs")
		} else {
			notes = append(notes, "sign differs; compare-baseline can use QSIGN_EPOCH to pin guest clock and separate time variance from remaining parity work")
		}
	}
	if matches["extra"] && matches["token"] && matches["packetCount"] {
		notes = append(notes, "stable fields match: extra, token, and packet count")
	}
	if !matches["packets"] {
		if output.Input.RandomSeed != "" {
			notes = append(notes, fmt.Sprintf("packet bodies differ with QSIGN_RANDOM_SEED=%q; Go /dev/urandom stream is pinned for this run", output.Input.RandomSeed))
		} else {
			notes = append(notes, "packet bodies differ; default /dev/urandom is unpinned, compare-baseline can use QSIGN_RANDOM_SEED to pin it")
		}
		if count := randomReadCount(output.Debug.RandomReads); count > 0 {
			notes = append(notes, fmt.Sprintf("Go /dev/urandom reads observed: %d", count))
		}
	}
	if !matches["detection"] && output.Debug.DetectionSource != "" {
		notes = append(notes, fmt.Sprintf("Go detection captured from %s", output.Debug.DetectionSource))
	}
	return &comparison{
		BaselinePath:        path,
		Matches:             matches,
		Notes:               notes,
		PacketDiffs:         packetDiffs,
		DetectionDiffs:      detectionDiffs,
		DetectionFieldDiffs: detectionFieldDiffs,
		Baseline:            &baseline,
		Differences:         differences,
	}, nil
}

func compareDetectionFields(baseline, output any) map[string][2]string {
	baselineFields := detectionFields(baseline)
	outputFields := detectionFields(output)
	if len(baselineFields) == 0 && len(outputFields) == 0 {
		return nil
	}
	keys := []string{"type", "checkVal", "xorVal", "maskVal", "bitVal"}
	diffs := make(map[string][2]string)
	for _, key := range keys {
		b, bok := baselineFields[key]
		o, ook := outputFields[key]
		if !bok && !ook {
			continue
		}
		if b != o {
			diffs[key] = [2]string{b, o}
		}
	}
	if len(diffs) == 0 {
		return nil
	}
	return diffs
}

func detectionMaskFieldsMatch(baseline, output any) bool {
	baselineFields := detectionFields(baseline)
	outputFields := detectionFields(output)
	if len(baselineFields) == 0 || len(outputFields) == 0 {
		return len(baselineFields) == 0 && len(outputFields) == 0
	}
	for _, key := range []string{"maskVal", "bitVal"} {
		if baselineFields[key] != outputFields[key] {
			return false
		}
	}
	return true
}

func detectionFields(value any) map[string]string {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	fields := make(map[string]string, len(raw))
	for key, value := range raw {
		switch typed := value.(type) {
		case string:
			fields[key] = typed
		case nil:
			fields[key] = "null"
		default:
			fields[key] = canonicalJSON(typed)
		}
	}
	return fields
}

func summarizeDetection(value any) *detectionSummary {
	fields := detectionFields(value)
	if len(fields) == 0 {
		return nil
	}
	checkVal := fields["checkVal"]
	data, err := hex.DecodeString(checkVal)
	if err != nil || len(data) == 0 {
		return nil
	}
	summary := &detectionSummary{
		CheckValByteLength: len(data),
		MemcpyKey:          int(data[0] & 0x0f),
		MemcpyIndex:        int(data[0]>>4) + 5,
		CheckValPrefix:     prefix(checkVal, 96),
		MaskVal:            fields["maskVal"],
		BitVal:             fields["bitVal"],
	}
	if len(data) >= 3 {
		summary.FeatureSuffix = hex.EncodeToString(data[len(data)-3:])
	}
	if summary.MemcpyIndex >= 0 && summary.MemcpyIndex+14 <= len(data) {
		interval := append([]byte(nil), data...)
		for i := range interval {
			interval[i] ^= byte(summary.MemcpyKey)
		}
		summary.ExtractedHex = hex.EncodeToString(interval[summary.MemcpyIndex : summary.MemcpyIndex+14])
	}
	return summary
}

func summarizeDetectionFieldDiffs(diffs map[string][2]string) map[string]detectionFieldDiff {
	if len(diffs) == 0 {
		return nil
	}
	summaries := make(map[string]detectionFieldDiff, len(diffs))
	for key, pair := range diffs {
		summaries[key] = summarizeDetectionFieldDiff(pair[0], pair[1])
	}
	return summaries
}

func summarizeDetectionFieldDiff(baseline, output string) detectionFieldDiff {
	baselineBytes, baselineHex := decodeEvenHex(baseline)
	outputBytes, outputHex := decodeEvenHex(output)
	diff := detectionFieldDiff{
		BaselineLength: len(baseline),
		OutputLength:   len(output),
		FirstDiffChar:  firstDiffChar(baseline, output),
		BaselineSHA256: sha256Hex(baseline),
		OutputSHA256:   sha256Hex(output),
		BaselinePrefix: prefix(baseline, 96),
		OutputPrefix:   prefix(output, 96),
		BaselineHex:    baselineHex,
		OutputHex:      outputHex,
	}
	if baselineHex {
		diff.BaselineByteLength = len(baselineBytes)
	}
	if outputHex {
		diff.OutputByteLength = len(outputBytes)
	}
	if baselineHex && outputHex {
		firstByte := firstDiffByte(baseline, output)
		diff.FirstDiffByte = &firstByte
	}
	return diff
}

func decodeEvenHex(value string) ([]byte, bool) {
	if value == "" || len(value)%2 != 0 {
		return nil, false
	}
	bytes, err := hex.DecodeString(value)
	if err != nil {
		return nil, false
	}
	return bytes, true
}
