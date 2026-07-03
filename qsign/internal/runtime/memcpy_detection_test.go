package runtime

import "testing"

func TestInstallMemcpyDetectionHookConfigEnabled(t *testing.T) {
	t.Setenv("QSIGN_MEMCPY_DETECTION", "")
	t.Setenv("QSIGN_MEMCPY_HOOK", "")

	if !installMemcpyDetectionHook(true) {
		t.Fatal("9.3.15 should enable memcpy detection by default")
	}
}

func TestInstallMemcpyDetectionHookConfigDisable(t *testing.T) {
	t.Setenv("QSIGN_MEMCPY_DETECTION", "")
	t.Setenv("QSIGN_MEMCPY_HOOK", "")

	if installMemcpyDetectionHook(false) {
		t.Fatal("config memcpy_detection=0 should disable memcpy detection")
	}
}

func TestInstallMemcpyDetectionHookEnvOverride(t *testing.T) {
	t.Setenv("QSIGN_MEMCPY_DETECTION", "1")
	t.Setenv("QSIGN_MEMCPY_HOOK", "")
	if !installMemcpyDetectionHook(false) {
		t.Fatal("QSIGN_MEMCPY_DETECTION=1 should force enable")
	}

	t.Setenv("QSIGN_MEMCPY_DETECTION", "0")
	if installMemcpyDetectionHook(true) {
		t.Fatal("QSIGN_MEMCPY_DETECTION=0 should force disable")
	}
}

func TestInstallGlobalMemcpyHookLegacyEnv(t *testing.T) {
	t.Setenv("QSIGN_MEMCPY_HOOK", "1")
	if !installGlobalMemcpyHook(false) {
		t.Fatal("QSIGN_MEMCPY_HOOK=1 should force enable")
	}

	t.Setenv("QSIGN_MEMCPY_HOOK", "0")
	if installGlobalMemcpyHook(true) {
		t.Fatal("QSIGN_MEMCPY_HOOK=0 should force disable")
	}
}

func TestInstallGlobalMemcpyHookConfigDefault(t *testing.T) {
	t.Setenv("QSIGN_MEMCPY_HOOK", "")
	if !installGlobalMemcpyHook(true) {
		t.Fatal("config memcpy_detection=1 should enable global memcpy hook")
	}
	if installGlobalMemcpyHook(false) {
		t.Fatal("config memcpy_detection=0 should disable global memcpy hook")
	}
}
