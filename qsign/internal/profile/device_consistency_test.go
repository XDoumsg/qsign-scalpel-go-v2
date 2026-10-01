package profile

import (
	"strconv"
	"strings"
	"testing"
)

func TestDefaultProcessIdentityConsistency(t *testing.T) {
	controls := DefaultRuntimeControls()
	status := string(RuntimeProcStatus(0))
	for key, want := range map[string]string{
		"Pid":  strconv.Itoa(controls.PID),
		"Tgid": strconv.Itoa(controls.PID),
		"PPid": strconv.Itoa(controls.PPID),
		"Uid":  strings.TrimSpace(strings.Repeat(strconv.Itoa(int(controls.UID))+"\t", 4)),
		"Gid":  strings.TrimSpace(strings.Repeat(strconv.Itoa(int(controls.UID))+"\t", 4)),
	} {
		if !strings.Contains(status, key+":\t"+want+"\n") {
			t.Errorf("status lacks %s=%q", key, want)
		}
	}
	if DefaultDTCProfile().UID != strconv.Itoa(int(controls.UID)) {
		t.Fatal("DTC UID differs from default process UID")
	}
}

func TestRuntimeIdentityControlsRejectOverflow(t *testing.T) {
	for _, raw := range []string{"2147483648", "4294967297", "9223372036854775807", "-1", "0", "invalid"} {
		t.Run(raw, func(t *testing.T) {
			controls := RuntimeControlsFromEnv(func(key string) string {
				if key == EnvUID || key == EnvPID || key == EnvPPID {
					return raw
				}
				return ""
			})
			if controls != DefaultRuntimeControls() {
				t.Fatalf("invalid identity %q accepted: %+v", raw, controls)
			}
		})
	}
	if got := int32Control("2147483647"); got != 2147483647 {
		t.Fatalf("valid boundary = %d", got)
	}
}

func TestCPUFrequencyPolicyIncludesItsCPU(t *testing.T) {
	for cpu := 0; cpu < 8; cpu++ {
		for _, entry := range []string{"related_cpus", "affected_cpus"} {
			path := "/sys/devices/system/cpu/cpu" + strconv.Itoa(cpu) + "/cpufreq/" + entry
			data, ok := RuntimeCPUFreq(path)
			if !ok {
				t.Fatalf("missing %s", path)
			}
			found := false
			for _, member := range strings.Fields(string(data)) {
				if member == strconv.Itoa(cpu) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s excludes its own CPU: %q", path, data)
			}
		}
	}
	for _, path := range []string{
		"/sys/devices/system/cpu/cpu8/online",
		"/sys/devices/system/cpu/cpu99/cpufreq/scaling_cur_freq",
		"/sys/devices/system/cpu/cpux/cpufreq/related_cpus",
	} {
		if data, ok := RuntimeCPUFreq(path); ok || data != nil {
			t.Errorf("nonexistent CPU %s returned %q", path, data)
		}
	}
}
