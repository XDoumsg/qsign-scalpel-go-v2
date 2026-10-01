package profile

import (
	"strconv"
	"strings"
	"testing"
)

func TestFixedModelReturnsIndependentValues(t *testing.T) {
	p := AndroidProperties()
	p["ro.build.version.sdk"] = "999"
	cpu := CPUInfo()
	cpu[0] = '!'
	u := Uname()
	u[4] = "host"
	if AndroidProperties()["ro.build.version.sdk"] != strconv.Itoa(int(BuildSDKInt)) || CPUInfo()[0] == '!' || Uname()[4] != "aarch64" {
		t.Fatal("caller mutated shared model")
	}
}

func TestFixedModelArchitecture(t *testing.T) {
	if Uname()[4] != "aarch64" || !strings.HasPrefix(AndroidProperties()["ro.product.cpu.abilist"], "arm64-v8a") {
		t.Fatal("architecture mismatch")
	}
	if strings.Count(string(CPUInfo()), "CPU architecture: 8") != 8 || strings.Count(string(CPUInfo()), "processor\t:") != 8 {
		t.Fatal("CPU topology mismatch")
	}
}
