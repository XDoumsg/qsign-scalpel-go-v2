package profile

import (
	guestprofile "github.com/sisi0318/gonidbg/profile"
	"reflect"
	"strconv"
	"testing"
)

func TestSharedGuestProfileConsumers(t *testing.T) {
	if !reflect.DeepEqual(AndroidProperties(), guestprofile.AndroidProperties()) {
		t.Fatal("properties diverged")
	}
	if string(RuntimeCPUInfo()) != string(guestprofile.CPUInfo()) {
		t.Fatal("cpuinfo diverged")
	}
	// These constants are consumed by Java SDK_INT, targetSdkVersion and UID handlers.
	if BuildSDKInt != guestprofile.BuildSDKInt || ApplicationTargetSDKVersion != guestprofile.ApplicationTargetSDKVersion {
		t.Fatal("Java SDK source diverged")
	}
	// Java SDK_INT is published through android/os/Build$VERSION, not through the
	// system property table; the property must stay absent.
	if _, ok := LookupAndroidProperty("ro.build.version.sdk"); ok {
		t.Fatal("ro.build.version.sdk must not be published as a system property")
	}
	if AndroidProperty("ro.build.version.release") != ReportAndroidOS {
		t.Fatal("Java/property version mismatch")
	}
	if RuntimeUID(0, 0) != guestprofile.PackageUID || DefaultRuntimeControls().UID != guestprofile.PackageUID || DefaultDTCProfile().UID != strconv.Itoa(int(guestprofile.PackageUID)) {
		t.Fatal("default identity mismatch")
	}
}
