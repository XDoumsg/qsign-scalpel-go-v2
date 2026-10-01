package profile

import (
	guestprofile "github.com/sisi0318/gonidbg/profile"
	"strings"
	"testing"
)

func TestJavaSystemValuesMatchGuestIdentity(t *testing.T) {
	p := guestprofile.AndroidProperties()
	agent := SystemValues()["http.agent"]
	for _, fragment := range []string{"Android " + p["ro.build.version.release"] + ";", p["ro.product.model"] + " Build/" + p["ro.build.id"]} {
		if !strings.Contains(agent, fragment) {
			t.Fatalf("agent %q missing %q", agent, fragment)
		}
	}
	if got := SystemValues()["os.version"]; got != guestprofile.Uname()[2] {
		t.Fatalf("Java os.version %q differs from uname", got)
	}
}
