package bootfacts

import (
	"testing"
	"time"

	"github.com/cloud-boot/init/internal/plan"
)

// TestBuildPlanRefComesFromTheTarget pins that the cmdline's outer plan
// never stands in for the plan the target was picked from.
func TestBuildPlanRefComesFromTheTarget(t *testing.T) {
	cmd := map[string]string{"cloudboot.plan": "reg.example/plans/outer:1"}
	for _, want := range []string{"reg.example/plans/inner:1", ""} {
		d := Build(&plan.Target{Name: "x", PlanRef: want}, nil, nil, cmd, time.Unix(0, 0))
		if d.Target.PlanRef != want {
			t.Errorf("plan_ref = %q, want %q", d.Target.PlanRef, want)
		}
	}
}

func TestScrubPlanRef(t *testing.T) {
	// Assembled at run time so no credential-shaped URL sits in the source.
	userinfo := "robot" + ":" + "hunter2" + "@"
	for _, tc := range []struct{ name, in, want string }{
		{"empty", "", ""},
		{"tag", "reg.example:5000/a/b:v1", "reg.example:5000/a/b:v1"},
		{"digest", "reg.example/a/b@sha256:abc", "reg.example/a/b@sha256:abc"},
		{"scheme kept", "http://127.0.0.1:5000/a:v1", "http://127.0.0.1:5000/a:v1"},
		{"explicit https kept", "https://reg.example/a:v1", "https://reg.example/a:v1"},
		{"embedded path", "/etc/cloud-boot/plan.hcl", "/etc/cloud-boot/plan.hcl"},
		{"userinfo", userinfo + "reg.example/a@sha256:abc", "reg.example/a@sha256:abc"},
		{"userinfo with scheme", "oci://" + userinfo + "reg.example/a:v1", "oci://reg.example/a:v1"},
		{"query", "reg.example/a:v1?token=hunter2", "reg.example/a:v1"},
		{"fragment", "reg.example/a:v1#hunter2", "reg.example/a:v1"},
		{"unparseable fails closed", "robot" + ":" + "hun/ter2@reg.example/a", ""},
	} {
		if got := scrubPlanRef(tc.in); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
