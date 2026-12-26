//go:build linux

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/cloud-boot/init/pkg/oci"
)

// planRegistry serves each repo's HCL as a one-layer plan artifact and
// returns the registry's host:port.
func planRegistry(t *testing.T, plans func(host string) map[string]string) string {
	t.Helper()
	files := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	for repo, hcl := range plans(host) {
		d := digest.FromString(hcl)
		m, err := json.Marshal(ocispec.Manifest{
			MediaType: ocispec.MediaTypeImageManifest,
			Layers:    []ocispec.Descriptor{{MediaType: oci.MediaTypePlan, Digest: d, Size: int64(len(hcl))}},
		})
		if err != nil {
			t.Fatal(err)
		}
		files["/v2/"+repo+"/manifests/v1"] = m
		files["/v2/"+repo+"/blobs/"+d.String()] = []byte(hcl)
	}
	return host
}

func setEmbeddedPlan(t *testing.T, path string) {
	t.Helper()
	old := embeddedPlanPath
	embeddedPlanPath = path
	t.Cleanup(func() { embeddedPlanPath = old })
}

// TestResolveTarget_PlanRef pins that PlanRef names the plan the target
// was picked from, for every way init can find one.
func TestResolveTarget_PlanRef(t *testing.T) {
	const leaf = `target "leaf" { index = "reg.example/img:v1" }`
	host := planRegistry(t, func(host string) map[string]string {
		return map[string]string{
			"direct": leaf,
			"outer":  `target "jump" { subplan = "` + host + `/middle:v1" }`,
			"middle": `target "jump" { subplan = "` + host + `/direct:v1" }`,
		}
	})
	dir := t.TempDir()
	absent := filepath.Join(dir, "absent.hcl")
	embedded := filepath.Join(dir, "plan.hcl")
	if err := os.WriteFile(embedded, []byte(leaf), 0o600); err != nil {
		t.Fatal(err)
	}
	embeddedJump := filepath.Join(dir, "jump.hcl")
	if err := os.WriteFile(embeddedJump, []byte(`target "jump" { subplan = "`+host+`/direct:v1" }`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, embedded string
		cmd            map[string]string
		target, ref    string
	}{
		{"direct", absent, map[string]string{"cloudboot.plan": host + "/direct:v1"}, "leaf", host + "/direct:v1"},
		{"two subplan jumps", absent, map[string]string{"cloudboot.plan": host + "/outer:v1"}, "leaf", host + "/direct:v1"},
		{"embedded", embedded, map[string]string{}, "leaf", embedded},
		{"embedded then subplan", embeddedJump, map[string]string{}, "leaf", host + "/direct:v1"},
		{"legacy image", absent, map[string]string{"cloudboot.image": "reg.example/img:v1"}, "legacy-image", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setEmbeddedPlan(t, tc.embedded)
			got, _, err := resolveTarget(oci.NewClient(), tc.cmd, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got.Name != tc.target || got.PlanRef != tc.ref {
				t.Errorf("target %q plan_ref %q, want %q %q", got.Name, got.PlanRef, tc.target, tc.ref)
			}
		})
	}
}
