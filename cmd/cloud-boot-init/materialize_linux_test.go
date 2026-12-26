//go:build linux

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/cloud-boot/init/internal/plan"
	"github.com/cloud-boot/init/pkg/oci"
)

type testLayer struct{ mediaType, title, data string }

// layerRegistry serves one artifact made of layers and returns its ref.
func layerRegistry(t *testing.T, layers []testLayer) string {
	t.Helper()
	files := map[string][]byte{}
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	for _, l := range layers {
		d := digest.FromString(l.data)
		m.Layers = append(m.Layers, ocispec.Descriptor{
			MediaType: l.mediaType, Digest: d, Size: int64(len(l.data)),
			Annotations: map[string]string{ocispec.AnnotationTitle: l.title},
		})
		files["/v2/img/blobs/"+d.String()] = []byte(l.data)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	files["/v2/img/manifests/v1"] = b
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
	return strings.TrimPrefix(srv.URL, "http://") + "/img:v1"
}

// TestMaterialize_Initrd pins what the initrd is made of, that only the files
// kexec needs are left on the tmpfs, and that adding the boot facts to the
// initrd never changes the kernel.
func TestMaterialize_Initrd(t *testing.T) {
	const gap = "\x00\x00\x00\x00" // concat puts zeros between two archives
	kernel := testLayer{oci.MediaTypeKernel, "k", "KERN"}
	initrd := testLayer{oci.MediaTypeInitrd, "i", "INIT"}
	modules := testLayer{oci.MediaTypeModules, "m", "MODS"}
	apkovl := testLayer{oci.MediaTypeApkovl, "o", "OVER"}
	// The same blob under the same title is downloaded to one file.
	both := []testLayer{{oci.MediaTypeKernel, "b", "BOTH"}, {oci.MediaTypeInitrd, "b", "BOTH"}}

	for _, tc := range []struct {
		name       string
		layers     []testLayer
		wantKernel string
		wantInitrd string   // what the initrd starts with, "" for no initrd
		wantFiles  []string // layer titles, and initrd.joined
	}{
		{"kernel only", []testLayer{kernel}, "KERN", "", []string{"k"}},
		{"initrd alone", []testLayer{kernel, initrd}, "KERN", "INIT", []string{"i", "k"}},
		{"with modules", []testLayer{kernel, initrd, modules}, "KERN", "INIT" + gap + "MODS", []string{"initrd.joined", "k"}},
		{"with apkovl", []testLayer{kernel, initrd, apkovl}, "KERN", "INIT" + gap + "\x1f\x8b", []string{"initrd.joined", "k"}},
		{"apkovl alone", []testLayer{kernel, apkovl}, "KERN", "\x1f\x8b", []string{"apkovl.cpio.gz", "k"}},
		{"kernel is the initrd", both, "BOTH", "BOTH", []string{"b", "initrd.joined"}},
		{"kernel is the initrd, with modules", append(slices.Clone(both), modules), "BOTH", "BOTH" + gap + "MODS", []string{"b", "initrd.joined"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			old := downloadDir
			downloadDir = dir
			t.Cleanup(func() { downloadDir = old })

			target := &plan.Target{Name: "node", Index: layerRegistry(t, tc.layers)}
			k, i, _, err := materialize(oci.NewClient(), target, true, nil)
			if err != nil {
				t.Fatal(err)
			}

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var left []string
			for _, e := range entries {
				title, _, _ := strings.Cut(e.Name(), "-")
				left = append(left, title)
			}
			if !slices.Equal(left, tc.wantFiles) {
				t.Errorf("files left: %q, want %q", left, tc.wantFiles)
			}

			if tc.wantInitrd == "" {
				if i != "" {
					t.Errorf("initrd %q, want none", i)
				}
			} else {
				if b, err := os.ReadFile(i); err != nil || !strings.HasPrefix(string(b), tc.wantInitrd) {
					t.Errorf("initrd is %q (%v), want it to start with %q", b, err, tc.wantInitrd)
				}
				if _, err := injectBootFacts(target, nil, nil, map[string]string{}, dir, i); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(filepath.Join(dir, "boot-facts.cpio.gz")); !os.IsNotExist(err) {
					t.Errorf("the boot facts archive is still there after it was added (%v)", err)
				}
			}
			if b, err := os.ReadFile(k); err != nil || string(b) != tc.wantKernel {
				t.Errorf("kernel is %q (%v), want %q", b, err, tc.wantKernel)
			}
		})
	}
}
