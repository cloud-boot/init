package oci

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// manifestServer answers every manifest request for repo r from bodies,
// keyed by tag or digest, and counts the requests it received.
func manifestServer(t *testing.T, bodies map[string][]byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, ok := bodies[strings.TrimPrefix(r.URL.Path, "/v2/r/manifests/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// TestManifestDigest_Checked pins that a manifest fetched by digest is the
// one the digest names, whatever the registry answers.
func TestManifestDigest_Checked(t *testing.T) {
	good := []byte(`{"schemaVersion":2}`)
	evil := []byte(`{"schemaVersion":2,"layers":[]}`)
	sha256Ref := digest.FromBytes(good).String()
	sha512Ref := digest.SHA512.FromBytes(good).String()

	for _, tc := range []struct {
		name, ref string
		body      []byte
		wantErr   string
	}{
		{"sha256 match", sha256Ref, good, ""},
		{"sha512 match", sha512Ref, good, ""},
		{"tag is not a digest", "v1", evil, ""},
		{"sha256 mismatch", sha256Ref, evil, "manifest digest mismatch"},
		{"sha512 mismatch", sha512Ref, evil, "manifest digest mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := manifestServer(t, map[string][]byte{tc.ref: tc.body})
			ref := newRefForServer(t, srv, "r", tc.ref)
			c := NewClient()
			for name, op := range map[string]func() error{
				"PullManifest":            func() error { _, _, err := c.PullManifest(ref); return err },
				"PullManifestForPlatform": func() error { _, _, err := c.PullManifestForPlatform(ref, "linux", "amd64"); return err },
				"DescribeManifest":        func() error { _, err := c.DescribeManifest(ref); return err },
			} {
				checkErr(t, name, op(), tc.wantErr)
			}
		})
	}
}

// TestManifestDigest_Malformed pins that a digest that cannot be checked is
// refused before anything is sent.
func TestManifestDigest_Malformed(t *testing.T) {
	for _, ref := range []string{
		"sha256:abc",
		"sha256:",
		":abc",
		"md5:d41d8cd98f00b204e9800998ecf8427e",
		"sha256:" + strings.Repeat("G", 64),
		"sha256:" + strings.Repeat("0", 64) + "/../../tags/list",
	} {
		t.Run(ref, func(t *testing.T) {
			srv, hits := manifestServer(t, nil)
			_, _, err := NewClient().PullManifest(newRefForServer(t, srv, "r", ref))
			checkErr(t, "PullManifest", err, "manifest digest ")
			if n := hits.Load(); n != 0 {
				t.Errorf("%d requests sent for a malformed digest, want 0", n)
			}
		})
	}
}

// TestIndexChild_Checked pins the index → manifest link: the child must have
// the digest the index gives, and that digest must be one.
func TestIndexChild_Checked(t *testing.T) {
	good := []byte(`{"schemaVersion":2}`)
	child := digest.FromBytes(good)
	for _, tc := range []struct {
		name    string
		entry   digest.Digest
		body    []byte
		wantErr string
	}{
		{"match", child, good, ""},
		{"wrong body", child, []byte(`{}`), "manifest digest mismatch"},
		// Without ":" it would be fetched as a tag and never checked.
		{"digest is a tag", "latest", good, "index entry digest"},
		{"empty digest", "", good, "index entry digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx, err := json.Marshal(ocispec.Index{
				MediaType: ocispec.MediaTypeImageIndex,
				Manifests: []ocispec.Descriptor{{
					Digest:   tc.entry,
					Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			srv, _ := manifestServer(t, map[string][]byte{"idx": idx, tc.entry.String(): tc.body})
			_, _, err = NewClient().PullManifestForPlatform(newRefForServer(t, srv, "r", "idx"), "linux", "amd64")
			checkErr(t, "PullManifestForPlatform", err, tc.wantErr)
		})
	}
}

// TestManifest_TruncatedBody pins that a body cut short is an error even
// when what arrived is valid JSON.
func TestManifest_TruncatedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	_, err := NewClient().DescribeManifest(newRefForServer(t, srv, "r", "v1"))
	checkErr(t, "DescribeManifest", err, "unexpected EOF")
}

// checkErr wants no error when want is empty, else one containing want.
func checkErr(t *testing.T, op string, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("%s: %v", op, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: err = %v, want one containing %q", op, err, want)
	}
}
