package oci

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// withSingleEndpoint pins resolveEndpoints to a single host for the duration
// of the test, undoing any earlier override on cleanup.
func withSingleEndpoint(t *testing.T, host string) {
	t.Helper()
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) { return []Endpoint{{Host: host}}, nil }
	t.Cleanup(func() { resolveEndpoints = prev })
}

func newRefForServer(t *testing.T, srv *httptest.Server, repo, ref string) *Ref {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	withSingleEndpoint(t, u.Host)
	return &Ref{Scheme: u.Scheme, Host: u.Host, Repo: repo, Reference: ref}
}

func TestParseRef(t *testing.T) {
	cases := []struct {
		in, scheme, host, repo, ref string
	}{
		{"registry.example.com/repo:tag", "https", "registry.example.com", "repo", "tag"},
		{"https://registry.example.com/repo:tag", "https", "registry.example.com", "repo", "tag"},
		{"http://registry.example.com/repo:tag", "http", "registry.example.com", "repo", "tag"},
		{"127.0.0.1:5000/r:t", "http", "127.0.0.1:5000", "r", "t"},
		{"localhost:5000/r:t", "http", "localhost:5000", "r", "t"},
		{"127.0.0.1/r:t", "http", "127.0.0.1", "r", "t"},
		{"localhost/r:t", "http", "localhost", "r", "t"},
		// Remote names that only start like a local one stay on https.
		{"localhost.example.net/r:t", "https", "localhost.example.net", "r", "t"},
		{"localhost.example.net:5000/r:t", "https", "localhost.example.net:5000", "r", "t"},
		{"localhosts/r:t", "https", "localhosts", "r", "t"},
		{"127.0.0.1.example.net/r:t", "https", "127.0.0.1.example.net", "r", "t"},
		{"127.0.0.10:5000/r:t", "https", "127.0.0.10:5000", "r", "t"},
		{"localhost:x@example.net/r:t", "https", "localhost:x@example.net", "r", "t"},
		{"r.example.com/p/r@" + testDigest, "https", "r.example.com", "p/r", testDigest},
		{"r.example.com/r", "https", "r.example.com", "r", "latest"},
		// Only the scheme and the host are put in lower case.
		{"HTTPS://Registry.Example.COM:5000/Repo:Tag", "https", "registry.example.com:5000", "Repo", "Tag"},
		{"Http://registry.example.com/repo:tag", "http", "registry.example.com", "repo", "tag"},
		{"LocalHost:5000/r:t", "http", "localhost:5000", "r", "t"},
		{"_HTTPS._TCP.Example.com/r:t", "https", "_https._tcp.example.com", "r", "t"},
		{"User:Pa%Ss@Registry.Example.com/r:t", "https", "User:Pa%Ss@registry.example.com", "r", "t"},
		{"[FE80::1%25Eth0]:5000/r:t", "https", "[fe80::1%25Eth0]:5000", "r", "t"},
	}
	for _, c := range cases {
		r, err := ParseRef(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if r.Scheme != c.scheme || r.Host != c.host || r.Repo != c.repo || r.Reference != c.ref {
			t.Errorf("%s -> %+v want {%s,%s,%s,%s}", c.in, r, c.scheme, c.host, c.repo, c.ref)
		}
	}
}

// testDigest is that of the empty blob.
const testDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestParseRef_NoDigestAfterAt(t *testing.T) {
	for _, in := range []string{"r.example.com/r@", "r.example.com/r@v1", "r.example.com/r@sha256:abc", "r.example.com/r@x@" + testDigest} {
		_, err := ParseRef(in)
		wantErr(t, err, `no digest after "@"`)
	}
}

func TestParseRef_MissingRepo(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("panicked instead of returning an error: %v", p)
		}
	}()
	for _, in := range []string{"", "noslash", "https://noslash"} {
		if r, err := ParseRef(in); err == nil {
			t.Errorf("%q -> %+v, want an error", in, r)
		}
	}
}

// TestParseRef_LeadingSlash pins that a path-shaped ref never becomes a
// fetchable one: the localhost rule would otherwise replace the bogus
// "/x" scheme with http.
func TestParseRef_LeadingSlash(t *testing.T) {
	for _, in := range []string{
		"/x://127.0.0.1:5000/r:t?k=v",
		"/x://localhost:5000/r:t",
		"/x://r.example.com/r:t",
		"/etc/cloud-boot/plan.hcl",
		"//r.example.com/r:t",
	} {
		if r, err := ParseRef(in); err == nil {
			t.Errorf("%s -> %+v, want an error", in, r)
		}
	}
}

func TestParseRef_LocalhostAlwaysHttp(t *testing.T) {
	// Documented quirk: refs targeting localhost / 127.0.0.1 default to plain
	// HTTP even when the user typed `https://`. Operators who really want
	// HTTPS to localhost can use a different host (e.g. host.docker.internal).
	r, err := ParseRef("https://localhost:5000/r:t")
	if err != nil {
		t.Fatal(err)
	}
	if r.Scheme != "http" {
		t.Errorf("scheme = %s; expected localhost http override", r.Scheme)
	}
}

// TestInvalidURLIsAnError pins that a reference which parses but does not
// form a valid URL is refused by every operation. Each used to discard the
// http.NewRequest error and panic on the nil request.
func TestInvalidURLIsAnError(t *testing.T) {
	ref, err := ParseRef("127.0.0.1:1/bad%zz:t")
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient()
	ops := map[string]func() error{
		"PullManifest": func() error { _, _, err := c.PullManifest(ref); return err },
		"PullBlob":     func() error { _, err := c.PullBlob(ref, "sha256:0", io.Discard); return err },
		"PushBlob":     func() error { _, err := c.PushBlob(ref, []byte("x")); return err },
		"PushManifest": func() error { _, err := c.PushManifest(ref, &ocispec.Manifest{}); return err },
		"headBlob":     func() error { _, err := c.headBlob(ref, "sha256:0"); return err },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("panicked instead of returning an error: %v", p)
				}
			}()
			// The cause, not just any error: a dial failure on the
			// closed port would otherwise pass for the refusal.
			if err := op(); err == nil || !strings.Contains(err.Error(), "invalid URL escape") {
				t.Errorf("err = %v, want an invalid URL escape", err)
			}
		})
	}
}

func TestBase(t *testing.T) {
	r := &Ref{Scheme: "http", Host: "h:1", Repo: "r"}
	if got := r.base(); got != "http://h:1/v2/r" {
		t.Errorf("base = %s", got)
	}
}

func TestSplitChallenge(t *testing.T) {
	in := `realm="https://auth/token",service="reg",scope="repository:r:pull"`
	got := splitChallenge(in)
	if len(got) != 3 {
		t.Fatalf("len = %d", len(got))
	}
	if got[2] != `scope="repository:r:pull"` {
		t.Errorf("got[2] = %q", got[2])
	}
}

func TestSplitChallenge_TrailingComma(t *testing.T) {
	if got := splitChallenge(`a="b",c="d"`); len(got) != 2 {
		t.Errorf("got %v", got)
	}
}

func TestSplitChallenge_Empty(t *testing.T) {
	if got := splitChallenge(""); len(got) != 0 {
		t.Errorf("expected zero parts, got %v", got)
	}
}

func TestShouldRetryStatus(t *testing.T) {
	for _, s := range []int{200, 201, 401, 404} {
		if shouldRetryStatus(s) {
			t.Errorf("%d should not retry", s)
		}
	}
	for _, s := range []int{408, 429, 500, 502, 503, 504} {
		if !shouldRetryStatus(s) {
			t.Errorf("%d should retry", s)
		}
	}
}

func TestIsRetriableNetErr(t *testing.T) {
	if isRetriableNetErr(nil) {
		t.Error("nil err should not be retriable")
	}
	if !isRetriableNetErr(fmt.Errorf("boom")) {
		t.Error("non-nil err should be retriable")
	}
}

func TestIsIndex(t *testing.T) {
	if !isIndex(nil, ocispec.MediaTypeImageIndex) {
		t.Error("by content-type should detect")
	}
	if !isIndex([]byte(`{"manifests":[{}]}`), "") {
		t.Error("by manifests presence should detect")
	}
	if isIndex([]byte(`{"mediaType":"x"}`), "") {
		t.Error("simple manifest should not be reported as index")
	}
	if isIndex([]byte("not json"), "") {
		t.Error("invalid json should not be reported as index")
	}
}

// fixture serves a minimal repo with config blob, layer blob, and manifest.
type fixture struct {
	server     *httptest.Server
	manifest   []byte
	mDigest    digest.Digest
	layer      []byte
	lDigest    digest.Digest
	indexRaw   []byte
	indexDig   digest.Digest
	want401For map[string]bool // url path → require Bearer
}

func newFixture(t *testing.T, want401 bool) *fixture {
	t.Helper()
	f := &fixture{want401For: map[string]bool{}}

	f.layer = []byte("hello-layer")
	f.lDigest = digest.FromBytes(f.layer)
	cfg := []byte(`{}`)
	cDigest := digest.FromBytes(cfg)
	manifest := ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest,
		Config:    ocispec.Descriptor{MediaType: "application/json", Digest: cDigest, Size: int64(len(cfg))},
		Layers: []ocispec.Descriptor{
			{MediaType: MediaTypeKernel, Digest: f.lDigest, Size: int64(len(f.layer))},
		},
	}
	manifest.SchemaVersion = 2
	f.manifest, _ = json.Marshal(manifest)
	f.mDigest = digest.FromBytes(f.manifest)

	// Build a multi-arch index that points at the manifest digest twice
	// (linux/amd64 and linux/arm64) plus an entry with no platform.
	idx := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex,
		Manifests: []ocispec.Descriptor{
			{MediaType: ocispec.MediaTypeImageManifest, Digest: f.mDigest, Size: int64(len(f.manifest)),
				Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"}},
			{MediaType: ocispec.MediaTypeImageManifest, Digest: f.mDigest, Size: int64(len(f.manifest)),
				Platform: &ocispec.Platform{OS: "linux", Architecture: "arm64"}},
			{MediaType: ocispec.MediaTypeImageManifest, Digest: f.mDigest, Size: int64(len(f.manifest))},
		},
	}
	idx.SchemaVersion = 2
	f.indexRaw, _ = json.Marshal(idx)
	f.indexDig = digest.FromBytes(f.indexRaw)

	var authIssued atomic.Bool // requests may come in parallel

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Bearer-required path.
		if want401 && !authIssued.Load() && r.URL.Path != "/token" {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+f.server.URL+`/token",service="reg",scope="repository:r:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/token":
			authIssued.Store(true)
			w.WriteHeader(200)
			fmt.Fprint(w, `{"token":"tok"}`)
			return
		case strings.HasPrefix(r.URL.Path, "/v2/r/manifests/"):
			ref := strings.TrimPrefix(r.URL.Path, "/v2/r/manifests/")
			switch r.Method {
			case "GET":
				switch ref {
				case "tag", f.mDigest.String():
					w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
					w.Write(f.manifest)
				case "idx":
					w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
					w.Write(f.indexRaw)
				case "missarch":
					// Index missing the runtime arch.
					empty := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex,
						Manifests: []ocispec.Descriptor{{
							MediaType: ocispec.MediaTypeImageManifest, Digest: f.mDigest,
							Platform: &ocispec.Platform{OS: "darwin", Architecture: "ppc64"},
						}}}
					empty.SchemaVersion = 2
					b, _ := json.Marshal(empty)
					w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
					w.Write(b)
				case "badjson":
					w.Write([]byte("{not json"))
				case "indexbadinner":
					inner := []byte("not json either")
					innerDig := digest.FromBytes(inner)
					idx2 := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex,
						Manifests: []ocispec.Descriptor{{
							MediaType: ocispec.MediaTypeImageManifest, Digest: innerDig,
							Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"},
						}}}
					idx2.SchemaVersion = 2
					b, _ := json.Marshal(idx2)
					w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
					w.Write(b)
				default:
					http.NotFound(w, r)
				}
			case "PUT":
				// Echo Created for push tests.
				w.WriteHeader(201)
			case "HEAD":
				w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
				w.WriteHeader(200)
			}
		case strings.HasPrefix(r.URL.Path, "/v2/r/blobs/uploads/"):
			// Initial POST → return Location.
			loc := f.server.URL + "/upload/abc"
			w.Header().Set("Location", loc)
			w.WriteHeader(202)
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			// PUT completes the upload.
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(201)
		case strings.HasPrefix(r.URL.Path, "/v2/r/blobs/"):
			d := strings.TrimPrefix(r.URL.Path, "/v2/r/blobs/")
			switch r.Method {
			case "HEAD":
				if d == f.lDigest.String() {
					w.WriteHeader(200)
				} else {
					w.WriteHeader(404)
				}
			case "GET":
				if d == f.lDigest.String() {
					w.Write(f.layer)
					return
				}
				if d == "sha256:dead" {
					w.Write([]byte("wrong"))
					return
				}
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func TestPullManifest_OK(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	m, raw, err := c.PullManifest(ref)
	if err != nil {
		t.Fatal(err)
	}
	if m.Config.Digest == "" || len(raw) == 0 {
		t.Errorf("manifest empty: %+v", m)
	}
}

func TestPullManifest_BadJSON(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "badjson")
	if _, _, err := c.PullManifest(ref); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestPullManifest_NonOKStatus(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "nope")
	if _, _, err := c.PullManifest(ref); err == nil {
		t.Fatal("expected non-OK error")
	}
}

func TestPullManifestForPlatform_Flat(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	m, _, err := c.PullManifestForPlatform(ref, "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if m.MediaType != ocispec.MediaTypeImageManifest {
		t.Errorf("mediaType = %s", m.MediaType)
	}
}

func TestPullManifestForPlatform_Index(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "idx")
	m, _, err := c.PullManifestForPlatform(ref, "linux", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if m.MediaType != ocispec.MediaTypeImageManifest {
		t.Errorf("mediaType = %s", m.MediaType)
	}
}

func TestPullManifestForPlatform_IndexMiss(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "missarch")
	if _, _, err := c.PullManifestForPlatform(ref, "linux", "amd64"); err == nil {
		t.Fatal("expected no-arch-in-index error")
	}
}

func TestPullManifestForPlatform_BadInner(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "indexbadinner")
	if _, _, err := c.PullManifestForPlatform(ref, "linux", "amd64"); err == nil {
		t.Fatal("expected inner-fetch error")
	}
}

func TestPullManifestForPlatform_BadIndexJSON(t *testing.T) {
	// Hand-roll a response that says content-type is index but body is junk.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
		w.Write([]byte("{not json"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "x"}
	if _, _, err := NewClient().PullManifestForPlatform(ref, "linux", "amd64"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestPullManifestForPlatform_BadManifestJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Write([]byte("{not json"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "x"}
	if _, _, err := NewClient().PullManifestForPlatform(ref, "linux", "amd64"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestDescribeManifest(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	d, err := c.DescribeManifest(ref)
	if err != nil {
		t.Fatal(err)
	}
	if d.Digest != f.mDigest {
		t.Errorf("digest = %s", d.Digest)
	}
}

func TestDescribeManifest_NoContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Don't set Content-Type; client must peek inside.
		w.Header().Set("Content-Type", "")
		m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
		m.SchemaVersion = 2
		body, _ := json.Marshal(m)
		w.Write(body)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "x"}
	d, err := NewClient().DescribeManifest(ref)
	if err != nil {
		t.Fatal(err)
	}
	if d.MediaType == "" {
		t.Error("expected DescribeManifest to fill mediaType")
	}
}

func TestDescribeManifest_NoMediaTypeAtAll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Force empty Content-Type AND empty mediaType in body so the inner
		// fallback to MediaTypeImageManifest fires.
		w.Header()["Content-Type"] = nil
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "x"}
	d, err := NewClient().DescribeManifest(ref)
	if err != nil {
		t.Fatal(err)
	}
	if d.MediaType != ocispec.MediaTypeImageManifest {
		t.Errorf("default mediaType = %s", d.MediaType)
	}
}

func TestDescribeManifest_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "x"}
	if _, err := NewClient().DescribeManifest(ref); err == nil {
		t.Fatal("expected error")
	}
}

func TestPullBlob(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	var buf bytes.Buffer
	n, err := c.PullBlob(ref, f.lDigest, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(f.layer)) || !bytes.Equal(buf.Bytes(), f.layer) {
		t.Errorf("blob mismatch: %d bytes, %q", n, buf.String())
	}
}

func TestPullBlob_DigestMismatch(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	if _, err := c.PullBlob(ref, digest.Digest("sha256:dead"), &bytes.Buffer{}); err == nil {
		t.Fatal("expected digest mismatch")
	}
}

func TestPullBlob_NotFound(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	if _, err := c.PullBlob(ref, digest.Digest("sha256:0000"), &bytes.Buffer{}); err == nil {
		t.Fatal("expected 404")
	}
}

// failingWriter always errors on Write — used to exercise PullBlob's
// io.Copy error branch.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("boom") }

func TestPullBlob_WriterError(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	if _, err := c.PullBlob(ref, f.lDigest, failingWriter{}); err == nil {
		t.Fatal("expected copy error")
	}
}

func TestPushBlob_Monolithic(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	data := []byte("payload")
	d, err := c.PushBlob(ref, data)
	if err != nil {
		t.Fatal(err)
	}
	if d != digest.FromBytes(data) {
		t.Errorf("digest mismatch: %s", d)
	}
}

func TestPushBlob_HeadExists(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	// f.layer is exactly the bytes the HEAD check at /v2/r/blobs/<lDigest>
	// reports as already-present (200), so PushBlob should return early.
	if _, err := c.PushBlob(ref, f.layer); err != nil {
		t.Fatal(err)
	}
}

func TestPushManifest(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	m := &ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	if _, err := c.PushManifest(ref, m); err != nil {
		t.Fatal(err)
	}
}

func TestPushIndex(t *testing.T) {
	f := newFixture(t, false)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	idx := &ocispec.Index{MediaType: ocispec.MediaTypeImageIndex}
	idx.SchemaVersion = 2
	if _, err := c.PushIndex(ref, idx); err != nil {
		t.Fatal(err)
	}
}

func TestPutManifest_StatusFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest) // not 201
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	m := &ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	if _, err := NewClient().PushManifest(ref, m); err == nil {
		t.Fatal("expected non-201")
	}
}

func TestPushBlob_UploadInitFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/r/blobs/") && r.Method == "HEAD" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("x")); err == nil {
		t.Fatal("expected init-upload error")
	}
}

func TestPushBlob_NoLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(202) // accepted but no Location
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("x")); err == nil {
		t.Fatal("expected missing-location error")
	}
}

func TestPushBlob_RelativeLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.WriteHeader(404)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v2/r/blobs/uploads/") {
			w.Header().Set("Location", "/up/abc?x=1") // relative
			w.WriteHeader(202)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/up/") {
			w.WriteHeader(201)
			return
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("x")); err != nil {
		t.Fatal(err)
	}
}

func TestPushBlob_InvalidLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Location", "::not-a-url")
		w.WriteHeader(202)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("x")); err == nil {
		t.Fatal("expected url.Parse error")
	}
}

func TestPushBlob_PutFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.WriteHeader(404)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v2/r/blobs/uploads/") {
			w.Header().Set("Location", "/up/abc")
			w.WriteHeader(202)
			return
		}
		w.WriteHeader(400) // PUT fails
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("x")); err == nil {
		t.Fatal("expected PUT error")
	}
}

// Test 401 → Bearer flow.
func TestDo_BearerAuthFlow(t *testing.T) {
	f := newFixture(t, true)
	c := NewClient()
	ref := newRefForServer(t, f.server, "r", "tag")
	if _, _, err := c.PullManifest(ref); err != nil {
		t.Fatal(err)
	}
}

func TestDo_401NoChallenge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, _, err := NewClient().PullManifest(ref); err == nil {
		t.Fatal("expected no-challenge error")
	}
}

func TestDo_BasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "alice" || p != "s3kret" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Write([]byte(`{"mediaType":"` + ocispec.MediaTypeImageManifest + `"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	c := NewClient()
	c.Username, c.Password = "alice", "s3kret"
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, _, err := c.PullManifest(ref); err != nil {
		t.Fatal(err)
	}
}

// TestDo_AllowCredentials checks what a registry receives when AllowCredentials
// accepts or refuses it, for the credentials sent as they are.
func TestDo_AllowCredentials(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Write([]byte(`{"mediaType":"` + ocispec.MediaTypeImageManifest + `"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	for _, tc := range []struct {
		name               string
		user, pass, bearer string
		allow              bool
		want               string
	}{
		{"basic, allowed", "alice", "s3kret", "", true, "Basic YWxpY2U6czNrcmV0"},
		{"basic, refused", "alice", "s3kret", "", false, ""},
		{"user alone, refused", "alice", "", "", false, ""},
		{"password alone, refused", "", "s3kret", "", false, ""},
		{"bearer, allowed", "", "", "tok", true, "Bearer tok"},
		{"bearer, refused", "", "", "tok", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got = "no request"
			c := NewClient()
			c.Username, c.Password, c.BearerToken = tc.user, tc.pass, tc.bearer
			var asked *Ref
			c.AllowCredentials = func(r *Ref) bool { asked = r; return tc.allow }
			if _, _, err := c.PullManifest(ref); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("Authorization = %q, want %q", got, tc.want)
			}
			if asked == nil || asked.Host != ref.Host || asked.Scheme != ref.Scheme {
				t.Errorf("asked about %v, want %v", asked, ref)
			}
			if c.Username != tc.user || c.Password != tc.pass || c.BearerToken != tc.bearer {
				t.Error("the client lost its credentials")
			}
		})
	}
}

// TestDo_AllowCredentials_TokenServer checks the token flow: a refused registry
// gets a token asked for without credentials, and neither that token nor one
// got with credentials is used in the other's place.
func TestDo_AllowCredentials_TokenServer(t *testing.T) {
	var tokenRequests []string
	var last string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			user, _, _ := r.BasicAuth()
			tokenRequests = append(tokenRequests, user)
			w.Write([]byte(`{"token":"for-` + user + `"}`))
			return
		}
		last = r.Header.Get("Authorization")
		if !strings.HasPrefix(last, "Bearer ") {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="s"`)
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Write([]byte(`{"mediaType":"` + ocispec.MediaTypeImageManifest + `"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	c := NewClient()
	c.Username, c.Password = "alice", "s3kret"
	var allow bool
	c.AllowCredentials = func(*Ref) bool { return allow }
	for i, step := range []struct {
		allow bool
		want  string
	}{
		{true, "Bearer for-alice"},
		{false, "Bearer for-"},
		{false, "Bearer for-"},
		{true, "Bearer for-alice"},
	} {
		allow = step.allow
		if _, _, err := c.PullManifest(ref); err != nil {
			t.Fatal(err)
		}
		if last != step.want {
			t.Errorf("step %d: Authorization = %q, want %q", i, last, step.want)
		}
	}
	// One request per kind of token: the later steps use the cached ones.
	if got, want := strings.Join(tokenRequests, ","), "alice,"; got != want {
		t.Errorf("token requests by %q, want %q", got, want)
	}
}

// TestDo_AllowRedirect redirects from one port of 127.0.0.1 to another:
// net/http keeps the Authorization header there, as the host name is the same.
func TestDo_AllowRedirect(t *testing.T) {
	const basic = "Basic YWxpY2U6czNrcmV0"
	for _, tc := range []struct {
		name           string
		bearer         string
		login          bool // the server redirected to answers 401
		samePort       bool // the redirect stays on the registry
		configured     bool // AllowRedirect is set
		allowOther     bool // and accepts the other port
		noCredentials  bool
		want           string // Authorization received after the redirect
		wantErr        string
		wantTokenUsers string
	}{
		{name: "other port, refused", configured: true},
		{name: "other port, bearer refused", bearer: "tok", configured: true},
		{name: "other port, allowed", configured: true, allowOther: true, want: basic},
		{name: "other port, not configured"},
		{name: "other port, bearer, not configured", bearer: "tok"},
		{name: "same port", samePort: true, configured: true, want: basic},
		{name: "same port, not configured", samePort: true, want: basic},
		{name: "login on the other port, refused", login: true, configured: true, wantErr: "asks for a login"},
		{name: "login on the other port, not configured", login: true, wantErr: "asks for a login"},
		{name: "login on the other port, allowed", login: true, configured: true, allowOther: true, want: "Bearer t", wantTokenUsers: "alice,"},
		{name: "login on the other port, no credentials", login: true, configured: true, noCredentials: true, want: "Bearer t", wantTokenUsers: ","},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, tokenUsers := "no request", ""
			var other *httptest.Server
			serve := func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					user, _, _ := r.BasicAuth()
					tokenUsers += user + ","
					w.Write([]byte(`{"token":"t"}`))
					return
				}
				got = r.Header.Get("Authorization")
				if tc.login && !strings.HasPrefix(got, "Bearer ") {
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+other.URL+`/token"`)
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
				w.Write([]byte(`{"mediaType":"` + ocispec.MediaTypeImageManifest + `"}`))
			}
			other = httptest.NewServer(http.HandlerFunc(serve))
			defer other.Close()
			registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/moved":
					serve(w, r)
				case tc.samePort:
					http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
				default:
					http.Redirect(w, r, other.URL+"/moved", http.StatusTemporaryRedirect)
				}
			}))
			defer registry.Close()
			u, _ := url.Parse(registry.URL)
			withSingleEndpoint(t, u.Host)
			c := NewClient()
			c.Username, c.Password, c.BearerToken = "alice", "s3kret", tc.bearer
			if tc.noCredentials {
				c.Username, c.Password = "", ""
			}
			// It accepts everything, to show that it does not decide here.
			c.AllowCredentials = func(*Ref) bool { return true }
			if tc.configured {
				c.AllowRedirect = func(r *Ref) bool {
					return tc.allowOther && r.Scheme+"://"+r.Host == other.URL
				}
			}
			// The endpoint is not the name in the reference, as with SRV.
			_, _, err := c.PullManifest(&Ref{Scheme: "http", Host: "registry.example", Repo: "r", Reference: "tag"})
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("error = %v, want %q", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("Authorization = %q, want %q", got, tc.want)
			}
			if tokenUsers != tc.wantTokenUsers {
				t.Errorf("token requests by %q, want %q", tokenUsers, tc.wantTokenUsers)
			}
		})
	}
}

// TestDo_AllowRedirect_Subdomain: net/http repeats the Authorization header to
// a subdomain of the registry, which can be another party's server.
func TestDo_AllowRedirect_Subdomain(t *testing.T) {
	const basic = "Basic YWxpY2U6czNrcmV0"
	for _, tc := range []struct {
		name  string
		allow func(*Ref) bool
		want  string
	}{
		{"not configured", nil, ""},
		{"refused", func(*Ref) bool { return false }, ""},
		{"allowed", func(r *Ref) bool { return r.Scheme == "https" && r.Host == "cdn.registry.example" }, basic},
	} {
		withSingleEndpoint(t, "registry.example")
		c := NewClient()
		c.Username, c.Password = "alice", "s3kret"
		c.AllowRedirect = tc.allow
		received := map[string]string{}
		c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			received[r.URL.Host] = r.Header.Get("Authorization")
			resp := &http.Response{StatusCode: 200, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader("{}"))}
			resp.Header.Set("Content-Type", ocispec.MediaTypeImageManifest)
			if r.URL.Host == "registry.example" {
				resp.StatusCode = http.StatusTemporaryRedirect
				resp.Header.Set("Location", "https://cdn.registry.example/moved")
			}
			return resp, nil
		})
		if _, _, err := c.PullManifest(&Ref{Scheme: "https", Host: "registry.example", Repo: "r", Reference: "tag"}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := received["registry.example"]; got != basic {
			t.Errorf("%s: the registry received %q, want %q", tc.name, got, basic)
		}
		if got, ok := received["cdn.registry.example"]; !ok || got != tc.want {
			t.Errorf("%s: the subdomain received %q (requested: %v), want %q", tc.name, got, ok, tc.want)
		}
	}
}

// TestDo_TransportWithoutRequest uses a Transport that leaves Response.Request
// nil: a 401 must be handled as with any other, redirected or not.
func TestDo_TransportWithoutRequest(t *testing.T) {
	for _, tc := range []struct{ scheme, location, wantErr string }{
		{"http", "", "401 with no Www-Authenticate"},
		{"http", "http://registry.example:81/moved", "redirected to http://registry.example:81, which asks for a login"},
		{"https", "https://registry.example/moved", "401 with no Www-Authenticate"},
	} {
		withSingleEndpoint(t, "registry.example")
		c := NewClient()
		c.Username, c.Password = "alice", "s3kret"
		c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: 401, Header: http.Header{}, Body: http.NoBody}
			if tc.location != "" && r.URL.Path != "/moved" {
				resp.StatusCode = http.StatusTemporaryRedirect
				resp.Header.Set("Location", tc.location)
			}
			return resp, nil
		})}
		_, _, err := c.PullManifest(&Ref{Scheme: tc.scheme, Host: "registry.example", Repo: "r", Reference: "tag"})
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("location %q: error = %v, want %q", tc.location, err, tc.wantErr)
		}
	}
}

// TestPushBlob_LocationScheme checks that an upload started over https is not
// completed over http, and that the scheme is otherwise that of Location.
func TestPushBlob_LocationScheme(t *testing.T) {
	for _, tc := range []struct{ registry, location, want string }{
		{"https", "http", "https"},
		{"HTTPS", "http", "https"},
		{"https", "https", "https"},
		{"http", "http", "http"},
		{"http", "https", "https"},
	} {
		withSingleEndpoint(t, "registry.example")
		c := NewClient()
		c.Username, c.Password = "alice", "s3kret"
		got := "no PUT"
		c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: 404, Header: http.Header{}, Body: http.NoBody, Request: r}
			switch r.Method {
			case "POST":
				resp.StatusCode = 202
				resp.Header.Set("Location", tc.location+"://registry.example/upload?id=1")
			case "PUT":
				resp.StatusCode = 201
				got = r.URL.Scheme
			}
			return resp, nil
		})}
		ref, err := ParseRef(tc.registry + "://registry.example/r")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.PushBlob(ref, []byte("x")); err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("registry %s, Location %s: PUT over %s, want %s", tc.registry, tc.location, got, tc.want)
		}
	}
}

// TestFetchBearer_AllowRedirect checks the token server's own redirect.
func TestFetchBearer_AllowRedirect(t *testing.T) {
	for _, allow := range []bool{true, false} {
		user := "no request"
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, _, _ = r.BasicAuth()
			w.Write([]byte(`{"token":"t"}`))
		}))
		defer other.Close()
		realm := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
		defer realm.Close()
		c := NewClient()
		c.Username, c.Password = "alice", "s3kret"
		c.AllowRedirect = func(*Ref) bool { return allow }
		if _, err := c.fetchBearer(`Bearer realm="`+realm.URL+`"`, "http"); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]string{true: "alice", false: ""}[allow]; user != want {
			t.Errorf("allow %v: user = %q, want %q", allow, user, want)
		}
	}
}

// TestDo_AllowRedirect_DownloadHost redirects to another host name, where
// net/http has already dropped the header: AllowRedirect, which may log its
// refusals, is not asked.
func TestDo_AllowRedirect_DownloadHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "127.0.0.1:") {
			http.Redirect(w, r, "http://localhost:"+r.Host[len("127.0.0.1:"):]+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want none", got)
		}
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Write([]byte(`{"mediaType":"` + ocispec.MediaTypeImageManifest + `"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	c := NewClient()
	c.Username, c.Password = "alice", "s3kret"
	var asked []string
	c.AllowCredentials = func(r *Ref) bool { asked = append(asked, r.Host); return true }
	c.AllowRedirect = func(r *Ref) bool { t.Errorf("AllowRedirect asked about %s", r.Host); return false }
	if _, _, err := c.PullManifest(&Ref{Scheme: "http", Host: "registry.example", Repo: "r", Reference: "tag"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(asked, " "); got != "registry.example" {
		t.Errorf("AllowCredentials asked about %q, want registry.example only", got)
	}
}

func TestRoundTrip_RedirectLimit(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests > 50 {
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
	}))
	defer srv.Close()
	own := errors.New("the client's own rule")
	for _, tc := range []struct {
		rule     func(*http.Request, []*http.Request) error
		want     string
		requests int
	}{
		{nil, "stopped after 10 redirects", 10},
		{func(*http.Request, []*http.Request) error { return own }, own.Error(), 1},
	} {
		requests = 0
		c := NewClient()
		c.HTTP.CheckRedirect = tc.rule
		req, _ := http.NewRequest("GET", srv.URL, nil)
		if _, err := c.roundTrip(req); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("error = %v, want %q", err, tc.want)
		}
		if requests != tc.requests {
			t.Errorf("%d requests, want %d", requests, tc.requests)
		}
	}
}

func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://R.example/a":     "https://r.example:443",
		"https://r.example:443/b": "https://r.example:443",
		"http://r.example":        "http://r.example:80",
		"https://r.example:80":    "https://r.example:80",
		"https://[::1]:5000/":     "https://::1:5000",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := origin(u); got != want {
			t.Errorf("origin(%s) = %s, want %s", in, got, want)
		}
	}
}

// TestDo_ParallelTokens negotiates tokens from several goroutines at once, as
// the pull of an artifact's layers does. It is the race detector that fails it.
func TestDo_ParallelTokens(t *testing.T) {
	for _, allow := range []bool{true, false} {
		// A new server each time: it stops asking for a token once it gave one.
		ref := newRefForServer(t, newFixture(t, true).server, "r", "tag")
		c := NewClient()
		c.Username, c.Password = "alice", "s3kret"
		c.AllowCredentials = func(*Ref) bool { return allow }
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, err := c.PullManifest(ref); err != nil {
					t.Errorf("allow %v: %v", allow, err)
				}
			}()
		}
		wg.Wait()
	}
}

// TestApplyAuth_ZeroClient checks that a Client not made by NewClient can send
// a request.
func TestApplyAuth_ZeroClient(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("a Client without a token cache panics: %v", r)
		}
	}()
	req, _ := http.NewRequest("GET", "http://x/", nil)
	(&Client{Username: "alice"}).applyAuth(&Ref{Host: "x"}, req)
	if user, _, _ := req.BasicAuth(); user != "alice" {
		t.Errorf("user = %q, want alice", user)
	}
}

func TestApplyAuth_NoTokenNoCreds(t *testing.T) {
	c := NewClient()
	c.Username, c.Password = "", ""
	req, _ := http.NewRequest("GET", "http://x/", nil)
	c.applyAuth(&Ref{Host: "x"}, req)
	if req.Header.Get("Authorization") != "" {
		t.Error("did not expect Authorization header")
	}
}

// Token retrieval helpers.
func TestFetchBearer_UnsupportedScheme(t *testing.T) {
	c := NewClient()
	if _, err := c.fetchBearer("Digest realm=x", "http"); err == nil {
		t.Fatal("expected unsupported error")
	}
}

func TestFetchBearer_MissingRealm(t *testing.T) {
	c := NewClient()
	if _, err := c.fetchBearer(`Bearer service="x"`, "http"); err == nil {
		t.Fatal("expected missing-realm error")
	}
}

func TestFetchBearer_InvalidRealm(t *testing.T) {
	c := NewClient()
	if _, err := c.fetchBearer(`Bearer realm=::bad`, "http"); err == nil {
		t.Fatal("expected url-parse error")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestFetchBearer_EmptyPort: a realm whose port is empty names the same host
// as one without the colon, and the Host header must say so.
func TestFetchBearer_EmptyPort(t *testing.T) {
	for realm, want := range map[string]string{
		"https://auth.example:/token":     "auth.example",
		"https://auth.example:8443/token": "auth.example:8443",
		"https://[2001:db8::]:/token":     "[2001:db8::]",
		"https://[2001:db8::]/token":      "[2001:db8::]",
	} {
		var got string
		c := NewClient()
		c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			got = r.URL.Host
			return nil, io.ErrUnexpectedEOF
		})}
		if _, err := c.fetchBearer(`Bearer realm="`+realm+`"`, "http"); err == nil {
			t.Errorf("%s: no error although nothing answered", realm)
		}
		if got != want {
			t.Errorf("%s was sent to host %q, want %q", realm, got, want)
		}
	}
}

func TestFetchBearer_HTTPNonOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
	}))
	defer srv.Close()
	c := NewClient()
	if _, err := c.fetchBearer(`Bearer realm="`+srv.URL+`"`, "http"); err == nil {
		t.Fatal("expected non-200 error")
	}
}

func TestFetchBearer_AccessTokenFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"access_token":"alt"}`)
	}))
	defer srv.Close()
	c := NewClient()
	tok, err := c.fetchBearer(`Bearer realm="`+srv.URL+`"`, "http")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "alt" {
		t.Errorf("token = %q", tok)
	}
}

func TestFetchBearer_BadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not json"))
	}))
	defer srv.Close()
	c := NewClient()
	if _, err := c.fetchBearer(`Bearer realm="`+srv.URL+`"`, "http"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestFetchBearer_WithBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); !ok {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"token":"t"}`)
	}))
	defer srv.Close()
	c := NewClient()
	c.Username, c.Password = "u", "p"
	if _, err := c.fetchBearer(`Bearer realm="`+srv.URL+`"`, "http"); err != nil {
		t.Fatal(err)
	}
}

func TestFetchBearer_SkipMalformedParam(t *testing.T) {
	// `Bearer realm="x"=y,service="ok"` — first param has 3 '=' parts after split.
	// We want the parser to skip the malformed one and not crash.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"token":"t"}`)
	}))
	defer srv.Close()
	c := NewClient()
	chal := `Bearer realm="` + srv.URL + `",malformedparam,service="x"`
	if _, err := c.fetchBearer(chal, "http"); err != nil {
		t.Fatal(err)
	}
}

func TestDo_ConnectionError(t *testing.T) {
	// Two endpoints, both pointing at a closed server → all-endpoints-failed
	// path through do(). Spin up a server, get URL, close, then try.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()
	u, _ := url.Parse(closedURL)
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) {
		return []Endpoint{{Host: u.Host}, {Host: u.Host}}, nil
	}
	t.Cleanup(func() { resolveEndpoints = prev })
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, _, err := NewClient().PullManifest(ref); err == nil {
		t.Fatal("expected connection error")
	}
}

func TestDo_FifthhundredFailoverThenOK(t *testing.T) {
	// First endpoint returns 503; second returns 200.
	good := newFixture(t, false)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer bad.Close()

	gu, _ := url.Parse(good.server.URL)
	bu, _ := url.Parse(bad.URL)
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) {
		return []Endpoint{{Host: bu.Host}, {Host: gu.Host}}, nil
	}
	t.Cleanup(func() { resolveEndpoints = prev })

	ref := &Ref{Scheme: gu.Scheme, Host: gu.Host, Repo: "r", Reference: "tag"}
	if _, _, err := NewClient().PullManifest(ref); err != nil {
		t.Fatal(err)
	}
}

func TestDo_ResolveError(t *testing.T) {
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) { return nil, fmt.Errorf("nope") }
	t.Cleanup(func() { resolveEndpoints = prev })
	ref := &Ref{Scheme: "http", Host: "x", Repo: "r", Reference: "tag"}
	if _, _, err := NewClient().PullManifest(ref); err == nil {
		t.Fatal("expected resolve error")
	}
}

// failingReader returns an error after delivering some initial bytes; used to
// fail the read inside the upload path.
type failingReader struct{}

func (failingReader) Read(p []byte) (int, error) { return 0, fmt.Errorf("read boom") }

// failingGetBody constructs a Request whose GetBody returns an error,
// exercising rewriteHost's rewind-error branch and doOnce's auth-retry
// rewind-error branch without crossing the public Push/Pull API.
func failingGetBody() *http.Request {
	r, _ := http.NewRequest("GET", "http://placeholder/x", bytes.NewReader([]byte("body")))
	r.GetBody = func() (io.ReadCloser, error) { return nil, fmt.Errorf("rewind boom") }
	return r
}

func TestRewriteHost_BodyRewindError(t *testing.T) {
	req := failingGetBody()
	if err := rewriteHost(req, "newhost"); err == nil {
		t.Fatal("expected rewind error")
	}
}

func TestDoOnce_BodyRewindOn401(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tok" {
			fmt.Fprint(w, `{"token":"t"}`)
			return
		}
		w.Header().Set("Www-Authenticate", `Bearer realm="http://`+r.Host+`/tok"`)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r, _ := http.NewRequest("GET", srv.URL+"/x", bytes.NewReader([]byte("body")))
	r.GetBody = func() (io.ReadCloser, error) { return nil, fmt.Errorf("rewind boom") }

	c := NewClient()
	if _, err := c.doOnce(&Ref{Host: u.Host}, r); err == nil {
		t.Fatal("expected GetBody-rewind error")
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestHeadBlob_NetError(t *testing.T) {
	// Closed server → headBlob's c.do returns an error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()
	u, _ := url.Parse(closedURL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r"}
	if _, err := NewClient().headBlob(ref, digest.Digest("sha256:abc")); err == nil {
		t.Fatal("expected do error")
	}
}

func TestPullBlob_NetError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()
	u, _ := url.Parse(closedURL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, err := NewClient().PullBlob(ref, digest.Digest("sha256:abc"), io.Discard); err == nil {
		t.Fatal("expected do error")
	}
}

func TestPutManifest_NetError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()
	u, _ := url.Parse(closedURL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	m := &ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	if _, err := NewClient().PushManifest(ref, m); err == nil {
		t.Fatal("expected do error")
	}
}

func TestIsIndex_ByJSONMediaType(t *testing.T) {
	// content-type empty, but the JSON body declares the index mediaType.
	body := []byte(`{"mediaType":"` + ocispec.MediaTypeImageIndex + `"}`)
	if !isIndex(body, "") {
		t.Error("by JSON mediaType should detect")
	}
	body2 := []byte(`{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json"}`)
	if !isIndex(body2, "") {
		t.Error("docker manifest list (in JSON) should be detected")
	}
}

func TestIsIndex_DockerListContentType(t *testing.T) {
	if !isIndex(nil, "application/vnd.docker.distribution.manifest.list.v2+json") {
		t.Error("by docker-list content-type should detect")
	}
}

func TestPullManifestForPlatform_SkipsNoPlatformEntries(t *testing.T) {
	mux := http.NewServeMux()
	manifest := []byte(`{"mediaType":"` + ocispec.MediaTypeImageManifest + `","schemaVersion":2}`)
	mDigest := digest.FromBytes(manifest)
	// First descriptor has no Platform → exercise the `continue` branch.
	idx := ocispec.Index{MediaType: ocispec.MediaTypeImageIndex,
		Manifests: []ocispec.Descriptor{
			{MediaType: ocispec.MediaTypeImageManifest, Digest: mDigest, Size: int64(len(manifest))},
			{MediaType: ocispec.MediaTypeImageManifest, Digest: mDigest, Size: int64(len(manifest)),
				Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"}},
		},
	}
	idx.SchemaVersion = 2
	idxRaw, _ := json.Marshal(idx)
	mux.HandleFunc("/v2/r/manifests/idx", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
		w.Write(idxRaw)
	})
	mux.HandleFunc("/v2/r/manifests/"+mDigest.String(), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Write(manifest)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "idx"}
	if _, _, err := NewClient().PullManifestForPlatform(ref, "linux", "amd64"); err != nil {
		t.Fatal(err)
	}
}

func TestDo_AllEndpoints5xx(t *testing.T) {
	// Every endpoint returns 503 → do() exhausts the list and returns the
	// last error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) {
		return []Endpoint{{Host: u.Host}, {Host: u.Host}}, nil
	}
	t.Cleanup(func() { resolveEndpoints = prev })
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, _, err := NewClient().PullManifest(ref); err == nil {
		t.Fatal("expected 5xx error after exhausting endpoints")
	}
}

func TestRewriteHost_NoGetBody(t *testing.T) {
	r, _ := http.NewRequest("GET", "http://h/x", nil)
	if err := rewriteHost(r, "other"); err != nil {
		t.Fatal(err)
	}
	if r.URL.Host != "other" || r.Host != "other" {
		t.Errorf("rewriteHost did not swap: %+v", r.URL)
	}
}

// silence unused import warning if all references later disappear
var _ = failingReader{}

func TestPullManifestForPlatform_FetchError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()
	u, _ := url.Parse(closedURL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, _, err := NewClient().PullManifestForPlatform(ref, "linux", "amd64"); err == nil {
		t.Fatal("expected fetch error")
	}
}

func TestPushBlob_POSTNetError(t *testing.T) {
	// HEAD answers 404 immediately (no body), then we close the server so the
	// subsequent POST fails with a network error.
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		w.WriteHeader(404)
	}))
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	t.Cleanup(srv.Close)
	// Hijack a connection to make further requests fail: easier to just close
	// the server after the HEAD round-trip. We do it via a custom transport.
	// Alternative: just point to a port no one listens on.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closed := closedSrv.URL
	closedSrv.Close()
	u2, _ := url.Parse(closed)
	prev := resolveEndpoints
	resolveEndpoints = func(host string) ([]Endpoint, error) {
		// HEAD uses srv (returns 404); subsequent POST uses closedSrv via
		// different ref handling? Simpler: just point everything at u2 — HEAD
		// will also fail, falling through to POST which also fails.
		return []Endpoint{{Host: u2.Host}}, nil
	}
	t.Cleanup(func() { resolveEndpoints = prev })
	ref := &Ref{Scheme: u2.Scheme, Host: u2.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("x")); err == nil {
		t.Fatal("expected POST error")
	}
	_ = count
}

func TestPushBlob_PUTNetError(t *testing.T) {
	// Custom server that 404s HEAD, returns 202 with a Location, then the
	// listener is hijacked-closed so the PUT cannot complete.
	var listener net.Listener
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "HEAD":
			w.WriteHeader(404)
		case strings.HasPrefix(r.URL.Path, "/v2/r/blobs/uploads/"):
			// Point PUT at an unreachable host.
			w.Header().Set("Location", "http://127.0.0.1:1/upload/abc")
			w.WriteHeader(202)
		default:
			w.WriteHeader(500)
		}
	}))
	srv.Listener = mustListen(t)
	listener = srv.Listener
	_ = listener
	srv.Start()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("x")); err == nil {
		t.Fatal("expected PUT error")
	}
}

func mustListen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPushBlob_PUTOnlyNetError(t *testing.T) {
	// HEAD 404, POST 202 with a same-host Location; then a stateful resolver
	// flips to a closed host so only the PUT round-trip fails.
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/r/blobs/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	})
	mux.HandleFunc("/v2/r/blobs/uploads/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/upload/abc")
		w.WriteHeader(202)
	})
	live := httptest.NewServer(mux)
	defer live.Close()
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()
	lu, _ := url.Parse(live.URL)
	cu, _ := url.Parse(closedURL)

	calls := 0
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) {
		calls++
		// HEAD (1) and POST init (2) hit the live server; PUT (3) is sent to
		// the closed host so c.do returns a network error.
		if calls <= 2 {
			return []Endpoint{{Host: lu.Host}}, nil
		}
		return []Endpoint{{Host: cu.Host}}, nil
	}
	t.Cleanup(func() { resolveEndpoints = prev })

	ref := &Ref{Scheme: lu.Scheme, Host: lu.Host, Repo: "r"}
	if _, err := NewClient().PushBlob(ref, []byte("payload")); err == nil {
		t.Fatal("expected PUT c.do error")
	}
}

func TestDoOnce_FetchBearerError(t *testing.T) {
	// Server returns 401 with a Bearer challenge whose realm cannot be parsed,
	// forcing fetchBearer to error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Www-Authenticate", `Bearer realm="::bad"`)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, _, err := NewClient().PullManifest(ref); err == nil {
		t.Fatal("expected fetchBearer error")
	}
}

func TestDoOnce_BearerOnPUT(t *testing.T) {
	// Exercises the doOnce body-rewind happy path: 401 → fetchBearer succeeds
	// → GetBody returns a fresh reader → r2.Body assignment is reached.
	authIssued := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tok" {
			fmt.Fprint(w, `{"token":"t"}`)
			return
		}
		if !authIssued {
			authIssued = true
			w.Header().Set("Www-Authenticate", `Bearer realm="http://`+r.Host+`/tok"`)
			w.WriteHeader(401)
			return
		}
		// Confirm the bearer is being presented on the retry.
		if a := r.Header.Get("Authorization"); a != "Bearer t" {
			w.WriteHeader(500)
			return
		}
		// PushManifest expects 201.
		w.WriteHeader(201)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)
	c := NewClient()
	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	m := &ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	if _, err := c.PushManifest(ref, m); err != nil {
		t.Fatal(err)
	}
}

func TestFetchBearer_NetError(t *testing.T) {
	// realm points at a closed port → c.HTTP.Do returns a network error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closed := srv.URL
	srv.Close()
	c := NewClient()
	if _, err := c.fetchBearer(`Bearer realm="`+closed+`"`, "http"); err == nil {
		t.Fatal("expected HTTP.Do error")
	}
}

func TestDo_RewriteHostError(t *testing.T) {
	// Multi-endpoint resolver; rewriteHost fails on the very first iteration
	// because the request's GetBody is wired to fail.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) {
		return []Endpoint{{Host: u.Host}}, nil
	}
	t.Cleanup(func() { resolveEndpoints = prev })
	req, _ := http.NewRequest("PUT", "http://placeholder/v2/r/manifests/tag",
		bytes.NewReader([]byte("body")))
	req.GetBody = func() (io.ReadCloser, error) { return nil, fmt.Errorf("rewind boom") }
	if _, err := NewClient().do(&Ref{Host: u.Host}, req); err == nil {
		t.Fatal("expected rewriteHost error")
	}
}

// TestNewClient_H2C verifies that NewClient builds an HTTP/2 cleartext
// (h2c) transport when REGISTRY_HTTP2_CLEARTEXT=1, and that the
// resulting client actually negotiates HTTP/2 over a plaintext
// listener that speaks h2 prior knowledge.
func TestNewClient_H2C(t *testing.T) {
	// Stand up a plaintext HTTP/2 server (httptest.Server is HTTP/1
	// only — we need a manual http2.Server tied to net.Listen).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	h2s := &http2.Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Saw-Proto", r.Proto)
		_, _ = io.WriteString(w, "ok")
	})
	// h2c.NewHandler intercepts the connection-preface bytes on the
	// plaintext listener and hands the conn to http2 — which is what
	// our REGISTRY_HTTP2_CLEARTEXT=1 client opens (h2 prior knowledge,
	// no Upgrade dance).
	srv := &http.Server{Handler: h2c.NewHandler(handler, h2s)}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	t.Setenv("REGISTRY_HTTP2_CLEARTEXT", "1")
	c := NewClient()

	addr := "http://" + ln.Addr().String() + "/ping"
	req, _ := http.NewRequest("GET", addr, nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatalf("h2c GET failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("expected HTTP/2.0, got %q", resp.Proto)
	}
	if resp.Header.Get("X-Saw-Proto") != "HTTP/2.0" {
		t.Fatalf("server saw %q, expected HTTP/2.0", resp.Header.Get("X-Saw-Proto"))
	}
}

// TestNewClient_NoH2C verifies the default (no REGISTRY_HTTP2_CLEARTEXT)
// stays on HTTP/1.1 against a plaintext server, so the h2c opt-in
// doesn't quietly alter behaviour for unrelated cloud-boot deployments.
func TestNewClient_NoH2C(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Saw-Proto", r.Proto)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	t.Setenv("REGISTRY_HTTP2_CLEARTEXT", "")
	c := NewClient()

	req, _ := http.NewRequest("GET", srv.URL+"/ping", nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if !strings.HasPrefix(resp.Proto, "HTTP/1") {
		t.Fatalf("expected HTTP/1.x without h2c opt-in, got %q", resp.Proto)
	}
}

func TestPushManifest_FailoverRewindsBody(t *testing.T) {
	// rewriteHost rewinds req.GetBody when retrying at the next endpoint.
	// PushManifest is the cleanest carrier: a single PUT whose body is a
	// bytes.Reader (so GetBody is non-nil and an honest rewind is required).
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer bad.Close()
	good := newFixture(t, false)

	gu, _ := url.Parse(good.server.URL)
	bu, _ := url.Parse(bad.URL)
	prev := resolveEndpoints
	resolveEndpoints = func(string) ([]Endpoint, error) {
		return []Endpoint{{Host: bu.Host}, {Host: gu.Host}}, nil
	}
	t.Cleanup(func() { resolveEndpoints = prev })

	ref := &Ref{Scheme: gu.Scheme, Host: gu.Host, Repo: "r", Reference: "tag"}
	m := &ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest}
	m.SchemaVersion = 2
	if _, err := NewClient().PushManifest(ref, m); err != nil {
		t.Fatal(err)
	}
}

// TestApplyAuth_BearerTokenOverride verifies that a pre-set
// c.BearerToken short-circuits the negotiated-token cache + basic
// auth, sending its value as the Authorization header. Used by the
// Keystone application-credential flow in cloud-boot-init: the
// token minted from {AC id, AC secret} → /v3/auth/tokens becomes
// the registry's Bearer for every request.
func TestApplyAuth_BearerTokenOverride(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		fmt.Fprint(w, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.cncf.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[]}`)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	withSingleEndpoint(t, u.Host)

	c := NewClient()
	c.BearerToken = "keystone-derived-token"
	// Set Username/Password to confirm Bearer wins.
	c.Username, c.Password = "should-not-be-used", "x"

	ref := &Ref{Scheme: u.Scheme, Host: u.Host, Repo: "r", Reference: "tag"}
	if _, _, err := c.PullManifest(ref); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer keystone-derived-token" {
		t.Errorf("Authorization = %q, want Bearer keystone-derived-token", gotAuth)
	}
}
