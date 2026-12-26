//go:build linux

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/cloud-boot/init/internal/cosign"
	"github.com/cloud-boot/init/pkg/oci"
)

// swapRegistry serves the repo "plan" with a signed plan ("good") and an
// unsigned one ("evil"). tagBodies are the manifests answered to successive
// requests for the tag v1, the last one repeating; byDigest overrides what a
// digest is answered with.
type swapRegistry struct {
	host       string
	good, evil []byte // manifests
	tagBodies  [][]byte
	byDigest   map[digest.Digest][]byte
	verifier   *cosign.Verifier
}

func newSwapRegistry(t *testing.T) *swapRegistry {
	t.Helper()
	blobs := map[string][]byte{}
	manifest := func(l ocispec.Descriptor, body []byte) []byte {
		l.Digest, l.Size = digest.FromBytes(body), int64(len(body))
		blobs[l.Digest.String()] = body
		b, err := json.Marshal(ocispec.Manifest{
			MediaType: ocispec.MediaTypeImageManifest,
			Layers:    []ocispec.Descriptor{l},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	planLayer := ocispec.Descriptor{MediaType: oci.MediaTypePlan}
	r := &swapRegistry{
		good: manifest(planLayer, []byte(`target "good" { index = "reg.example/img:v1" }`)),
		evil: manifest(planLayer, []byte(`target "evil" { index = "reg.example/img:v1" }`)),
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	r.verifier, err = cosign.ParsePublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	signed := digest.FromBytes(r.good)
	payload := []byte(`{"critical":{"image":{"docker-manifest-digest":"` + signed.String() + `"}}}`)
	sum := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sigManifest := manifest(ocispec.Descriptor{
		MediaType:   "application/vnd.dev.cosign.simplesigning.v1+json",
		Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)},
	}, payload)

	r.tagBodies = [][]byte{r.good}
	r.byDigest = map[digest.Digest][]byte{
		signed:                          r.good,
		digest.SHA512.FromBytes(r.good): r.good,
		digest.FromBytes(r.evil):        r.evil,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		name := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
		var body []byte
		switch {
		case strings.Contains(req.URL.Path, "/blobs/"):
			body = blobs[name]
		case name == "v1":
			body = r.tagBodies[0]
			if len(r.tagBodies) > 1 {
				r.tagBodies = r.tagBodies[1:]
			}
		case name == "sha256-"+signed.Encoded()+".sig":
			body = sigManifest
		default:
			body = r.byDigest[digest.Digest(name)]
		}
		if body == nil {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	r.host = strings.TrimPrefix(srv.URL, "http://")
	return r
}

// TestPullPlan_OnlyTheVerifiedPlan pins that the plan init boots from is the
// one whose signature was checked, even when the registry changes its answer
// between the two requests.
func TestPullPlan_OnlyTheVerifiedPlan(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ref     func(r *swapRegistry) string // default: the tag
		setup   func(r *swapRegistry)
		mode    string
		want    string
		wantErr string
	}{
		{name: "signed tag", want: "good"},
		{name: "tag swapped after the first request", want: "good",
			setup: func(r *swapRegistry) { r.tagBodies = [][]byte{r.good, r.evil} }},
		{name: "tag swapped after the second request", want: "good",
			setup: func(r *swapRegistry) { r.tagBodies = [][]byte{r.good, r.good, r.evil} }},
		{name: "unsigned tag", wantErr: "plan signature",
			setup: func(r *swapRegistry) { r.tagBodies = [][]byte{r.evil} }},
		{name: "unsigned tag, warn", mode: "warn", want: "evil",
			setup: func(r *swapRegistry) { r.tagBodies = [][]byte{r.evil} }},
		{name: "digest answered with another manifest", wantErr: "manifest digest mismatch",
			setup: func(r *swapRegistry) { r.byDigest[digest.FromBytes(r.good)] = r.evil }},
		{name: "signed digest", want: "good",
			ref: func(r *swapRegistry) string { return "@" + digest.FromBytes(r.good).String() }},
		{name: "signed sha512 digest", want: "good",
			ref: func(r *swapRegistry) string { return "@" + digest.SHA512.FromBytes(r.good).String() }},
		{name: "missing tag", wantErr: "plan manifest",
			setup: func(r *swapRegistry) { r.tagBodies = [][]byte{nil} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newSwapRegistry(t)
			if tc.setup != nil {
				tc.setup(r)
			}
			ref := ":v1"
			if tc.ref != nil {
				ref = tc.ref(r)
			}
			got, err := pullPlanFromOCI(oci.NewClient(), r.host+"/plan"+ref,
				map[string]string{"cloudboot.cosign": tc.mode}, r.verifier)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("plan %q, err = %v, want an error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(got), `target "`+tc.want+`"`) {
				t.Errorf("got plan %q, want target %q", got, tc.want)
			}
		})
	}
}

// TestPullArtifact_MalformedLayerDigest pins that a digest a registry made up
// is an error: it must neither panic (init is PID 1) nor reach the URL put on
// the target kernel's command line.
func TestPullArtifact_MalformedLayerDigest(t *testing.T) {
	for _, mediaType := range []string{oci.MediaTypeKernel, oci.MediaTypeModloop, oci.MediaTypeSquashfs} {
		for _, d := range []digest.Digest{"", "nocolon", "sha256:abc", "sha256:x init=/bin/sh"} {
			t.Run(mediaType+" "+d.String(), func(t *testing.T) {
				m, err := json.Marshal(ocispec.Manifest{
					MediaType: ocispec.MediaTypeImageManifest,
					Layers:    []ocispec.Descriptor{{MediaType: mediaType, Digest: d, Size: 1}},
				})
				if err != nil {
					t.Fatal(err)
				}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write(m)
				}))
				defer srv.Close()
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("panic: %v", p)
					}
				}()
				p, err := pullArtifact(oci.NewClient(), strings.TrimPrefix(srv.URL, "http://")+"/img:v1", false)
				if err == nil || !strings.Contains(err.Error(), "digest ") {
					t.Errorf("pulled %+v, err = %v, want a digest error", p, err)
				}
			})
		}
	}
}
