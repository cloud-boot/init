//go:build linux

package main

import (
	"bytes"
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
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/cloud-boot/init/internal/cosign"
	"github.com/cloud-boot/init/internal/plan"
	"github.com/cloud-boot/init/pkg/oci"
)

// swapRegistry serves the repo "plan" with a signed plan ("good"), an unsigned
// one ("evil"), a signed index of the good one, and two signed plans that jump
// to the good and to the evil one. tagBodies are the manifests answered to
// successive requests for the tag v1, the last one repeating; byDigest
// overrides what a digest is answered with.
type swapRegistry struct {
	host               string
	good, evil         []byte // manifests
	index              []byte
	jumpGood, jumpEvil []byte
	tagBodies          [][]byte
	byDigest           map[digest.Digest][]byte
	verifier           *cosign.Verifier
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
	r.byDigest = map[digest.Digest][]byte{
		digest.SHA512.FromBytes(r.good): r.good,
		digest.FromBytes(r.evil):        r.evil,
	}
	sigManifests := map[string][]byte{} // by tag
	sign := func(body []byte) {
		signed := digest.FromBytes(body)
		payload := []byte(`{"critical":{"image":{"docker-manifest-digest":"` + signed.String() + `"}}}`)
		sum := sha256.Sum256(payload)
		sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		r.byDigest[signed] = body
		sigManifests["sha256-"+signed.Encoded()+".sig"] = manifest(ocispec.Descriptor{
			MediaType:   "application/vnd.dev.cosign.simplesigning.v1+json",
			Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)},
		}, payload)
	}
	r.index, err = json.Marshal(ocispec.Index{
		MediaType: ocispec.MediaTypeImageIndex,
		Manifests: []ocispec.Descriptor{{
			MediaType: ocispec.MediaTypeImageManifest,
			Digest:    digest.FromBytes(r.good), Size: int64(len(r.good)),
			Platform: &ocispec.Platform{OS: "linux", Architecture: runtime.GOARCH},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sign(r.good)
	sign(r.index)
	r.tagBodies = [][]byte{r.good}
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
		case strings.HasSuffix(name, ".sig"):
			body = sigManifests[name]
		default:
			body = r.byDigest[digest.Digest(name)]
		}
		if body == nil {
			http.NotFound(w, req)
			return
		}
		if bytes.Equal(body, r.index) {
			w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	r.host = strings.TrimPrefix(srv.URL, "http://")
	jump := func(to []byte) []byte {
		m := manifest(planLayer, []byte(`target "jump" { subplan = "`+r.host+`/plan@`+digest.FromBytes(to).String()+`" }`))
		sign(m)
		return m
	}
	r.jumpGood, r.jumpEvil = jump(r.good), jump(r.evil)
	return r
}

// TestResolveTarget_SubplanSignature pins that the signature of a plan does
// not stand for that of the plan it jumps to.
func TestResolveTarget_SubplanSignature(t *testing.T) {
	r := newSwapRegistry(t)
	resolve := func(outer []byte) (*plan.Target, error) {
		cmd := map[string]string{"cloudboot.plan": r.host + "/plan@" + digest.FromBytes(outer).String()}
		got, _, err := resolveTarget(oci.NewClient(), cmd, nil, r.verifier)
		return got, err
	}
	if got, err := resolve(r.jumpGood); err != nil || got.Name != "good" {
		t.Errorf("signed subplan: target %+v, err = %v", got, err)
	}
	got, err := resolve(r.jumpEvil)
	if err == nil || !strings.HasPrefix(err.Error(), "subplan ") || !strings.Contains(err.Error(), "plan signature") {
		t.Errorf("unsigned subplan: target %+v, err = %v, want a refusal of its signature", got, err)
	}
}

func TestUnpinnedRefs(t *testing.T) {
	const tag = "reg.example/img:v1"
	pinned := "reg.example/img@" + digest.FromString("x").String()
	for _, tc := range []struct {
		name   string
		target plan.Target
		want   []string
	}{
		{"nothing named", plan.Target{}, nil},
		{"all by digest", plan.Target{Index: pinned, Kernel: pinned, Initrd: pinned, Modules: pinned}, nil},
		{"all by tag", plan.Target{Index: tag, Kernel: tag, Initrd: tag, Modules: tag}, []string{"index", "kernel", "initrd", "modules"}},
		{"no tag at all", plan.Target{Index: "reg.example/img"}, []string{"index"}},
		{"one by tag", plan.Target{Kernel: pinned, Initrd: tag}, []string{"initrd"}},
	} {
		if got := unpinnedRefs(&tc.target); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWarnUnpinned(t *testing.T) {
	target := &plan.Target{Name: "primary", Kernel: "reg.example/k:v1", Initrd: "reg.example/i:v1"}
	logged := captureLog(t)
	warnUnpinned(nil, target)
	if logged.Len() != 0 {
		t.Errorf("no signature is checked, yet it logs %q", logged)
	}
	warnUnpinned(&cosign.Verifier{}, target)
	for _, role := range []string{"kernel", "initrd"} {
		if want := `WARNING: the ` + role + ` reference of target "primary" is a tag`; !strings.Contains(logged.String(), want) {
			t.Errorf("logged %q, want it to contain %q", logged, want)
		}
	}
	if strings.Contains(logged.String(), "reg.example") {
		t.Errorf("the log prints the reference: %q", logged)
	}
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
		{name: "signed index", want: "good",
			setup: func(r *swapRegistry) { r.tagBodies = [][]byte{r.index} }},
		{name: "signed index, its plan answered with another", wantErr: "manifest digest mismatch",
			setup: func(r *swapRegistry) {
				r.tagBodies = [][]byte{r.index}
				r.byDigest[digest.FromBytes(r.good)] = r.evil
			}},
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
