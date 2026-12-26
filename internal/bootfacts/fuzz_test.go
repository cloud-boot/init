package bootfacts

import (
	"net/url"
	"strings"
	"testing"

	"github.com/cloud-boot/init/pkg/oci"
)

// assertNoCredentialParts fails when a scrubbed URL still has a component
// a fetcher would send as a credential.
func assertNoCredentialParts(t *testing.T, in, got, asURL string) {
	t.Helper()
	if got == "" {
		return
	}
	u, err := url.Parse(asURL)
	if err != nil {
		t.Fatalf("%q -> %q, which no longer parses: %v", in, got, err)
	}
	if u.User != nil || strings.ContainsAny(got, "?#") {
		t.Fatalf("%q -> %q keeps userinfo, query or fragment", in, got)
	}
}

func FuzzScrubCredentials(f *testing.F) {
	// Assembled at run time so no credential-shaped URL sits in the source.
	userinfo := "robot" + ":" + "hunter2" + "@"
	for _, s := range []string{
		"",
		"https://md.example/v1",
		"https://" + userinfo + "md.example/v1?k=v#frag",
		"https://md.example/v1?",
		userinfo + "md.example/v1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got := scrubCredentials(in)
		assertNoCredentialParts(t, in, got, got)
	})
}

// FuzzScrubPlanRef holds scrubPlanRef to what oci.ParseRef can fetch: a ref
// kept verbatim must be one ParseRef refuses, any other must come out clean
// for ParseRef as well as for net/url.
func FuzzScrubPlanRef(f *testing.F) {
	userinfo := "robot" + ":" + "hunter2" + "@"
	for _, s := range []string{
		"",
		"reg.example/a:v1",
		"reg.example/a@sha256:abc",
		"/etc/cloud-boot/plan.hcl",
		"/x://127.0.0.1:5000/a:v1?k=v",
		"oci://" + userinfo + "reg.example/a:v1?k=v#frag",
		userinfo + "reg.example/a:v1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got := scrubPlanRef(in)
		if strings.HasPrefix(in, "/") {
			if r, err := oci.ParseRef(in); err == nil {
				t.Fatalf("%q is kept verbatim but fetchable as %+v", in, r)
			}
			return
		}
		asURL := got
		if !strings.Contains(in, "://") {
			asURL = "https://" + got
		}
		assertNoCredentialParts(t, in, got, asURL)
		// ParseRef splits a ref on its own, not with net/url: what it
		// would dial must be free of userinfo too.
		if r, err := oci.ParseRef(got); err == nil && strings.Contains(r.Host, "@") {
			t.Fatalf("%q -> %q, whose host ParseRef reads as %q", in, got, r.Host)
		}
	})
}
