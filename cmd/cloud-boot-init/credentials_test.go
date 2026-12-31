package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloud-boot/init/pkg/oci"
)

func mustRef(t *testing.T, s string) *oci.Ref {
	t.Helper()
	ref, err := oci.ParseRef(s)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// TestClientAfterMetadata_Hosts pins which registries may receive the
// credentials: on an image with a Cosign key, only those its command line names.
func TestClientAfterMetadata_Hosts(t *testing.T) {
	type m = map[string]string
	const plan = "reg.example.com/boot/plan:v1"
	for _, tc := range []struct {
		name  string
		noKey bool
		cmd   m
		ref   string
		want  bool
	}{
		{"no key", true, m{"cloudboot.plan": plan}, "other.example.com/a:b", true},
		{"plan registry", false, m{"cloudboot.plan": plan}, "reg.example.com/other/kernel:v2", true},
		{"plan registry, other case", false, m{"cloudboot.plan": plan}, "REG.example.com/a:b", true},
		{"image registry", false, m{"cloudboot.image": plan}, "reg.example.com/a:b", true},
		{"other registry", false, m{"cloudboot.plan": plan}, "other.example.com/a:b", false},
		{"other port", false, m{"cloudboot.plan": plan}, "reg.example.com:5000/a:b", false},
		{"longer name", false, m{"cloudboot.plan": plan}, "reg.example.com.example.net/a:b", false},
		{"nothing named", false, m{}, "reg.example.com/a:b", false},
		{"empty list", false, m{credentialHostsKey: ""}, "reg.example.com/a:b", false},
		{"list, first", false, m{credentialHostsKey: "a.example.com,b.example.com:5000"}, "a.example.com/a:b", true},
		{"list, last", false, m{credentialHostsKey: "a.example.com,b.example.com:5000"}, "b.example.com:5000/a:b", true},
		{"list adds to plan", false, m{"cloudboot.plan": plan, credentialHostsKey: "a.example.com"}, "reg.example.com/a:b", true},
		{"list, absent", false, m{credentialHostsKey: "a.example.com"}, "b.example.com/a:b", false},
		{"every registry", false, m{credentialHostsKey: "*"}, "http://b.example.com/a:b", true},
		{"list with spaces", false, m{credentialHostsKey: "a.example.com, b.example.com"}, "b.example.com/a:b", true},
		{"after a bad entry", false, m{credentialHostsKey: "/,a.example.com"}, "a.example.com/a:b", true},

		{"http, plan is https", false, m{"cloudboot.plan": plan}, "http://reg.example.com/a:b", false},
		{"http, insecure", false, m{"cloudboot.plan": plan, "cloudboot.insecure": "1"}, "http://reg.example.com/a:b", true},
		{"http, insecure is not 1", false, m{"cloudboot.plan": plan, "cloudboot.insecure": "0"}, "http://reg.example.com/a:b", false},
		{"insecure, other registry", false, m{"cloudboot.plan": plan, "cloudboot.insecure": "1"}, "http://other.example.com/a:b", false},
		{"http, listed as http", false, m{credentialHostsKey: "http://reg.example.com"}, "http://reg.example.com/a:b", true},
		{"https, listed as http", false, m{credentialHostsKey: "http://reg.example.com"}, "reg.example.com/a:b", true},
		{"localhost", false, m{credentialHostsKey: "localhost:5000"}, "localhost:5000/a:b", true},
		{"http, listed in upper case", false, m{credentialHostsKey: "HTTP://REG.example.com"}, "http://reg.example.com/a:b", true},
		{"https in upper case", false, m{"cloudboot.plan": plan}, "HTTPS://REG.example.com/a:b", true},
		{"http in upper case, plan is https", false, m{"cloudboot.plan": plan}, "HTTP://reg.example.com/a:b", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setCosignKey(t, !tc.noKey)
			logs := captureLog(t)
			c := clientAfterMetadata(tc.cmd)
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("AllowCredentials(%s) panics: %v", tc.ref, r)
				}
			}()
			if got := c.AllowCredentials(mustRef(t, tc.ref)); got != tc.want {
				t.Errorf("AllowCredentials(%s) = %v, want %v", tc.ref, got, tc.want)
			}
			if got := strings.Contains(logs.String(), "credentials not sent"); got == tc.want {
				t.Errorf("warning logged = %v, want %v: %s", got, !tc.want, logs)
			}
		})
	}
}

// TestClientAfterMetadata_Redirect pins which servers reached by a redirect may
// receive the credentials: with or without a Cosign key, only those the command
// line names.
func TestClientAfterMetadata_Redirect(t *testing.T) {
	type m = map[string]string
	const plan = "reg.example.com/boot/plan:v1"
	for _, tc := range []struct {
		name string
		cmd  m
		to   string
		want bool
	}{
		{"subdomain", m{"cloudboot.plan": plan}, "cdn.reg.example.com/", false},
		{"other port", m{"cloudboot.plan": plan}, "reg.example.com:5000/", false},
		{"nothing named", m{}, "reg.example.com/", false},
		{"listed", m{"cloudboot.plan": plan, credentialHostsKey: "cdn.reg.example.com"}, "cdn.reg.example.com/", true},
		{"other one listed", m{"cloudboot.plan": plan, credentialHostsKey: "cdn.reg.example.com"}, "cdn2.reg.example.com/", false},
		{"every server", m{"cloudboot.plan": plan, credentialHostsKey: "*"}, "cdn.reg.example.com/", true},
		{"plan registry, from another one", m{"cloudboot.plan": plan}, "reg.example.com/", true},
		{"http, plan is https", m{"cloudboot.plan": plan}, "http://reg.example.com/", false},
	} {
		for _, key := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, key %v", tc.name, key), func(t *testing.T) {
				setCosignKey(t, key)
				logs := captureLog(t)
				c := clientAfterMetadata(tc.cmd)
				to := mustRef(t, tc.to)
				if got := c.AllowRedirect(&oci.Ref{Scheme: to.Scheme, Host: to.Host}); got != tc.want {
					t.Errorf("AllowRedirect(%s) = %v, want %v", tc.to, got, tc.want)
				}
				out := logs.String()
				if got := strings.Contains(out, "a registry redirected there"); got == tc.want {
					t.Errorf("warning logged = %v, want %v: %s", got, !tc.want, out)
				}
				if strings.Contains(out, "Cosign") {
					t.Errorf("the warning blames a Cosign key: %s", out)
				}
			})
		}
	}
}

// TestClientAfterMetadata_Document checks that a metadata document changes the
// plan and the token but not which registries may receive the credentials.
func TestClientAfterMetadata_Document(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"cloudboot": {
		  "plan": "other.example.com/boot/plan:v1",
		  "metadata.token": "from-document",
		  "hosts": "other.example.com",
		  "rd.cloudboot.hosts": "other.example.com"
		}}`)
	}))
	defer srv.Close()
	setCosignKey(t, true)
	captureLog(t)
	cmd := map[string]string{
		"cloudboot.metadata.url": srv.URL,
		"cloudboot.plan":         "reg.example.com/boot/plan:v1",
	}
	c := clientAfterMetadata(cmd)
	if got, want := cmd["cloudboot.plan"], "other.example.com/boot/plan:v1"; got != want {
		t.Fatalf("plan = %q, want %q: the document was not applied", got, want)
	}
	if got, want := c.BearerToken, "from-document"; got != want {
		t.Errorf("BearerToken = %q, want %q", got, want)
	}
	if c.AllowCredentials(mustRef(t, "other.example.com/a:b")) {
		t.Error("the registry named by the document may receive the credentials")
	}
	if !c.AllowCredentials(mustRef(t, "reg.example.com/a:b")) {
		t.Error("the registry named by the command line may not receive the credentials")
	}
	if c.AllowRedirect(mustRef(t, "other.example.com/a:b")) {
		t.Error("the credentials may follow a redirect to the registry named by the document")
	}

	setCosignKey(t, false)
	c = clientAfterMetadata(map[string]string{
		"cloudboot.metadata.url": srv.URL,
		"cloudboot.plan":         "reg.example.com/boot/plan:v1",
	})
	if c.AllowRedirect(mustRef(t, "other.example.com/a:b")) {
		t.Error("no key: the credentials may follow a redirect to the registry named by the document")
	}
}

// TestClientAfterMetadata_FetchError checks that boot goes on, with the
// command line's values, when the metadata document cannot be read.
func TestClientAfterMetadata_FetchError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	setCosignKey(t, true)
	logs := captureLog(t)
	c := clientAfterMetadata(map[string]string{
		"cloudboot.metadata.url": srv.URL,
		"cloudboot.plan":         "reg.example.com/boot/plan:v1",
	})
	if !strings.Contains(logs.String(), "continuing with cmdline values") {
		t.Errorf("fetch error not logged: %s", logs)
	}
	if !c.AllowCredentials(mustRef(t, "reg.example.com/a:b")) {
		t.Error("the registry named by the command line may not receive the credentials")
	}
}

// TestCredentialHostsOf_UnreadableKey checks that a key whose presence cannot
// be established counts as present.
func TestCredentialHostsOf_UnreadableKey(t *testing.T) {
	setCosignKey(t, true)
	cosignKeyPath = filepath.Join(cosignKeyPath, "below-a-file")
	if h := credentialHostsOf(map[string]string{}, &credentialHosts{}); h == nil || h.any {
		t.Error("no restriction, want one")
	}
}

func TestNewClient_Credentials(t *testing.T) {
	c := newClient(map[string]string{
		"rd.cloudboot.user":        "alice",
		"rd.cloudboot.pass":        "s3kret",
		"cloudboot.metadata.token": "tok",
	}, &credentialHosts{}, &credentialHosts{})
	if c.Username != "alice" || c.Password != "s3kret" || c.BearerToken != "tok" {
		t.Errorf("got user %q, password %q, token %q", c.Username, c.Password, c.BearerToken)
	}
}

// TestNewClient_Warning checks that a refused registry is logged once, with the
// setting that allows it and without a password written in the reference.
func TestNewClient_Warning(t *testing.T) {
	logs := captureLog(t)
	c := newClient(map[string]string{}, &credentialHosts{}, &credentialHosts{})
	for range 2 {
		c.AllowCredentials(&oci.Ref{Scheme: "https", Host: "bob:hunter2@other.example.com"})
	}
	out := logs.String()
	if n := strings.Count(out, "credentials not sent to https://other.example.com:"); n != 1 {
		t.Errorf("logged %d times, want 1: %s", n, out)
	}
	if !strings.Contains(out, credentialHostsKey) {
		t.Errorf("log does not name %s: %s", credentialHostsKey, out)
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("log holds the password: %s", out)
	}
}
