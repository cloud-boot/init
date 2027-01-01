package oci

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// serveBytes answers every request with b and counts them.
func serveBytes(t *testing.T, b []byte) (*Ref, *int) {
	t.Helper()
	requests := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*requests++
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return newRefForServer(t, srv, "r", "tag"), requests
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want one containing %q", err, want)
	}
}

// TestPullManifest_SizeLimit pins the limit from both sides, on a manifest
// that is valid JSON at any length: only the limit can refuse it.
func TestPullManifest_SizeLimit(t *testing.T) {
	padded := func(n int) []byte {
		return append([]byte("{}"), bytes.Repeat([]byte(" "), n-2)...)
	}
	ref, _ := serveBytes(t, padded(maxManifestBytes))
	if _, raw, err := NewClient().PullManifest(ref); err != nil || len(raw) != maxManifestBytes {
		t.Errorf("at the limit: %d bytes, err = %v", len(raw), err)
	}
	ref, _ = serveBytes(t, padded(maxManifestBytes+1))
	_, _, err := NewClient().PullManifest(ref)
	wantErr(t, err, "read manifest: answer over the limit")
}

func TestFetchBearer_SizeLimit(t *testing.T) {
	padded := func(n int) []byte {
		const tok = `{"token":"t"}`
		return append(bytes.Repeat([]byte(" "), n-len(tok)), tok...)
	}
	fetch := func(b []byte) (string, error) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(b)
		}))
		defer srv.Close()
		return NewClient().fetchBearer(`Bearer realm="`+srv.URL+`"`, "http")
	}
	if tok, err := fetch(padded(maxTokenBytes)); err != nil || tok != "t" {
		t.Errorf("at the limit: token %q, err = %v", tok, err)
	}
	_, err := fetch(padded(maxTokenBytes + 1))
	wantErr(t, err, "read token: answer over the limit")
}

// TestPullDescriptor_StopsAtSize: the digest is that of everything the
// server sends, so only the size can refuse it.
func TestPullDescriptor_StopsAtSize(t *testing.T) {
	blob := bytes.Repeat([]byte("x"), 1<<20)
	ref, requests := serveBytes(t, blob)
	desc := ocispec.Descriptor{Digest: digest.FromBytes(blob), Size: int64(len(blob))}

	var buf bytes.Buffer
	if n, err := NewClient().PullDescriptor(ref, desc, &buf); err != nil || n != desc.Size || !bytes.Equal(buf.Bytes(), blob) {
		t.Fatalf("exact size: %d bytes, err = %v", n, err)
	}

	buf.Reset()
	desc.Size--
	_, err := NewClient().PullDescriptor(ref, desc, &buf)
	wantErr(t, err, "more than the size in the manifest")
	if int64(buf.Len()) > desc.Size {
		t.Errorf("%d bytes written for a size of %d", buf.Len(), desc.Size)
	}

	*requests = 0
	desc.Size = -1
	_, err = NewClient().PullDescriptor(ref, desc, io.Discard)
	wantErr(t, err, "negative size -1")
	if *requests != 0 {
		t.Errorf("%d request(s) for a negative size", *requests)
	}
}

func TestPullSmallBlob(t *testing.T) {
	blob := bytes.Repeat([]byte("x"), MaxSmallBlobBytes+1)
	ref, requests := serveBytes(t, blob)
	_, err := NewClient().PullSmallBlob(ref, ocispec.Descriptor{Digest: digest.FromBytes(blob), Size: int64(len(blob))})
	wantErr(t, err, "over the limit of")
	if *requests != 0 {
		t.Errorf("%d request(s) for a blob over the limit", *requests)
	}

	blob = blob[:MaxSmallBlobBytes]
	ref, _ = serveBytes(t, blob)
	desc := ocispec.Descriptor{Digest: digest.FromBytes(blob), Size: int64(len(blob))}
	if got, err := NewClient().PullSmallBlob(ref, desc); err != nil || !bytes.Equal(got, blob) {
		t.Errorf("at the limit: %d bytes, err = %v", len(got), err)
	}
	desc.Size = 1
	got, err := NewClient().PullSmallBlob(ref, desc)
	wantErr(t, err, "more than the size in the manifest")
	if got != nil {
		t.Errorf("%d bytes returned with the error", len(got))
	}
}

// TestErrorsDoNotPrintCredentials covers the references that carry a
// password in front of the host. None can be fetched, and the error ends up
// on the console.
func TestErrorsDoNotPrintCredentials(t *testing.T) {
	// Assembled at run time so no credential-shaped URL sits in the source.
	for name, tc := range map[string]struct{ in, want string }{
		"no repository":           {"robot" + ":" + "hunter2" + "@" + "reg.invalid", "without a repository"},
		"before the host":         {"robot" + ":" + "hunter2" + "@" + "reg.invalid/r:t", "credentials before its host"},
		"password with a slash":   {"robot" + ":" + "hunter2/x" + "@" + "reg.invalid/r:t", "invalid checksum digest"},
		"password read as a port": {"robot" + ":" + "hunter2" + "/r:t", "no valid URL"},
		"password with an escape": {"robot" + ":" + "hunter2%zz" + "@" + "reg.invalid/r:t", "credentials before its host"},
		// The start of such a password is a valid port.
		"number and a slash":           {"robot" + ":" + "424242/x" + "@" + "reg.invalid/r", "invalid checksum digest"},
		"number and a slash, digest":   {"robot" + ":" + "424242/x" + "@" + "reg.invalid/r@" + testDigest, "invalid checksum digest"},
		"number and a slash, with tag": {"robot" + ":" + "424242/x" + "@" + "reg.invalid/r:t", "invalid checksum digest"},
	} {
		t.Run(name, func(t *testing.T) {
			ref, err := ParseRef(tc.in)
			if err == nil {
				_, _, err = NewClient().PullManifest(ref)
			}
			wantErr(t, err, tc.want)
			if err != nil && (strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "424242")) {
				t.Errorf("the error prints the password: %v", err)
			}
		})
	}
}

// TestErrStatus_NoQuery: a registry redirects to a blob store with a URL whose
// query is a signature.
func TestErrStatus_NoQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/store" {
			http.Redirect(w, r, "/store?sig=hunter2", http.StatusTemporaryRedirect)
			return
		}
		http.Error(w, "expired", http.StatusForbidden)
	}))
	defer srv.Close()
	_, err := NewClient().PullBlob(newRefForServer(t, srv, "r", "tag"), testDigest, io.Discard)
	wantErr(t, err, "/store: 403 Forbidden: expired")
	if err != nil && strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error prints the query: %v", err)
	}
}

// TestErrStatus: the code is reported whether or not the server explains it.
func TestErrStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
		want string
	}{
		{"explained", http.StatusNotFound, "no such blob\n", ": 404 Not Found: no such blob"},
		{"empty body", http.StatusNotFound, "", ": 404 Not Found"},
		{"blank body", http.StatusBadGateway, " \n", ": 502 Bad Gateway"},
		{"code without a name", 599, "", ": 599"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			resp, err := http.Get(srv.URL + "/v2/")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if got, want := errStatus(resp).Error(), "GET "+srv.URL+"/v2/"+tc.want; got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestFetchBearer_ErrorHasNoQuery(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, closed.URL+"/store?sig=hunter2", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := NewClient().fetchBearer(`Bearer realm="`+srv.URL+`"`, "http")
	wantErr(t, err, closed.URL+"/store")
	if err != nil && strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error prints the query: %v", err)
	}
}

// TestFetchBearer_CredentialsStayEncrypted: an https registry cannot have the
// password sent in clear by naming an http token server.
func TestFetchBearer_CredentialsStayEncrypted(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		_, _ = w.Write([]byte(`{"token":"t"}`))
	}))
	defer srv.Close()
	chal := `Bearer realm="` + srv.URL + `"`

	for _, tc := range []struct {
		name, user, pass, scheme string
		refused                  bool
	}{
		{"both, https", "robot", "x", "https", true},
		{"user only, https", "robot", "", "https", true},
		{"password only, https", "", "x", "https", true},
		{"none, https", "", "", "https", false},
		{"both, http", "robot", "x", "http", false},
	} {
		requests = 0
		c := NewClient()
		c.Username, c.Password = tc.user, tc.pass
		_, err := c.fetchBearer(chal, tc.scheme)
		if tc.refused {
			wantErr(t, err, "the credentials are not sent there")
		} else if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if (requests == 0) != tc.refused {
			t.Errorf("%s: %d request(s) to the token server", tc.name, requests)
		}
	}
}

// TestClient_CredentialsStayEncrypted: whichever way an https registry points
// at an http server, that server gets no credentials, even if AllowRedirect
// accepts it.
func TestClient_CredentialsStayEncrypted(t *testing.T) {
	received := 0
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received++ }))
	defer plain.Close()
	// Set per case: the realm the registry names, and where it redirects.
	var realm, blob string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, password, _ := r.BasicAuth()
		switch {
		case r.URL.Path == "/token":
			http.Redirect(w, r, plain.URL+"/token", http.StatusTemporaryRedirect)
		case r.URL.Path == "/good-token":
			_, _ = w.Write([]byte(`{"token":"t"}`))
		case realm != "" && password != "":
			w.Header().Set("Www-Authenticate", `Bearer realm="`+realm+`"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.Redirect(w, r, blob, http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct{ name, realm string }{
		{"blob", ""},
		{"blob, once a token is obtained", srv.URL + "/good-token"},
		{"realm in http", plain.URL + "/token"},
		{"realm in https that redirects", srv.URL + "/token"},
	} {
		realm, blob, received = tc.realm, plain.URL+"/blob?sig=hunter2", 0
		c := NewClient()
		c.HTTP.Transport = srv.Client().Transport
		c.Username, c.Password = "robot", "x"
		c.AllowRedirect = func(*Ref) bool { return true }
		_, err := c.PullBlob(newRefForServer(t, srv, "r", "tag"), testDigest, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "the credentials are not sent there") {
			t.Errorf("%s: err = %v, want a refusal", tc.name, err)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error prints the query: %v", tc.name, err)
		}
		if received != 0 {
			t.Errorf("%s: %d request(s) sent over http", tc.name, received)
		}
	}
}

// TestClient_RedirectToHTTP_AllowRedirect: an https registry redirects to http
// on the same host name. When AllowRedirect refuses the http server, the
// credentials are dropped and the redirect is followed; when it accepts it, the
// redirect is refused, since the credentials would go in clear.
func TestClient_RedirectToHTTP_AllowRedirect(t *testing.T) {
	for _, allowHTTP := range []bool{false, true} {
		var received []string
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			received = append(received, "authorization="+r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			_, _ = w.Write([]byte("{}"))
		}))
		defer plain.Close()
		sent := false
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sent = r.Header.Get("Authorization") != ""
			http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
		}))
		defer srv.Close()
		c := NewClient()
		c.HTTP.Transport = srv.Client().Transport
		c.Username, c.Password = "robot", "x"
		c.AllowRedirect = func(*Ref) bool { return allowHTTP }
		_, _, err := c.PullManifest(newRefForServer(t, srv, "r", "tag"))
		if !sent {
			t.Errorf("allowHTTP %v: the registry received no credentials", allowHTTP)
		}
		got := strings.Join(received, " ")
		if allowHTTP {
			wantErr(t, err, "the credentials are not sent there")
			if got != "" {
				t.Errorf("sent over http: %q", got)
			}
		} else if err != nil || got != "authorization=" {
			t.Errorf("received over http = %q, err = %v, want one request without credentials", got, err)
		}
	}
}

// TestClient_RedirectToHTTP_AnonymousToken: a client without credentials keeps
// the token the registry handed it, whatever AllowCredentials and AllowRedirect
// say, so the redirect that would repeat it is refused.
func TestClient_RedirectToHTTP_AnonymousToken(t *testing.T) {
	received := 0
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received++ }))
	defer plain.Close()
	redirected := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_, _ = w.Write([]byte(`{"token":"t"}`))
		case r.Header.Get("Authorization") == "":
			w.Header().Set("Www-Authenticate", `Bearer realm="https://`+r.Host+`/token"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			redirected = true
			http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()
	c := NewClient()
	c.HTTP.Transport = srv.Client().Transport
	c.Username, c.Password, c.BearerToken = "", "", ""
	c.AllowCredentials = func(*Ref) bool { return false }
	c.AllowRedirect = c.AllowCredentials
	_, _, err := c.PullManifest(newRefForServer(t, srv, "r", "tag"))
	wantErr(t, err, "the credentials are not sent there")
	if !redirected || received != 0 {
		t.Errorf("redirected with the token = %v, requests over http = %d, want true and 0", redirected, received)
	}
}

// TestClient_LoginAfterRedirect: once a request to an https registry went
// through http, the token server it is asked to log in to is not contacted, even
// if AllowRedirect accepts the server that asks.
func TestClient_LoginAfterRedirect(t *testing.T) {
	var target string // where the registry redirects a request without a token
	var logins int
	var srv *httptest.Server
	askLogin := func(w http.ResponseWriter) {
		w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token"`)
		w.WriteHeader(http.StatusUnauthorized)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/back" {
			http.Redirect(w, r, srv.URL+"/login", http.StatusTemporaryRedirect)
			return
		}
		askLogin(w)
	}))
	defer plain.Close()
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			logins++
			_, _ = w.Write([]byte(`{"token":"t"}`))
		case r.URL.Path == "/login":
			askLogin(w)
		case r.URL.Path == "/again":
			http.Redirect(w, r, "/login", http.StatusTemporaryRedirect)
		case r.Header.Get("Authorization") == "Bearer t":
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			_, _ = w.Write([]byte("{}"))
		default:
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()
	// Another host name than the registry's 127.0.0.1: net/http drops the
	// Authorization header, so the redirect itself is followed.
	other := strings.Replace(plain.URL, "127.0.0.1", "localhost", 1)
	for _, tc := range []struct {
		name, target, user string
		refused            bool
	}{
		{"http", other + "/login?sig=hunter2", "robot", true},
		{"http, then https", other + "/back?sig=hunter2", "robot", true},
		{"http, anonymous", other + "/login?sig=hunter2", "", true},
		{"https", srv.URL + "/login", "robot", false},
		{"https twice", srv.URL + "/again", "robot", false},
	} {
		target, logins = tc.target, 0
		c := NewClient()
		c.HTTP.Transport = srv.Client().Transport
		c.Username, c.Password, c.BearerToken = tc.user, tc.user, ""
		c.AllowRedirect = func(*Ref) bool { return true }
		_, _, err := c.PullManifest(newRefForServer(t, srv, "r", "tag"))
		if !tc.refused {
			if err != nil || logins != 1 {
				t.Errorf("%s: %d login(s), err = %v, want one login", tc.name, logins, err)
			}
			continue
		}
		wantErr(t, err, "asked for a login after a redirect through "+other+": the credentials are not sent")
		if logins != 0 {
			t.Errorf("%s: %d login(s), want none", tc.name, logins)
		}
	}
}

func TestPullDescriptor_Empty(t *testing.T) {
	ref, _ := serveBytes(t, nil)
	desc := ocispec.Descriptor{Digest: testDigest}
	if n, err := NewClient().PullDescriptor(ref, desc, io.Discard); err != nil || n != 0 {
		t.Errorf("PullDescriptor: %d bytes, err = %v", n, err)
	}
	if b, err := NewClient().PullSmallBlob(ref, desc); err != nil || len(b) != 0 {
		t.Errorf("PullSmallBlob: %q, err = %v", b, err)
	}
	ref, _ = serveBytes(t, []byte("x"))
	_, err := NewClient().PullSmallBlob(ref, desc)
	wantErr(t, err, "more than the size in the manifest")
}
