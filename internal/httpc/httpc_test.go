package httpc

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// server returns a server that redirects /start to the URL *to with status,
// and counts in *hits the requests for any other path.
func server(t *testing.T, tls bool, status int, to *string, hits *int) *httptest.Server {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", *to)
			w.WriteHeader(status)
			return
		}
		*hits++
	})
	srv := httptest.NewUnstartedServer(h)
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv
}

func TestDo_Redirects(t *testing.T) {
	for _, tc := range []struct {
		name           string
		fromTLS, toTLS bool
		auth, body     string
		status         int
		refused        bool
	}{
		{"credentials, https to http", true, false, "Bearer x", "", 302, true},
		{"body, https to http", true, false, "", "secret", 307, true},
		{"body dropped by a 303, https to http", true, false, "", "secret", 303, false},
		{"nothing to protect, https to http", true, false, "", "", 302, false},
		{"credentials, https to https", true, true, "Bearer x", "", 302, false},
		{"body, https to https", true, true, "", "secret", 307, false},
		{"credentials, http to http", false, false, "Bearer x", "", 302, false},
		{"credentials, http to https", false, true, "Bearer x", "", 302, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var to string
			var hits int
			from := server(t, tc.fromTLS, tc.status, &to, &hits)
			target := server(t, tc.toTLS, 0, nil, &hits)
			to = target.URL + "/end?sig=hunter2"

			c := New(10 * time.Second)
			// The certificate of httptest is the same for every server.
			c.Transport = server(t, true, 0, nil, &hits).Client().Transport
			method, body := http.MethodGet, io.Reader(nil)
			if tc.body != "" {
				method, body = http.MethodPost, strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(method, from.URL+"/start", body)
			if err != nil {
				t.Fatal(err)
			}
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			resp, err := Do(c, req)
			if err == nil {
				resp.Body.Close()
			}
			if !tc.refused {
				if err != nil || hits != 1 {
					t.Errorf("%d request(s) followed, err = %v, want the redirect followed", hits, err)
				}
				return
			}
			if hits != 0 {
				t.Errorf("%d request(s) sent over http", hits)
			}
			if err == nil || !strings.Contains(err.Error(), "the credentials are not sent there") {
				t.Fatalf("err = %v, want a refusal", err)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("the error prints the query: %v", err)
			}
		})
	}
}

// TestCheckRedirect_LaterHop: what counts is how the first request was sent,
// as net/http repeats its header at every hop.
func TestCheckRedirect_LaterHop(t *testing.T) {
	hop := func(scheme string) *http.Request {
		return &http.Request{URL: &url.URL{Scheme: scheme, Host: "h"}, Header: http.Header{"Authorization": {"Bearer x"}}}
	}
	if err := CheckRedirect(hop("http"), []*http.Request{hop("https"), hop("http")}); err == nil {
		t.Error("credentials first sent over https are repeated over http at the second hop")
	}
}

func TestDo_TooManyRedirects(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests > 50 {
			return
		}
		http.Redirect(w, r, "/"+strconv.Itoa(requests), http.StatusFound)
	}))
	defer srv.Close()
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Do(New(10*time.Second), req)
	if err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") || requests != 10 {
		t.Errorf("%d request(s), err = %v, want 10 and a refusal", requests, err)
	}
}

// TestDo_ErrorHasNoQuery: the URL a transport error prints is the one a
// redirect led to, and its query is a signature.
func TestDo_ErrorHasNoQuery(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	for _, tc := range []struct{ name, to, want string }{
		{"nothing listens", closed.URL + "/store?sig=hunter2", closed.URL + "/store"},
		{"not a URL", "http://reg.example/%zz?sig=hunter2", "no valid URL"},
	} {
		var hits int
		srv := server(t, false, 307, &tc.to, &hits)
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Do(New(10*time.Second), req)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", tc.name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error prints the query: %v", tc.name, err)
		}
		if tc.name == "nothing listens" && !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("the cause is lost: %v", err)
		}
	}
}

// TestDo_ErrorHasNoUserinfo: when a redirect is refused, net/http prints its
// Location as the server wrote it, password included.
func TestDo_ErrorHasNoUserinfo(t *testing.T) {
	var to string
	var hits int
	srv := server(t, true, 302, &to, &hits)
	// The same host name, or net/http drops the header and nothing is refused.
	host := srv.Listener.Addr().String()
	to = (&url.URL{Scheme: "http", User: url.UserPassword("robot", "hunter2"), Host: host, Path: "/store"}).String()
	c := New(10 * time.Second)
	c.Transport = srv.Client().Transport
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer x")
	_, err = Do(c, req)
	if err == nil || !strings.Contains(err.Error(), `"http://`+host+`/store": redirected from https`) {
		t.Errorf("err = %v, want a refusal that prints the URL without userinfo", err)
	}
}

func TestWithoutQuery_UnparsableURL(t *testing.T) {
	err := withoutQuery(&url.Error{Op: "Get", URL: "http://reg.example/%zz?sig=hunter2", Err: io.EOF})
	if strings.Contains(err.Error(), "hunter2") || !errors.Is(err, io.EOF) {
		t.Errorf("err = %v, want the cause and nothing of the URL", err)
	}
}
