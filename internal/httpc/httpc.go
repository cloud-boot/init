// Package httpc holds what every HTTP client of cloud-boot-init shares: which
// redirects it follows, and what its errors print.
package httpc

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxRedirects is the limit net/http applies when no CheckRedirect is set.
const maxRedirects = 10

// New returns a client that gives up after timeout and follows redirects as
// CheckRedirect allows.
func New(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: CheckRedirect}
}

// CheckRedirect refuses to repeat over http what was sent over https: an
// Authorization header, which net/http keeps for the same host name whatever
// the scheme, or a body, which it repeats on a 307 or 308 to any host. A
// redirect to http that carries neither is followed, such as one to a blob
// store on another host.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if via[0].URL.Scheme != "https" || req.URL.Scheme == "https" {
		return nil
	}
	if req.Header.Get("Authorization") != "" || req.Body != nil {
		return fmt.Errorf("redirected from https to %s://%s: the credentials are not sent there", req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// Do sends req through c. The URL in its error is the one that failed, after
// any redirect, reduced to its scheme, host and path: the query of a blob store
// is a signature, good for downloading the blob, and a Location can carry a
// password.
func Do(c *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := c.Do(req)
	if err == nil {
		return resp, nil
	}
	return nil, withoutQuery(err)
}

// withoutQuery keeps only the scheme, host and path of the URL err prints. The
// cause stays reachable by errors.Is and errors.As.
func withoutQuery(err error) error {
	// net/http documents that every error of Do is a *url.Error.
	ue := &url.Error{Op: "HTTP request", Err: err}
	_ = errors.As(err, &ue)
	u, perr := url.Parse(ue.URL)
	if perr != nil {
		u = &url.URL{} // nothing in it can be told apart from a secret
	}
	ue.URL = (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
	// net/http quotes a Location it cannot parse, query included, in an error
	// that has no type.
	if strings.HasPrefix(fmt.Sprint(ue.Err), "failed to parse Location header") {
		ue.Err = errors.New("the redirect's Location is no valid URL")
	}
	return ue
}
