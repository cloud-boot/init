package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSecretsStayEncrypted: neither the application credential nor the
// metadata token follows a redirect from https to http.
func TestSecretsStayEncrypted(t *testing.T) {
	received := 0
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received++ }))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	// Both clients use the default transport, which has to trust the server.
	prev := http.DefaultTransport
	http.DefaultTransport = secure.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = prev })

	_, keystone := fetchKeystoneToken(secure.URL, "id", "x")
	metadata := applyMetadataOverrides(secure.URL, map[string]string{"cloudboot.metadata.token": "x"})
	for name, err := range map[string]error{"keystone": keystone, "metadata": metadata} {
		if err == nil || !strings.Contains(err.Error(), "the credentials are not sent there") {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
	if received != 0 {
		t.Errorf("%d request(s) sent over http", received)
	}
}
