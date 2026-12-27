package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestApplyMetadataOverrides_Happy verifies the JSON document
// at the metadata URL gets its `cloudboot` block applied as
// cmdline overrides — both setting unset keys and overwriting
// existing ones.
func TestApplyMetadataOverrides_Happy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{
		  "cloudboot": {
		    "plan":   "registry.example.com/boot/production:latest",
		    "target": "primary",
		    "keymap": "fr-mac"
		  },
		  "ignored":  "non-cloudboot keys are fine"
		}`)
	}))
	defer srv.Close()

	cmd := map[string]string{
		"cloudboot.keymap": "us", // will be overridden by metadata
	}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	if cmd["cloudboot.plan"] != "registry.example.com/boot/production:latest" {
		t.Errorf("plan = %q", cmd["cloudboot.plan"])
	}
	if cmd["cloudboot.target"] != "primary" {
		t.Errorf("target = %q", cmd["cloudboot.target"])
	}
	if cmd["cloudboot.keymap"] != "fr-mac" {
		t.Errorf("keymap = %q (override from us not applied)", cmd["cloudboot.keymap"])
	}
}

// TestApplyMetadataOverrides_BearerAuth confirms the
// cloudboot.metadata.token= cmdline knob is forwarded as a
// Bearer header — for private metadata endpoints behind a proxy.
func TestApplyMetadataOverrides_BearerAuth(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		fmt.Fprint(w, `{"cloudboot":{}}`)
	}))
	defer srv.Close()

	cmd := map[string]string{"cloudboot.metadata.token": "sekrit"}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer sekrit" {
		t.Errorf("Authorization header = %q, want Bearer sekrit", gotAuth)
	}
}

// TestApplyMetadataOverrides_NoCloudbootBlock should no-op cleanly
// when the JSON has no `cloudboot` key — typical of a generic
// metadata endpoint that also serves to other consumers.
func TestApplyMetadataOverrides_NoCloudbootBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"other": "stuff"}`)
	}))
	defer srv.Close()
	cmd := map[string]string{"cloudboot.plan": "pre-existing"}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	if cmd["cloudboot.plan"] != "pre-existing" {
		t.Errorf("plan unexpectedly modified: %q", cmd["cloudboot.plan"])
	}
}

// TestApplyMetadataOverrides_HTTPError surfaces 404/500 as errors
// so the caller can log + degrade gracefully.
func TestApplyMetadataOverrides_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no such instance", http.StatusNotFound)
	}))
	defer srv.Close()
	err := applyMetadataOverrides(srv.URL, map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("expected 404 error, got %v", err)
	}
}

// TestApplyMetadataOverrides_JSONRedactsSecretValues pins the JSON
// path's override log against the three secret-valued cmdline knobs
// init exposes today: cloudboot.metadata.token (bearer),
// cloudboot.openstack.app-cred-secret (Keystone appcred),
// cloudboot.disk.luks-passphrase (LUKS unlock). The JSON `cloudboot`
// object accepts arbitrary keys, so any of these can be pushed
// through the metadata endpoint — the log must redact them.
func TestApplyMetadataOverrides_JSONRedactsSecretValues(t *testing.T) {
	logs := captureLog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"cloudboot":{
		  "metadata.token":           "tok-bearer-42",
		  "openstack.app-cred-secret": "ks-secret-7",
		  "disk.luks-passphrase":     "luks-pass-99",
		  "target":                   "primary"
		}}`)
	}))
	defer srv.Close()

	cmd := map[string]string{"cloudboot.openstack.app-cred-secret": "old-secret"}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"tok-bearer-42", "ks-secret-7", "luks-pass-99", "old-secret"} {
		if strings.Contains(logs.String(), leak) {
			t.Errorf("secret %q leaked to log: %s", leak, logs.String())
		}
	}
	// Non-secret knob is still visible so operators can audit cmdline
	// changes — redaction is scoped to secret-shaped keys.
	if !strings.Contains(logs.String(), `"primary"`) {
		t.Errorf("non-secret override not logged: %s", logs.String())
	}
}

// TestApplyMetadataOverrides_Cosign pins who decides whether a metadata
// document may set cloudboot.cosign: the image's command line, through
// cloudboot.metadata.cosign, and never the document itself. The other
// keys of the document apply in every case.
func TestApplyMetadataOverrides_Cosign(t *testing.T) {
	const (
		ignored = " ignored: the image's command line does not set cloudboot.metadata.cosign=allow"
		weaker  = "weakens signature verification"
		knob    = "metadata: WARNING: metadata.cosign="
	)
	for _, tc := range []struct {
		name string
		knob string // cloudboot.metadata.cosign on the command line
		mode string // cloudboot.cosign on the command line
		doc  string // keys of the document, besides target
		want string // cloudboot.cosign afterwards
		logs []string
		not  []string
	}{
		{"off, by default", "", "", `"cosign":"off"`, "", []string{`WARNING: cosign="off"` + ignored}, []string{weaker, knob}},
		{"warn, by default", "", "enforce", `"cosign":"warn"`, "enforce", []string{`WARNING: cosign="warn"` + ignored}, []string{weaker, knob}},
		{"enforce, by default", "", "warn", `"cosign":"enforce"`, "warn", []string{`WARNING: cosign="enforce"` + ignored}, []string{weaker, knob}},
		{"off, ignore", "ignore", "enforce", `"cosign":"off"`, "enforce", []string{ignored}, []string{weaker, knob}},
		{"off, unknown value", "Allow", "enforce", `"cosign":"off"`, "enforce", []string{ignored}, []string{weaker, knob}},
		{"off, allow", "allow", "enforce", `"cosign":"off"`, "off", []string{weaker}, []string{ignored, knob}},
		{"warn, allow", "allow", "", `"cosign":"warn"`, "warn", []string{weaker}, []string{ignored, knob}},
		{"enforce, allow", "allow", "off", `"cosign":"enforce"`, "enforce", nil, []string{weaker, ignored, knob}},
		{"the document cannot allow itself", "", "enforce", `"metadata.cosign":"allow","cosign":"off"`, "enforce", []string{ignored, knob + `"allow" ignored`}, []string{weaker}},
		{"nor change what the image allows", "allow", "enforce", `"metadata.cosign":"ignore"`, "enforce", []string{knob + `"ignore" ignored`}, []string{weaker, ignored}},
		{"no cosign key", "", "enforce", `"menu":"0"`, "enforce", nil, []string{weaker, ignored, knob}},
		{"off for another key", "", "enforce", `"menu":"off"`, "enforce", nil, []string{weaker, ignored, knob}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"cloudboot":{"target":"primary",%s}}`, tc.doc)
			}))
			defer srv.Close()

			cmd := map[string]string{}
			if tc.knob != "" {
				cmd["cloudboot.metadata.cosign"] = tc.knob
			}
			if tc.mode != "" {
				cmd["cloudboot.cosign"] = tc.mode
			}
			if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
				t.Fatal(err)
			}
			if got := cmd["cloudboot.cosign"]; got != tc.want {
				t.Errorf("cloudboot.cosign = %q, want %q", got, tc.want)
			}
			if got := cmd["cloudboot.metadata.cosign"]; got != tc.knob {
				t.Errorf("cloudboot.metadata.cosign = %q, want %q", got, tc.knob)
			}
			if got := cmd["cloudboot.target"]; got != "primary" {
				t.Errorf("cloudboot.target = %q, want primary", got)
			}
			for _, s := range tc.logs {
				if !strings.Contains(logs.String(), s) {
					t.Errorf("log misses %q: %s", s, logs.String())
				}
			}
			for _, s := range tc.not {
				if strings.Contains(logs.String(), s) {
					t.Errorf("log holds %q: %s", s, logs.String())
				}
			}
		})
	}
}

// TestApplyMetadataOverrides_BadJSON returns a parse error rather
// than crashing or silently swallowing bytes.
func TestApplyMetadataOverrides_BadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html>not json</html>`)
	}))
	defer srv.Close()
	err := applyMetadataOverrides(srv.URL, map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "parse JSON") {
		t.Errorf("expected parse-JSON error, got %v", err)
	}
}
