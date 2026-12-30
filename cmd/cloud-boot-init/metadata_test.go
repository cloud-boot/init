package main

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// setCosignKey points cosignKeyPath at a file that exists or not.
func setCosignKey(t *testing.T, present bool) {
	t.Helper()
	old := cosignKeyPath
	t.Cleanup(func() { cosignKeyPath = old })
	cosignKeyPath = filepath.Join(t.TempDir(), "cosign.pub")
	if !present {
		return
	}
	if err := os.WriteFile(cosignKeyPath, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestApplyMetadataOverrides_Unsigned pins who decides whether a metadata
// document may set image, an empty plan, cmdline or insecure on an image that
// holds a Cosign key: that image's command line, never the document. Both
// document forms are covered.
func TestApplyMetadataOverrides_Unsigned(t *testing.T) {
	const (
		plan     = "cloudboot.plan"
		image    = "cloudboot.image"
		cmdline  = "cloudboot.cmdline"
		insecure = "cloudboot.insecure"
		okImage  = "cloudboot.metadata.image"
		okCmd    = "cloudboot.metadata.cmdline"
		okHTTP   = "cloudboot.metadata.insecure"

		needs     = " ignored: the image holds a Cosign key and its command line does not set "
		onlyImage = " ignored: only the image's command line can set it"
	)
	type m = map[string]string
	hclDoc := func(attrs string) string {
		return "#guest-init\ncloudboot {\n  target = \"primary\"\n  " + attrs + "\n}\n"
	}
	jsonDoc := func(keys string) string {
		return `{"cloudboot":{"target":"primary",` + keys + `}}`
	}
	for _, tc := range []struct {
		name string
		key  bool
		cmd  m
		doc  string
		want m      // settings afterwards, besides target
		log  string // the only warning, "" for none
	}{
		{"image", true, m{plan: "p"}, jsonDoc(`"image":"i"`), m{plan: "p"}, `image="i"` + needs + okImage + "=allow"},
		{"image replaces image", true, m{image: "old"}, jsonDoc(`"image":"i"`), m{image: "old"}, `image="i"` + needs + okImage + "=allow"},
		{"image, ignore", true, m{okImage: "ignore"}, jsonDoc(`"image":"i"`), m{okImage: "ignore"}, `image="i"` + needs + okImage + "=allow"},
		{"image, unknown value", true, m{okImage: "Allow"}, jsonDoc(`"image":"i"`), m{okImage: "Allow"}, `image="i"` + needs + okImage + "=allow"},
		{"image, cmdline allowed", true, m{okCmd: "allow"}, jsonDoc(`"image":"i"`), m{okCmd: "allow"}, `image="i"` + needs + okImage + "=allow"},
		{"image, allowed", true, m{okImage: "allow"}, jsonDoc(`"image":"i"`), m{okImage: "allow", image: "i"}, ""},
		{"image, no key", false, m{}, jsonDoc(`"image":"i"`), m{image: "i"}, ""},

		{"empty plan", true, m{plan: "p", image: "i"}, jsonDoc(`"plan":""`), m{plan: "p", image: "i"}, `plan=""` + needs + okImage + "=allow"},
		{"empty plan, allowed", true, m{plan: "p", okImage: "allow"}, jsonDoc(`"plan":""`), m{plan: "", okImage: "allow"}, ""},
		{"empty plan, no key", false, m{plan: "p"}, jsonDoc(`"plan":""`), m{plan: ""}, ""},
		{"other plan", true, m{plan: "p"}, jsonDoc(`"plan":"q"`), m{plan: "q"}, ""},

		{"cmdline", true, m{cmdline: "old"}, jsonDoc(`"cmdline":"new"`), m{cmdline: "old"}, `cmdline="new"` + needs + okCmd + "=allow"},
		{"empty cmdline", true, m{cmdline: "old"}, jsonDoc(`"cmdline":""`), m{cmdline: "old"}, `cmdline=""` + needs + okCmd + "=allow"},
		{"cmdline, unknown value", true, m{okCmd: "1"}, jsonDoc(`"cmdline":"new"`), m{okCmd: "1"}, `cmdline="new"` + needs + okCmd + "=allow"},
		{"cmdline, other case", true, m{okCmd: "Allow"}, jsonDoc(`"cmdline":"new"`), m{okCmd: "Allow"}, `cmdline="new"` + needs + okCmd + "=allow"},
		{"cmdline, image allowed", true, m{okImage: "allow"}, jsonDoc(`"cmdline":"new"`), m{okImage: "allow"}, `cmdline="new"` + needs + okCmd + "=allow"},
		{"cmdline, allowed", true, m{okCmd: "allow", cmdline: "old"}, jsonDoc(`"cmdline":"new"`), m{okCmd: "allow", cmdline: "new"}, ""},
		{"cmdline, no key", false, m{}, jsonDoc(`"cmdline":"new"`), m{cmdline: "new"}, ""},

		{"insecure", true, m{}, jsonDoc(`"insecure":"1"`), m{}, `insecure="1"` + needs + okHTTP + "=allow"},
		{"insecure off", true, m{insecure: "1"}, jsonDoc(`"insecure":"0"`), m{insecure: "1"}, `insecure="0"` + needs + okHTTP + "=allow"},
		{"insecure, ignore", true, m{okHTTP: "ignore"}, jsonDoc(`"insecure":"1"`), m{okHTTP: "ignore"}, `insecure="1"` + needs + okHTTP + "=allow"},
		{"insecure, other case", true, m{okHTTP: "Allow"}, jsonDoc(`"insecure":"1"`), m{okHTTP: "Allow"}, `insecure="1"` + needs + okHTTP + "=allow"},
		{"insecure, others allowed", true, m{okImage: "allow", okCmd: "allow"}, jsonDoc(`"insecure":"1"`), m{okImage: "allow", okCmd: "allow"}, `insecure="1"` + needs + okHTTP + "=allow"},
		{"insecure, allowed", true, m{okHTTP: "allow"}, jsonDoc(`"insecure":"1"`), m{okHTTP: "allow", insecure: "1"}, ""},
		{"insecure, no key", false, m{}, jsonDoc(`"insecure":"1"`), m{insecure: "1"}, ""},
		{"image, insecure allowed", true, m{okHTTP: "allow"}, jsonDoc(`"image":"i"`), m{okHTTP: "allow"}, `image="i"` + needs + okImage + "=allow"},
		{"cmdline, insecure allowed", true, m{okHTTP: "allow"}, jsonDoc(`"cmdline":"new"`), m{okHTTP: "allow"}, `cmdline="new"` + needs + okCmd + "=allow"},

		{"the document cannot allow insecure", true, m{}, jsonDoc(`"metadata.insecure":"allow"`), m{}, `metadata.insecure="allow"` + onlyImage},
		{"the document cannot allow image", true, m{}, jsonDoc(`"metadata.image":"allow"`), m{}, `metadata.image="allow"` + onlyImage},
		{"the document cannot allow cmdline", true, m{}, jsonDoc(`"metadata.cmdline":"allow"`), m{}, `metadata.cmdline="allow"` + onlyImage},
		{"nor without a key", false, m{}, jsonDoc(`"metadata.cmdline":"allow"`), m{}, `metadata.cmdline="allow"` + onlyImage},
		{"empty dns", true, m{"cloudboot.dns": "1.1.1.1", okImage: "allow", okCmd: "allow", okHTTP: "allow"}, jsonDoc(`"dns":""`), m{"cloudboot.dns": "1.1.1.1", okImage: "allow", okCmd: "allow", okHTTP: "allow"}, `dns="" ignored: the image holds a Cosign key and an empty value would let the plan choose the resolvers`},
		{"empty dns, no key", false, m{"cloudboot.dns": "1.1.1.1"}, jsonDoc(`"dns":""`), m{"cloudboot.dns": ""}, ""},
		{"other dns", true, m{"cloudboot.dns": "1.1.1.1"}, jsonDoc(`"dns":"9.9.9.9"`), m{"cloudboot.dns": "9.9.9.9"}, ""},
		{"another empty key", true, m{"cloudboot.menu": "1"}, jsonDoc(`"menu":""`), m{"cloudboot.menu": ""}, ""},

		{"HCL2 cmdline", true, m{cmdline: "old"}, hclDoc(`cmdline = "new"`), m{cmdline: "old"}, `cmdline="new"` + needs + okCmd + "=allow"},
		{"HCL2 cmdline, allowed", true, m{okCmd: "allow"}, hclDoc(`cmdline = "new"`), m{okCmd: "allow", cmdline: "new"}, ""},
		{"HCL2 cmdline, no key", false, m{}, hclDoc(`cmdline = "new"`), m{cmdline: "new"}, ""},
		{"HCL2 empty values", true, m{plan: "p", cmdline: "old"}, hclDoc("plan = \"\"\n  cmdline = \"\""), m{plan: "p", cmdline: "old"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setCosignKey(t, tc.key)
			logs := captureLog(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, tc.doc)
			}))
			defer srv.Close()

			if err := applyMetadataOverrides(srv.URL, tc.cmd); err != nil {
				t.Fatal(err)
			}
			tc.want["cloudboot.target"] = "primary"
			if !maps.Equal(tc.cmd, tc.want) {
				t.Errorf("settings = %q, want %q", tc.cmd, tc.want)
			}
			warnings := 0
			if tc.log != "" {
				warnings = 1
			}
			if got := strings.Count(logs.String(), "WARNING"); got != warnings {
				t.Errorf("%d warnings, want %d: %s", got, warnings, logs.String())
			}
			if !strings.Contains(logs.String(), tc.log) {
				t.Errorf("log misses %q: %s", tc.log, logs.String())
			}
		})
	}
}

// TestCosignKeyPath pins the path cloud-boot-build writes the key to: with
// any other default, init would find no key and verify nothing.
func TestCosignKeyPath(t *testing.T) {
	if want := "/etc/cosign.pub"; cosignKeyPath != want {
		t.Errorf("cosignKeyPath = %q, want %q", cosignKeyPath, want)
	}
}

// TestMetadataPolicyUnreadableKey: a key whose presence cannot be
// established counts as present.
func TestMetadataPolicyUnreadableKey(t *testing.T) {
	setCosignKey(t, true)
	cosignKeyPath = filepath.Join(cosignKeyPath, "below-a-file")
	if p := metadataPolicyOf(map[string]string{}); p.image || p.cmdline || p.insecure {
		t.Errorf("policy = %+v, want image, cmdline and insecure refused", p)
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
