package main

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureLog redirects the standard logger into a buffer for the
// duration of the test. The log line applyHCL2UserData emits when a
// user-data document carries no cloudboot block is the observable
// that distinguishes "present and empty" from "absent entirely", and
// a test that does not read it cannot catch a mutation on the
// presence check.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

const noBlockLog = "no `cloudboot` block in HCL2 user-data"

// TestApplyToNilReceiver pins the two nil guards on the HCL2 path:
// applyHCL2UserData short-circuits when the cloudboot block is absent,
// and applyTo is itself a no-op on a nil receiver. Without this test,
// mutating either guard only surfaced as a nil-deref panic read from
// the suite's plain output — mutsweep flagged it as "caught by PANIC",
// not a real assertion. recover+Errorf turns a panic into a FAIL line
// an assertion check can read, so the nil contract is held by a test
// rather than by luck.
func TestApplyToNilReceiver(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("applyTo on a nil *cloudbootBlock panicked: %v", r)
		}
	}()
	cmd := map[string]string{"cloudboot.plan": "pre-existing"}
	var cb *cloudbootBlock
	cb.applyTo(cmd)
	if cmd["cloudboot.plan"] != "pre-existing" {
		t.Errorf("nil receiver modified cmd: plan = %q", cmd["cloudboot.plan"])
	}
	if len(cmd) != 1 {
		t.Errorf("nil receiver added keys: cmd = %v", cmd)
	}
}

// TestApplyMetadataOverrides_HCL2Happy covers the HCL2 code path end
// to end: fetching, header detection, bounded evaluation and cmd map
// updates. The document has the full set of cloudboot knobs.
func TestApplyMetadataOverrides_HCL2Happy(t *testing.T) {
	logs := captureLog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `#guest-init

cloudboot {
  plan    = "registry.example.com/boot/production:latest"
  target  = "primary"
  keymap  = "fr-mac"
  menu    = "0"
  exit    = "reboot"
  cmdline = "ip=dhcp console=ttyS0"

  metadata {
    url   = "https://meta.internal/next"
    token = "sekrit"
  }
}

# guest-init-only attributes init must ignore:
hostname = "web-01"
`)
	}))
	defer srv.Close()

	cmd := map[string]string{"cloudboot.keymap": "us"}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), noBlockLog) {
		t.Errorf("no-block log emitted for a document carrying a cloudboot block: %s", logs.String())
	}

	want := map[string]string{
		"cloudboot.plan":           "registry.example.com/boot/production:latest",
		"cloudboot.target":         "primary",
		"cloudboot.keymap":         "fr-mac",
		"cloudboot.menu":           "0",
		"cloudboot.exit":           "reboot",
		"cloudboot.cmdline":        "ip=dhcp console=ttyS0",
		"cloudboot.metadata.url":   "https://meta.internal/next",
		"cloudboot.metadata.token": "sekrit",
	}
	for k, v := range want {
		if cmd[k] != v {
			t.Errorf("cmd[%q] = %q, want %q", k, cmd[k], v)
		}
	}
	// The bearer token must never land in the log — stdout, syslog
	// and the serial console are all readable by anyone on the box.
	if strings.Contains(logs.String(), "sekrit") {
		t.Errorf("bearer token leaked to log: %s", logs.String())
	}
}

// TestApplyMetadataOverrides_HCL2NoBlock is the forward-compat case:
// a valid HCL2 user-data that holds only guest-init attributes and no
// cloudboot block. Init logs a no-op and leaves cmd alone.
func TestApplyMetadataOverrides_HCL2NoBlock(t *testing.T) {
	logs := captureLog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `#guest-init

hostname = "web-01"
`)
	}))
	defer srv.Close()
	cmd := map[string]string{"cloudboot.plan": "pre-existing"}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	if cmd["cloudboot.plan"] != "pre-existing" {
		t.Errorf("plan unexpectedly modified: %q", cmd["cloudboot.plan"])
	}
	if !strings.Contains(logs.String(), noBlockLog) {
		t.Errorf("no-block log missing — presence check did not fire: %s", logs.String())
	}
}

// TestApplyMetadataOverrides_HCL2PartialBlock confirms that only the
// attributes a block carries are written; absent attributes never
// clear a cmdline knob.
func TestApplyMetadataOverrides_HCL2PartialBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `#guest-init

cloudboot {
  plan = "registry.example.com/boot/rescue:latest"
}
`)
	}))
	defer srv.Close()
	cmd := map[string]string{
		"cloudboot.plan":   "pre-existing",
		"cloudboot.keymap": "fr-mac",
	}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	if cmd["cloudboot.plan"] != "registry.example.com/boot/rescue:latest" {
		t.Errorf("plan not overridden: %q", cmd["cloudboot.plan"])
	}
	if cmd["cloudboot.keymap"] != "fr-mac" {
		t.Errorf("keymap wrongly cleared: %q", cmd["cloudboot.keymap"])
	}
}

// TestApplyMetadataOverrides_HCL2UnknownKey asserts that strict
// decoding refuses a typo inside the cloudboot block, so a bad
// attribute never lands on the machine as a silent miss.
func TestApplyMetadataOverrides_HCL2UnknownKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `#guest-init

cloudboot {
  plna = "typo"
}
`)
	}))
	defer srv.Close()
	err := applyMetadataOverrides(srv.URL, map[string]string{})
	if err == nil || !strings.Contains(err.Error(), "plna") {
		t.Errorf("expected error naming the typo, got %v", err)
	}
}

// TestApplyMetadataOverrides_HCL2Locals covers the shared evaluator's
// locals block: an attribute can be composed from a local, and the
// composed value lands on the cmdline. This proves init is using the
// bounded evaluator rather than a naive HCL body walker.
func TestApplyMetadataOverrides_HCL2Locals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `#guest-init

locals {
  registry = "registry.example.com/boot"
  version  = "6.6"
}

cloudboot {
  plan   = "${local.registry}/linux:${local.version}"
  target = "primary"
}
`)
	}))
	defer srv.Close()
	cmd := map[string]string{}
	if err := applyMetadataOverrides(srv.URL, cmd); err != nil {
		t.Fatal(err)
	}
	if cmd["cloudboot.plan"] != "registry.example.com/boot/linux:6.6" {
		t.Errorf("plan = %q", cmd["cloudboot.plan"])
	}
}

// TestHasHCL2Header asserts the header detection is stable: the
// #guest-init line with and without trailing whitespace is accepted;
// other first lines fall through to the JSON path.
func TestHasHCL2Header(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"#guest-init\nhostname = \"a\"\n", true},
		{"#guest-init  \n", true},
		{"#guest-init\r\n", true},
		{"#guest-init", true},
		{"{\"cloudboot\": {}}", false},
		{"#cloud-config\n", false},
		{"", false},
	} {
		if got := hasHCL2Header([]byte(tc.in)); got != tc.want {
			t.Errorf("hasHCL2Header(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
