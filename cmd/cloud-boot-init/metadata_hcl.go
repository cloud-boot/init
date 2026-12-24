package main

// HCL2 user-data support alongside the JSON form.
//
// guest-init's user-data is an HCL2 document whose first line is
// "#guest-init" (an HCL comment, so the document stays valid HCL).
// When init's cloudboot.metadata.url endpoint serves such a document
// instead of JSON, init still wants to read its own knobs — plan,
// target, cmdline, keymap, menu, exit, metadata.{url,token} — from
// a dedicated `cloudboot { ... }` block. guest-init's own schema is
// expected to ignore that block; init's schema here ignores every
// top-level item that is not the cloudboot block (hostname, user,
// file, run, locals, ...).
//
// The document is evaluated through the shared bounded evaluator
// cloud-boot/hcl2eval: total evaluation budget, per-value caps,
// guarded functions, refused huge number exponents, locals evaluated
// in dependency order. A user-data document is less trusted than a
// cosign-signed plan, so it is parsed with the same bounds guest-init
// applies.

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/hashicorp/hcl/v2"

	"github.com/cloud-boot/hcl2eval/pkg/hcl2eval"
)

// hcl2Header is the mandatory first line of an HCL2 user-data document.
// Shared with guest-init's own parser, kept in sync by convention.
const hcl2Header = "#guest-init"

// hasHCL2Header reports whether b starts with the #guest-init line.
func hasHCL2Header(b []byte) bool {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	return strings.TrimRight(string(line), " \t\r") == hcl2Header
}

// userData is the document schema init decodes. Every top-level item
// that is not the cloudboot block is swallowed by Remain so this init
// can read a user-data document produced for guest-init without
// refusing hostname/user/file/run attributes it does not care about.
type userData struct {
	Cloudboot *cloudbootBlock `hcl:"cloudboot,block"`
	Remain    hcl.Body        `hcl:",remain"`
}

// cloudbootBlock mirrors the JSON `cloudboot` map: each attribute is
// one cmdline knob. Attributes are optional so partial documents are
// allowed. Unknown attributes inside the block are refused by the
// evaluator — strict decoding is deliberate, so a typo cannot
// silently leave a knob unset.
type cloudbootBlock struct {
	Plan     string         `hcl:"plan,optional"`
	Target   string         `hcl:"target,optional"`
	Cmdline  string         `hcl:"cmdline,optional"`
	Keymap   string         `hcl:"keymap,optional"`
	Menu     string         `hcl:"menu,optional"`
	Exit     string         `hcl:"exit,optional"`
	Metadata *metadataBlock `hcl:"metadata,block"`
}

// metadataBlock carries the nested metadata.{url,token} knobs. HCL2
// attribute names cannot contain a dot, so the JSON keys
// `metadata.url` / `metadata.token` are expressed as a nested block.
type metadataBlock struct {
	URL   string `hcl:"url,optional"`
	Token string `hcl:"token,optional"`
}

// errNoCloudbootBlock is returned when the document decodes cleanly
// but holds no cloudboot block. Non-fatal: the caller logs and moves on.
var errNoCloudbootBlock = errors.New("no cloudboot block")

// applyHCL2UserData decodes body as an HCL2 user-data document and
// applies its cloudboot block to cmd. A document with no cloudboot
// block is a no-op (logged, not an error). The presence check writes
// an observable log line, and applyTo also no-ops on a nil receiver —
// two independent guards, each held by a dedicated test, so a mutation
// on either one surfaces as an assertion FAIL and not a panic trace.
func applyHCL2UserData(body []byte, cmd map[string]string) error {
	var doc userData
	err := hcl2eval.Load(body, &doc, hcl2eval.Options{
		Filename:    "user-data",
		ErrorPrefix: "metadata",
	})
	if err != nil {
		return fmt.Errorf("parse HCL2: %w", err)
	}
	if doc.Cloudboot == nil {
		log.Printf("metadata: no `cloudboot` block in HCL2 user-data — nothing to override")
		return nil
	}
	doc.Cloudboot.applyTo(cmd)
	return nil
}

// applyTo writes every non-empty knob of cb into cmd. A nil receiver
// is a no-op: the call site in applyHCL2UserData already short-circuits
// on a missing cloudboot block, but TestApplyToNilReceiver pins the
// contract so a mutation on either guard turns into a FAIL from an
// explicit t.Errorf, not a panic read from the suite's plain output.
func (cb *cloudbootBlock) applyTo(cmd map[string]string) {
	if cb == nil {
		return
	}
	setOverride(cmd, "cloudboot.plan", cb.Plan)
	setOverride(cmd, "cloudboot.target", cb.Target)
	setOverride(cmd, "cloudboot.cmdline", cb.Cmdline)
	setOverride(cmd, "cloudboot.keymap", cb.Keymap)
	setOverride(cmd, "cloudboot.menu", cb.Menu)
	setOverride(cmd, "cloudboot.exit", cb.Exit)
	if m := cb.Metadata; m != nil {
		setOverride(cmd, "cloudboot.metadata.url", m.URL)
		setOverride(cmd, "cloudboot.metadata.token", m.Token)
	}
}

// setOverride applies v to cmd[key] when v is non-empty, logging in
// the same shape as the JSON path. Empty values are left alone so an
// absent HCL attribute never clears a cmdline knob (the JSON path has
// the same behaviour: a missing JSON key never clears a cmd[] entry).
// Values for secret keys are redacted in the log line so a bearer
// token never reaches stdout, syslog or the serial console.
func setOverride(cmd map[string]string, key, v string) {
	if v == "" {
		return
	}
	old := cmd[key]
	cmd[key] = v
	switch {
	case old == "":
		log.Printf("metadata: %s=%s (was unset)", key, logValue(key, v))
	case old != v:
		log.Printf("metadata: %s=%s (overrides cmdline %s)", key, logValue(key, v), logValue(key, old))
	}
}

// isSecretKey reports whether a cmdline knob's value is sensitive and
// must not be written to the log. Covers the four secret surfaces
// init exposes on the cmdline today:
//   - cloudboot.metadata.token              (bearer, metadata.go:69)
//   - cloudboot.openstack.app-cred-secret   (Keystone appcred, main.go:178)
//   - cloudboot.disk.luks-passphrase        (disk_fs_linux.go:87)
//   - any future *password knob
//
// The match is on the trailing word of the key, so hyphenated
// variants (`app-cred-secret`, `luks-passphrase`) are covered too.
// Over-redaction of an unrelated knob ending in these words is a log
// noise hole, not a security hole, so the predicate stays wide.
// Adding a new secret knob means extending this one predicate.
func isSecretKey(key string) bool {
	switch {
	case strings.HasSuffix(key, "token"),
		strings.HasSuffix(key, "secret"),
		strings.HasSuffix(key, "passphrase"),
		strings.HasSuffix(key, "password"):
		return true
	}
	return false
}

// logValue renders v for a log line, redacting the value when key is
// a secret knob. Non-secret values are quoted with %q so the existing
// log shape is preserved.
func logValue(key, v string) string {
	if isSecretKey(key) {
		return "<redacted>"
	}
	return fmt.Sprintf("%q", v)
}
