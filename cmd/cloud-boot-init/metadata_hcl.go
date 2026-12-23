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
// block is a no-op (logged, not an error).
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
	setOverride(cmd, "cloudboot.plan", doc.Cloudboot.Plan)
	setOverride(cmd, "cloudboot.target", doc.Cloudboot.Target)
	setOverride(cmd, "cloudboot.cmdline", doc.Cloudboot.Cmdline)
	setOverride(cmd, "cloudboot.keymap", doc.Cloudboot.Keymap)
	setOverride(cmd, "cloudboot.menu", doc.Cloudboot.Menu)
	setOverride(cmd, "cloudboot.exit", doc.Cloudboot.Exit)
	if m := doc.Cloudboot.Metadata; m != nil {
		setOverride(cmd, "cloudboot.metadata.url", m.URL)
		setOverride(cmd, "cloudboot.metadata.token", m.Token)
	}
	return nil
}

// setOverride applies v to cmd[key] when v is non-empty, logging in
// the same shape as the JSON path. Empty values are left alone so an
// absent HCL attribute never clears a cmdline knob (the JSON path has
// the same behaviour: a missing JSON key never clears a cmd[] entry).
func setOverride(cmd map[string]string, key, v string) {
	if v == "" {
		return
	}
	old := cmd[key]
	cmd[key] = v
	switch {
	case old == "":
		log.Printf("metadata: %s=%q (was unset)", key, v)
	case old != v:
		log.Printf("metadata: %s=%q (overrides cmdline %q)", key, v, old)
	}
}
