//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloud-boot/init/internal/plan"
)

// TestInjectBootFacts_HappyPath exercises the full injectBootFacts
// pipeline on a temp directory: writes boot-facts.json, wraps it as
// a cpio.gz, concats it onto an initrd stub, and returns the enriched
// initrd path. Nil netCfg and lldpFacts are the degraded-boot path
// bootfacts.Build already handles, so the test uses those.
func TestInjectBootFacts_HappyPath(t *testing.T) {
	dir := t.TempDir()
	iPath := filepath.Join(dir, "initrd")
	if err := os.WriteFile(iPath, []byte("ORIG"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := &plan.Target{Name: "node-42"}
	joined, err := injectBootFacts(target, nil, nil, map[string]string{}, dir, iPath)
	if err != nil {
		t.Fatalf("injectBootFacts: %v", err)
	}
	if joined == "" {
		t.Fatal("joined path empty")
	}
	if _, err := os.Stat(joined); err != nil {
		t.Fatalf("stat joined: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "boot-facts.json")); err != nil {
		t.Fatalf("boot-facts.json missing: %v", err)
	}
}

// TestInjectBootFacts_WriteFileError pins the guard at main.go:358
// (bootfacts.WriteFile): when downloadDir is a regular file rather
// than a directory, filepath.Join(downloadDir, "boot-facts.json")
// resolves to a path whose parent is not a directory and os.WriteFile
// returns ENOTDIR. The guard must surface that error wrapped as
// "write boot-facts: ...", otherwise the function would proceed with
// an un-written docPath and fail later in wrapAsCpioGz with a
// confusing ENOENT instead.
func TestInjectBootFacts_WriteFileError(t *testing.T) {
	dir := t.TempDir()
	notADir := filepath.Join(dir, "regular-file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	iPath := filepath.Join(dir, "initrd")
	if err := os.WriteFile(iPath, []byte("ORIG"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := &plan.Target{Name: "node-42"}
	_, err := injectBootFacts(target, nil, nil, map[string]string{}, notADir, iPath)
	if err == nil {
		t.Fatal("expected error from bootfacts.WriteFile under not-a-directory downloadDir")
	}
	if !strings.Contains(err.Error(), "write boot-facts") {
		t.Fatalf("err = %v, want wrap prefix \"write boot-facts\"", err)
	}
}

// TestInjectBootFacts_WrapError pins the wrapAsCpioGz guard at main.go.
// A directory pre-created at the boot-facts.cpio.gz path makes os.Create
// inside wrapAsCpioGz fail after bootfacts.WriteFile has already landed.
func TestInjectBootFacts_WrapError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "boot-facts.cpio.gz"), 0o755); err != nil {
		t.Fatal(err)
	}
	iPath := filepath.Join(dir, "initrd")
	if err := os.WriteFile(iPath, []byte("ORIG"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := &plan.Target{Name: "node-42"}
	_, err := injectBootFacts(target, nil, nil, map[string]string{}, dir, iPath)
	if err == nil {
		t.Fatal("expected error from wrapAsCpioGz when its out path is a directory")
	}
	if !strings.Contains(err.Error(), "wrap boot-facts") {
		t.Fatalf("err = %v, want wrap prefix \"wrap boot-facts\"", err)
	}
}

// TestInjectBootFacts_ConcatError pins the concat guard at main.go.
// A directory pre-created at the initrd.with-facts path makes os.Create
// inside concat fail after wrapAsCpioGz has already produced the archive.
func TestInjectBootFacts_ConcatError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "initrd.with-facts"), 0o755); err != nil {
		t.Fatal(err)
	}
	iPath := filepath.Join(dir, "initrd")
	if err := os.WriteFile(iPath, []byte("ORIG"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := &plan.Target{Name: "node-42"}
	_, err := injectBootFacts(target, nil, nil, map[string]string{}, dir, iPath)
	if err == nil {
		t.Fatal("expected error from concat when its dst path is a directory")
	}
	if !strings.Contains(err.Error(), "concat boot-facts") {
		t.Fatalf("err = %v, want wrap prefix \"concat boot-facts\"", err)
	}
}
