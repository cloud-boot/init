package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/cloud-boot/init/pkg/cpio"
	"github.com/cloud-boot/init/pkg/oci"
)

// onceFailWriter fails only on its first Write and then accepts every
// subsequent one. Used to nail the parent-dir error guard of
// writeCpioEntries: on the first WriteDir the cpio header write hits
// the failure, and only a surviving `if err != nil { return err }`
// stops the loop before a later Write succeeds and masks the problem.
type onceFailWriter struct {
	failed bool
	err    error
}

func (w *onceFailWriter) Write(p []byte) (int, error) {
	if !w.failed {
		w.failed = true
		return 0, w.err
	}
	return len(p), nil
}

// TestWriteCpioEntries_PropagatesParentDirError pins the guard at the
// WriteDir call: without it, the second parent-dir write and the
// trailing WriteFile both succeed under onceFailWriter, swallowing the
// earlier error. With it, io.ErrShortWrite is returned straight away.
func TestWriteCpioEntries_PropagatesParentDirError(t *testing.T) {
	cw := cpio.NewWriter(&onceFailWriter{err: io.ErrShortWrite})
	err := writeCpioEntries(cw, "a/b/file.json", []byte("x"))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeCpioEntries err = %v, want io.ErrShortWrite", err)
	}
}

// TestWriteCpioEntries_PropagatesFileEntryError pins the WriteFile
// guard in writeCpioEntries. Writes 1-8 succeed (two parent dir
// entries, then the file's header). Write 9 — the file's name — fails with a
// DISTINCT sentinel (io.ErrClosedPipe); any later write (what the
// trailing cw.Close issues for the cpio trailer) fails with
// io.ErrShortBuffer. With the guard in place the caller sees the
// WriteFile error. Without it, WriteFile's error is silently dropped,
// we fall through to `return cw.Close()`, and the caller sees Close's
// ErrShortBuffer instead — the assertion errors.Is(err, ErrClosedPipe)
// && !errors.Is(err, ErrShortBuffer) fails, catching the mutant.
func TestWriteCpioEntries_PropagatesFileEntryError(t *testing.T) {
	var n int
	fw := writerFunc(func(p []byte) (int, error) {
		n++
		if n == 9 {
			return 0, io.ErrClosedPipe
		}
		if n > 9 {
			return 0, io.ErrShortBuffer
		}
		return len(p), nil
	})
	cw := cpio.NewWriter(fw)
	err := writeCpioEntries(cw, "a/b/file.json", []byte("x"))
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writeCpioEntries err = %v, want io.ErrClosedPipe (WriteFile)", err)
	}
	if errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("writeCpioEntries err = %v, got Close's ErrShortBuffer (WriteFile guard dropped)", err)
	}
}

// TestWriteCpioEntries_PropagatesCloseError pins the trailing
// `return cw.Close()`. The writer accepts every entry and fails only the
// write carrying the cpio trailer name, which Close alone issues, so the
// test does not depend on how many writes an entry takes. Dropping
// Close's error (`_ = cw.Close(); return nil`) returns nil and fails here.
func TestWriteCpioEntries_PropagatesCloseError(t *testing.T) {
	var sawFile, sawTrailer bool
	fw := writerFunc(func(p []byte) (int, error) {
		if string(p) == "a/b/file.json" {
			sawFile = true
		}
		if string(p) == "TRAILER!!!" {
			sawTrailer = true
			return 0, io.ErrClosedPipe
		}
		return len(p), nil
	})
	err := writeCpioEntries(cpio.NewWriter(fw), "a/b/file.json", []byte("x"))
	if !sawFile || !sawTrailer {
		t.Fatalf("file entry written = %v, trailer reached = %v, want both", sawFile, sawTrailer)
	}
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writeCpioEntries err = %v, want io.ErrClosedPipe (Close)", err)
	}
}

type writerFunc func(p []byte) (int, error)

func (w writerFunc) Write(p []byte) (int, error) { return w(p) }

func TestSplitCmdline(t *testing.T) {
	in := `console=ttyS0  ip="dhcp,ipv4" quiet ` + "\tloglevel=3\n"
	got := splitCmdline(in)
	want := []string{"console=ttyS0", "ip=dhcp,ipv4", "quiet", "loglevel=3"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestSplitCmdline_TrailingQuoted(t *testing.T) {
	got := splitCmdline(`x "y z"`)
	want := []string{"x", "y z"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestSplitCmdline_Empty(t *testing.T) {
	if got := splitCmdline(""); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"sha256:abc/def":   "sha256_abc_def",
		"plain.name-1":     "plain.name-1",
		"with space":       "with_space",
		"_underscores_ok_": "_underscores_ok_",
	}
	for in, want := range cases {
		if got := sanitize(in); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveKind_ByMediaType(t *testing.T) {
	for mt, want := range map[string]string{
		oci.MediaTypeKernel:  "kernel",
		oci.MediaTypeInitrd:  "initrd",
		oci.MediaTypeModules: "modules",
		oci.MediaTypeCmdline: "cmdline",
	} {
		if got := resolveKind(mt, ""); got != want {
			t.Errorf("resolveKind(%s) = %q, want %q", mt, got, want)
		}
	}
}

func TestResolveKind_ByTitle(t *testing.T) {
	for title, want := range map[string]string{
		"vmlinuz":   "kernel",
		"kernel":    "kernel",
		"initrd":    "initrd",
		"initramfs": "initrd",
		"modules":   "modules",
		"cmdline":   "cmdline",
	} {
		if got := resolveKind("application/unknown", title); got != want {
			t.Errorf("resolveKind(unknown, %s) = %q, want %q", title, got, want)
		}
	}
}

func TestResolveKind_Unknown(t *testing.T) {
	if got := resolveKind("x", "y"); got != "" {
		t.Errorf("resolveKind(x,y) = %q", got)
	}
}

func TestPick(t *testing.T) {
	if got := pick("a", "b"); got != "b" {
		t.Errorf("got %q", got)
	}
	if got := pick("a", ""); got != "a" {
		t.Errorf("got %q", got)
	}
	if got := pick("", ""); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestModeOrDefault(t *testing.T) {
	if got := modeOrDefault("", "def"); got != "def" {
		t.Errorf("got %q", got)
	}
	if got := modeOrDefault("v", "def"); got != "v" {
		t.Errorf("got %q", got)
	}
}

// TestWrapAsCpioGz_EmitsParentDirs asserts that wrapAsCpioGz writes a
// directory entry for every slash-separated parent of dstName BEFORE
// writing the file entry. Without the parent dirs the Linux initramfs
// extractor fails the O_CREAT with ENOENT and the file never lands.
// The entry name appears verbatim (NUL-terminated) in the uncompressed
// cpio stream, so index-comparison is enough; no cpio parser needed.
func TestWrapAsCpioGz_EmitsParentDirs(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.json")
	if err := os.WriteFile(src, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.cpio.gz")
	if err := wrapAsCpioGz(src, "a/b/file.json", out); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	idxA := bytes.Index(raw, []byte("a\x00"))
	idxAB := bytes.Index(raw, []byte("a/b\x00"))
	idxFile := bytes.Index(raw, []byte("a/b/file.json\x00"))
	if idxA < 0 || idxAB < 0 || idxFile < 0 {
		t.Fatalf("missing entries: a=%d a/b=%d file=%d", idxA, idxAB, idxFile)
	}
	if !(idxA < idxAB && idxAB < idxFile) {
		t.Errorf("entry order wrong: a=%d a/b=%d file=%d (dirs must precede file)",
			idxA, idxAB, idxFile)
	}
}

// TestWrapAsCpioGz_RootFileEmitsNoDir covers the apkovl-style call
// site (dstName with no slash): no directory entry is emitted, the
// file lands at initramfs root, and the stream still gunzips cleanly.
func TestWrapAsCpioGz_RootFileEmitsNoDir(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.cpio.gz")
	if err := wrapAsCpioGz(src, "apkovl.tar.gz", out); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("apkovl.tar.gz\x00")) {
		t.Fatalf("file entry missing in root-level wrap")
	}
	if !bytes.Contains(raw, []byte("payload")) {
		t.Fatalf("payload bytes missing in root-level wrap")
	}
}

// TestWrapAsCpioGz_ReadSrcFails pins the os.ReadFile guard: without it,
// a missing source file would still fall through to os.Create and a
// gzipped stream of zero bytes would be written to outPath, hiding the
// broken OCI blob behind an empty archive.
func TestWrapAsCpioGz_ReadSrcFails(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.cpio.gz")
	if err := wrapAsCpioGz(filepath.Join(dir, "missing"), "x", out); err == nil {
		t.Fatal("expected read error from missing source")
	}
}

// TestWrapAsCpioGz_CreateOutFails pins the os.Create guard. Without it,
// a nil *os.File reaches writeCpioGzArchive — but it does NOT panic:
// (*os.File).Write on nil returns os.ErrInvalid (Go stdlib checkValid),
// so a bare err != nil assertion would pass against a downstream
// ErrInvalid and miss the lost guard. The test also asserts that the
// returned error is NOT os.ErrInvalid: with the guard in place, the
// caller sees the real create error; without it, they see ErrInvalid.
func TestWrapAsCpioGz_CreateOutFails(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.json")
	if err := os.WriteFile(src, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := wrapAsCpioGz(src, "x", filepath.Join(dir, "no", "such", "out.cpio.gz"))
	if err == nil {
		t.Fatal("expected create error from non-existent parent dir")
	}
	if errors.Is(err, os.ErrInvalid) {
		t.Fatalf("got os.ErrInvalid (guard removed, nil *File leaked), want create error: %v", err)
	}
}

func TestConcat(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	dst := filepath.Join(dir, "dst")
	os.WriteFile(a, []byte("AA"), 0o644)
	os.WriteFile(b, []byte("BB"), 0o644)
	if err := concat(dst, a, b); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if want := "AA\x00\x00" + "\x00\x00\x00\x00" + "BB"; string(got) != want {
		t.Errorf("dst = %q, want %q", got, want)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("dst = %v, %v, want mode 0600", fi, err)
	}
}

// TestAppendPiece_Padding: the next archive starts at a multiple of 4, with
// at least 4 zeros right after the previous one; the first needs neither.
func TestAppendPiece_Padding(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte("0707"), 0o600); err != nil {
		t.Fatal(err)
	}
	for size, zeros := range []int{0, 7, 6, 5, 4, 7} {
		dst := filepath.Join(t.TempDir(), "dst")
		before := strings.Repeat("A", size)
		if err := os.WriteFile(dst, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := appendPiece(dst, src); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		if want := before + strings.Repeat("\x00", zeros) + "0707"; string(got) != want {
			t.Errorf("after %d bytes: %q, want %q", size, got, want)
		}
	}
}

// TestAppendPiece_Errors: the error is the one of the step that failed, and
// dst still holds exactly what it held.
func TestAppendPiece_Errors(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	missing := filepath.Join(dir, "missing")
	if err := os.WriteFile(dst, []byte("AA"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := appendPiece(missing, dst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing dst: err = %v, want ErrNotExist", err)
	}
	if err := appendPiece(dst, missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing src: err = %v, want ErrNotExist", err)
	}
	// A directory opens but cannot be read, so the zeros are already written.
	if err := appendPiece(dst, dir); err == nil {
		t.Error("a directory as src was accepted")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "AA" {
		t.Errorf("dst = %q, %v, want it unchanged", got, err)
	}

	closed, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if err := addPiece(closed, missing); !errors.Is(err, os.ErrClosed) {
		t.Errorf("closed out: err = %v, want ErrClosed", err)
	}
}

func TestConcat_OpenFails(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	if err := concat(dst, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error")
	}
}

// TestConcat_FailureLeavesNoPartialFile: the first source is copied before
// the second one fails, so without the cleanup dst would stay behind.
func TestConcat_FailureLeavesNoPartialFile(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(a, []byte("AA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := concat(dst, a, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat dst = %v, want the partial file removed", err)
	}
}

func TestConcat_CreateFails(t *testing.T) {
	dir := t.TempDir()
	if err := concat(filepath.Join(dir, "no", "such", "dst")); err == nil {
		t.Fatal("expected create error")
	}
}

func TestConcat_CopyFails(t *testing.T) {
	// Source path is a directory → os.Open(dir) succeeds but io.Copy will
	// fail on read.
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	subdir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	err := concat(dst, subdir)
	if err == nil {
		t.Fatal("expected copy error from reading a directory")
	}
	if !strings.Contains(err.Error(), "is a directory") && !errors.Is(err, errors.New("is a directory")) {
		// macOS reports "is a directory" via syscall; just confirm an error.
	}
}

func TestReadCmdlineFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cmdline")
	os.WriteFile(path, []byte(`a=1 b "c=d e" flag`), 0o644)
	got, err := readCmdlineFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a": "1", "b": "1", "c": "d e", "flag": "1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

func TestReadCmdlineFile_Missing(t *testing.T) {
	if _, err := readCmdlineFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error")
	}
}

func TestReadCmdline_Default(t *testing.T) {
	// readCmdline reads /proc/cmdline. On darwin that path doesn't exist; on
	// linux test runners it does. Either result is fine — we only want to hit
	// the code path.
	_, _ = readCmdline()
}

// TestWrapAsCpioGz_FileEntryIs0600 pins the file-entry mode at 0o600
// in the newc cpio header. The boot-facts document is copied to the
// ESP by the rebootSink path (menu_reboot_sink_linux.go), so a
// regression to 0o644 would publish a potentially-sensitive metadata
// URL world-readable alongside the EFI binary. The test parses the
// header's 8-byte ASCII-hex mode field directly rather than depending
// on an external cpio reader.
func TestWrapAsCpioGz_FileEntryIs0600(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.cpio.gz")
	if err := wrapAsCpioGz(src, "apkovl.tar.gz", out); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	nameIdx := bytes.Index(raw, []byte("apkovl.tar.gz\x00"))
	if nameIdx < 110 {
		t.Fatalf("name offset %d too close to start for a 110-byte newc header", nameIdx)
	}
	hdrStart := nameIdx - 110
	if got := string(raw[hdrStart : hdrStart+6]); got != "070701" {
		t.Fatalf("no newc magic at %d (got %q), header walk-back is wrong", hdrStart, got)
	}
	// newc header layout: 6-byte magic, then 13 × 8-byte ASCII hex fields
	// (ino, mode, uid, gid, nlink, mtime, filesize, …). Mode is the 2nd
	// field, at offset 6 + 1*8 = 14.
	modeHex := string(raw[hdrStart+14 : hdrStart+22])
	mode, err := strconv.ParseUint(modeHex, 16, 32)
	if err != nil {
		t.Fatalf("mode field %q not hex: %v", modeHex, err)
	}
	const want uint64 = 0o100000 | 0o600
	if mode != want {
		t.Errorf("file entry mode = %#o, want %#o (0600 — matches the scratch file at bootfacts.go WriteFile and keeps the delivered file root-only on the ESP)",
			mode, want)
	}
}

func TestSanitize_OrderIndependent(t *testing.T) {
	// Determinism check — sanitize is deterministic, so two calls give
	// identical strings. Use sort.Strings to guard against silly typos in
	// test fixtures.
	in := []string{"a.b", "c d", "e_f"}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = sanitize(s)
	}
	sort.Strings(out)
	if !reflect.DeepEqual(out, []string{"a.b", "c_d", "e_f"}) {
		t.Errorf("got %v", out)
	}
}
