// Helpers that have no platform-specific dependencies. Lifted out of
// main.go so they can be exercised by unit tests on any OS — the rest of
// cloud-boot-init lives behind `//go:build linux`.
package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/cloud-boot/init/pkg/cpio"
	"github.com/cloud-boot/init/pkg/oci"
)

// readCmdline parses /proc/cmdline as a map of key=value tokens. Bare flags
// (no '=') become key="1". It is a thin wrapper around readCmdlineFile and
// only exists so tests can target the parsing logic without mocking /proc.
func readCmdline() (map[string]string, error) {
	return readCmdlineFile("/proc/cmdline")
}

func readCmdlineFile(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, tok := range splitCmdline(string(b)) {
		if i := strings.IndexByte(tok, '='); i >= 0 {
			out[tok[:i]] = tok[i+1:]
		} else {
			out[tok] = "1"
		}
	}
	return out, nil
}

// splitCmdline tokenises a kernel command line, respecting double-quoted
// values so that `console="ttyS0,115200n8"` arrives as a single token.
func splitCmdline(s string) []string {
	var out []string
	var cur strings.Builder
	q := false
	for _, r := range s {
		switch {
		case r == '"':
			q = !q
		case (r == ' ' || r == '\n' || r == '\t') && !q:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// sanitize replaces any rune outside [A-Za-z0-9._-] with '_'. Used to derive
// safe filenames from digest values.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			return r
		}
		return '_'
	}, s)
}

// resolveKind maps an OCI media type (or, as a fallback, a layer "title"
// annotation) to one of the boot artefact roles cloud-boot-init understands.
func resolveKind(mediaType, title string) string {
	switch mediaType {
	case oci.MediaTypeKernel:
		return "kernel"
	case oci.MediaTypeInitrd:
		return "initrd"
	case oci.MediaTypeModules:
		return "modules"
	case oci.MediaTypeModloop:
		return "modloop"
	case oci.MediaTypeApkovl:
		return "apkovl"
	case oci.MediaTypeSquashfs:
		return "squashfs"
	case oci.MediaTypeCmdline:
		return "cmdline"
	}
	switch title {
	case "vmlinuz", "kernel":
		return "kernel"
	case "initrd", "initramfs":
		return "initrd"
	case "modules":
		return "modules"
	case "modloop", "modloop-virt":
		return "modloop"
	case "apkovl":
		return "apkovl"
	case "squashfs", "filesystem.squashfs":
		return "squashfs"
	case "cmdline":
		return "cmdline"
	}
	return ""
}

// pick returns candidate when non-empty, else cur. The materialize() flow
// accumulates kernel/initrd/modules paths across multiple OCI refs and uses
// pick to prefer a freshly-discovered value over a previously-cached one.
func pick(cur, candidate string) string {
	if candidate != "" {
		return candidate
	}
	return cur
}

// modeOrDefault returns def when v is empty.
func modeOrDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// createPrivate is os.Create for a file only root may read: an initrd ends
// up holding the boot facts, which are 0600 themselves. A file that already
// exists keeps its mode, which is this one too: init writes into a directory
// that starts out empty at every boot.
func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
}

// wrapAsCpioGz packs a single file (srcPath, exposed as dstName) into
// a gzipped newc-cpio archive at outPath. Used to fold the apkovl blob
// into the kexec'd initramfs as `/apkovl.tar.gz`, so Alpine's init
// sees a local file with the `.gz` suffix it expects (its
// `unpack_apkovl` parses `${ovl##*.}` and dispatches accordingly —
// no suffix means the encrypted-overlay branch, which calls `apk add
// openssl` before the repositories file exists). Embedding it
// sidesteps the OCI blob URL's `sha256:…` filename problem entirely.
func wrapAsCpioGz(srcPath, dstName, outPath string) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	f, err := createPrivate(outPath)
	if err != nil {
		return err
	}
	return errors.Join(writeCpioGzArchive(f, dstName, data), f.Close())
}

// writeCpioGzArchive writes a single-file gzipped cpio archive to w,
// with a directory entry for every parent of dstName before the file
// entry. Split out from wrapAsCpioGz so the writer is injectable.
// errors.Join rather than a guard: gzip.NewWriter buffers, so a
// writeCpioEntries failure is only visible as a backend-writer error
// surfacing at gz.Close in the production path — an entries guard here
// would be a mutsweep-unkillable site, so we bind both results flat.
func writeCpioGzArchive(w io.Writer, dstName string, data []byte) error {
	gz := gzip.NewWriter(w)
	return errors.Join(
		writeCpioEntries(cpio.NewWriter(gz), dstName, data),
		gz.Close(),
	)
}

// writeCpioEntries emits dstName and its parent directories as cpio
// entries on cw, then closes cw. The Linux initramfs populator
// (init/initramfs.c do_name) opens file entries with O_CREAT, which
// does NOT mkdir missing parents, so a dstName like
// "cloud-boot/boot-facts.json" without a prior "cloud-boot" directory
// entry fails silently with ENOENT — the file never materialises.
// Factored out (and taking a *cpio.Writer rather than an io.Writer)
// so a test can wrap a failing io.Writer with cpio.NewWriter directly:
// WriteDir, WriteFile and the trailing cw.Close each have a dedicated
// error-propagation test (TestWriteCpioEntries_Propagates*Error).
func writeCpioEntries(cw *cpio.Writer, dstName string, data []byte) error {
	for i := 1; i < len(dstName); i++ {
		if dstName[i] != '/' {
			continue
		}
		if err := cw.WriteDir(dstName[:i], 0o755); err != nil {
			return err
		}
	}
	// 0o600: the delivered initramfs file is persisted to the ESP by
	// the rebootSink path (menu_reboot_sink_linux.go), and boot-facts
	// may name a metadata URL whose host or scheme is sensitive. Root
	// is the only reader in a single-tenant initramfs, so no caller
	// needs world-read. (Keeping apkovl at the same mode is deliberate
	// — Alpine's init reads it as PID 1.)
	if err := cw.WriteFile(cpio.Header{Name: dstName, Mode: 0o100000 | 0o600}, data); err != nil {
		return err
	}
	return cw.Close()
}

// concat writes the src archives to dst in order, separated as addPiece
// describes. Used to glue a modules cpio.gz onto the initrd before kexec —
// the Linux kernel unpacks a stream of concatenated cpio archives, each of
// them compressed or not.
//
// On failure dst is removed: it lives on a tmpfs, and after an ENOSPC a
// truncated initrd copy would hold the memory the kexec load needs next.
func concat(dst string, srcs ...string) (retErr error) {
	out, err := createPrivate(dst)
	if err != nil {
		return err
	}
	defer func() {
		out.Close()
		if retErr != nil {
			os.Remove(dst)
		}
	}()
	for _, s := range srcs {
		if err := addPiece(out, s); err != nil {
			return err
		}
	}
	// The deferred Close covers the error paths; here its error counts,
	// since dst is about to be booted.
	return out.Close()
}

// appendPiece adds the archive src to the end of the existing initrd dst,
// in place: a second copy of the initrd would take as much tmpfs memory
// again. If src cannot be read or added, dst is cut back to what it held; if
// only closing dst fails, the whole of src has been added to it.
func appendPiece(dst, src string) error {
	out, err := os.OpenFile(dst, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	return errors.Join(addPiece(out, src), out.Close())
}

// addPiece writes the archive src at the end of out. Between it and what
// out already holds go zeros: up to a multiple of 4, then 4 more. The
// kernel (unpack_to_rootfs in init/initramfs.c) skips zeros between
// archives, and needs both parts:
//   - an uncompressed cpio is only recognised at a multiple of 4, and
//     anything but zeros up to the next multiple of 4 after one is "broken
//     padding", which ends the unpacking;
//   - the decoder of a legacy lz4 archive (lz4 -l) takes the next 4 bytes
//     as the size of another chunk, and stops only if that size is 0.
//
// On failure out is cut back to the size it had.
func addPiece(out *os.File, src string) error {
	size, err := out.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	var zeros []byte
	if size > 0 {
		zeros = make([]byte, (4-size%4)%4+4)
	}
	if _, err := io.Copy(out, io.MultiReader(bytes.NewReader(zeros), in)); err != nil {
		return errors.Join(err, out.Truncate(size))
	}
	return nil
}
