// Helpers that have no platform-specific dependencies. Lifted out of
// main.go so they can be exercised by unit tests on any OS — the rest of
// cloud-boot-init lives behind `//go:build linux`.
package main

import (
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
	f, err := os.Create(outPath)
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

// concat appends each src file's bytes to dst in order. Used to glue a
// modules cpio.gz onto the initrd before kexec — the Linux kernel
// transparently handles a stream of concatenated gzipped cpio archives.
//
// On failure dst is removed: it lives on a tmpfs, and after an ENOSPC a
// truncated initrd copy would hold the memory the kexec load needs next.
func concat(dst string, srcs ...string) (retErr error) {
	out, err := os.Create(dst)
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
		in, err := os.Open(s)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		in.Close()
		if err != nil {
			return err
		}
	}
	// The deferred Close covers the error paths; here its error counts,
	// since dst is about to be booted.
	return out.Close()
}
