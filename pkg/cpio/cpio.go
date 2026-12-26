// Package cpio writes the "newc" cpio archive format used by the Linux initramfs.
package cpio

import (
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	magic   = "070701"
	trailer = "TRAILER!!!"

	// maxPath is the longest name or symlink target written: the kernel's
	// PATH_MAX (4096) less the terminating NUL. The initramfs unpacker skips
	// an entry with a longer name without reporting it (do_header in
	// init/initramfs.c), so the file would just be missing after boot.
	maxPath = 4096 - 1

	// maxComponent is the kernel's NAME_MAX, the longest name between two
	// slashes. The unpacker does not report an entry it fails to create for
	// that reason either.
	maxComponent = 255

	modeType    = 0o170000
	modeRegular = 0o100000
	modeChar    = 0o020000
	modeBlock   = 0o060000
)

type Writer struct {
	w   io.Writer
	ino uint32
	pos int64
}

func NewWriter(w io.Writer) *Writer { return &Writer{w: w, ino: 721} }

type Header struct {
	Name string
	Mode uint32
	Size uint32
	Uid  uint32
	Gid  uint32
	Mtim uint32
	Link string // target for symlinks; ignored otherwise
}

// WriteFile writes a regular file entry followed by its data.
// h.Size is ignored: the size recorded is len(data). h.Mode must include the
// regular file type (0o100000): the kernel creates what the type says, and
// the other types have their own methods, with their own limits.
func (cw *Writer) WriteFile(h Header, data []byte) error {
	if h.Mode&modeType != modeRegular {
		return fmt.Errorf("cpio: the mode of %q is %#o, not that of a regular file", h.Name, h.Mode)
	}
	return cw.writeEntry(h, uint64(len(data)), data)
}

// writeEntry writes a header followed by a body of size bytes. The size is a
// separate argument so that a test can reach the limit without holding 4 GiB.
func (cw *Writer) writeEntry(h Header, size uint64, data []byte) error {
	if size > math.MaxUint32 {
		return fmt.Errorf("cpio: %q is %d bytes, more than the newc format can record (%d)", h.Name, size, uint32(math.MaxUint32))
	}
	h.Size = uint32(size)
	if err := cw.writeHeader(h, 1); err != nil {
		return err
	}
	return cw.writeBody(data)
}

// WriteDir writes a directory entry.
func (cw *Writer) WriteDir(name string, mode uint32) error {
	h := Header{Name: name, Mode: 0040000 | (mode & 0o7777)}
	return cw.writeHeader(h, 1)
}

// WriteSymlink writes a symlink entry whose payload is the link target.
func (cw *Writer) WriteSymlink(name, target string, mode uint32) error {
	if len(target) > maxPath {
		return fmt.Errorf("cpio: the target of symlink %q is %d bytes, the kernel accepts at most %d", name, len(target), maxPath)
	}
	h := Header{Name: name, Mode: 0120000 | (mode & 0o7777)}
	return cw.writeEntry(h, uint64(len(target)), []byte(target))
}

// WriteNod writes a character or block device node entry. mode must include
// that type (0o020000 or 0o060000).
func (cw *Writer) WriteNod(name string, mode uint32, major, minor uint32) error {
	if t := mode & modeType; t != modeChar && t != modeBlock {
		return fmt.Errorf("cpio: the mode of %q is %#o, not that of a device node", name, mode)
	}
	h := Header{Name: name, Mode: mode}
	return cw.writeHeaderFull(h, 1, major, minor)
}

// Close writes the trailer entry.
func (cw *Writer) Close() error {
	if err := cw.writeHeader(Header{Name: trailer}, 1); err != nil {
		return err
	}
	// Pad final archive to 512-byte boundary (kernel-friendly).
	pad := (512 - int(cw.pos%512)) % 512
	if pad > 0 {
		_, err := cw.w.Write(make([]byte, pad))
		return err
	}
	return nil
}

func (cw *Writer) writeHeader(h Header, nlink uint32) error {
	return cw.writeHeaderFull(h, nlink, 0, 0)
}

func (cw *Writer) writeHeaderFull(h Header, nlink, rmaj, rmin uint32) error {
	name := h.Name
	if len(name) > maxPath {
		return fmt.Errorf("cpio: an entry name is %d bytes, the kernel accepts at most %d", len(name), maxPath)
	}
	for _, part := range strings.Split(name, "/") {
		if len(part) > maxComponent {
			return fmt.Errorf("cpio: an entry has a %d-byte name between slashes, the kernel accepts at most %d", len(part), maxComponent)
		}
	}
	namesize := uint32(len(name)) + 1
	cw.ino++

	hdr := fmt.Sprintf(
		"%s%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		magic,
		cw.ino,
		h.Mode,
		h.Uid,
		h.Gid,
		nlink,
		h.Mtim,
		h.Size,
		uint32(0), uint32(0), // devmajor, devminor
		rmaj, rmin, // rdevmajor, rdevminor
		namesize,
		uint32(0), // check
	)
	if _, err := cw.write([]byte(hdr)); err != nil {
		return err
	}
	if _, err := cw.write([]byte(name)); err != nil {
		return err
	}
	if _, err := cw.write([]byte{0}); err != nil {
		return err
	}
	return cw.pad4()
}

func (cw *Writer) writeBody(data []byte) error {
	if _, err := cw.write(data); err != nil {
		return err
	}
	return cw.pad4()
}

func (cw *Writer) pad4() error {
	pad := (4 - int(cw.pos%4)) % 4
	if pad == 0 {
		return nil
	}
	_, err := cw.write(make([]byte, pad))
	return err
}

func (cw *Writer) write(b []byte) (int, error) {
	n, err := cw.w.Write(b)
	cw.pos += int64(n)
	return n, err
}
