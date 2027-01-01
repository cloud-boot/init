package main

import (
	"bytes"
	"errors"
	"log"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLineWriter(t *testing.T) {
	for _, tc := range []struct{ name, msg, want string }{
		{"plain", "image \"a\\b\" élu", "image \"a\\b\" élu"},
		{"empty", "", ""},
		{"escape sequence", "a\x1b[2Jb", `a\x1b[2Jb`},
		{"line feed", "a\r\nFATAL: b", `a\r\nFATAL: b`},
		{"two final line feeds", "a\n\n", `a\n`},
		{"tab and delete", "a\tb\x7f", `a\tb\x7f`},
		{"C1 control, encoded", "a\u009b2J", `a\u009b2J`},
		{"C1 control, raw byte", "a\x9b2J", `a\x9b2J`},
		{"text direction", "a\u202eb", `a\u202eb`},
		{"replacement character", "a\ufffdb", "a\ufffdb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			log.New(lineWriter{&buf}, "p: ", 0).Print(tc.msg)
			if got, want := buf.String(), "p: "+tc.want+"\n"; got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestLineWriter_NoFinalLineFeed: nothing is added to what the caller wrote,
// and the count is that of the bytes received, as io.Writer requires.
func TestLineWriter_NoFinalLineFeed(t *testing.T) {
	var buf bytes.Buffer
	n, err := lineWriter{&buf}.Write([]byte("a\x1b"))
	if n != 2 || err != nil {
		t.Errorf("Write = %d, %v, want 2, nil", n, err)
	}
	if got, want := buf.String(), `a\x1b`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestLineWriter_Error(t *testing.T) {
	want := errors.New("console gone")
	if n, err := (lineWriter{failingWriter{want}}).Write([]byte("a\n")); n != 0 || err != want {
		t.Errorf("Write = %d, %v, want 0, %v", n, err, want)
	}
}

func FuzzAppendPrintable(f *testing.F) {
	for _, s := range []string{"", "plain", "a\x1b[2J\r\nb", "\x9b", "\u202e\u2028", "\xff\xfe", "\"\\"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out := string(appendPrintable(nil, in))
		if !utf8.ValidString(out) {
			t.Fatalf("%q gives invalid UTF-8: %q", in, out)
		}
		if i := strings.IndexFunc(out, func(r rune) bool { return !strconv.IsPrint(r) }); i >= 0 {
			t.Fatalf("%q gives %q, not printable at %d", in, out, i)
		}
		if again := string(appendPrintable(nil, []byte(out))); again != out {
			t.Fatalf("%q changes when written twice: %q", out, again)
		}
	})
}
