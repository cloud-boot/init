package main

import (
	"bytes"
	"io"
	"strconv"
	"unicode/utf8"
)

// lineWriter writes each log message as one printable line. Messages quote
// text that servers send, and the log goes to the console, which would act on
// an escape sequence and start a new line at a line feed.
//
// The log package calls Write once per message.
type lineWriter struct{ w io.Writer }

func (l lineWriter) Write(p []byte) (int, error) {
	msg, ended := bytes.CutSuffix(p, []byte("\n"))
	out := appendPrintable(make([]byte, 0, len(p)), msg)
	if ended {
		out = append(out, '\n')
	}
	if _, err := l.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// appendPrintable appends s to dst, with what is not printable written as in a
// Go string: \n, \x1b, \u202e. Quotes and backslashes stay as they are, since
// a message may already hold text formatted with %q.
func appendPrintable(dst, s []byte) []byte {
	const hex = "0123456789abcdef"
	for len(s) > 0 {
		r, size := utf8.DecodeRune(s)
		switch {
		case r == utf8.RuneError && size == 1:
			dst = append(dst, '\\', 'x', hex[s[0]>>4], hex[s[0]&0xf])
		case strconv.IsPrint(r):
			dst = append(dst, s[:size]...)
		default:
			q := strconv.QuoteRune(r)
			dst = append(dst, q[1:len(q)-1]...)
		}
		s = s[size:]
	}
	return dst
}
