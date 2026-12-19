// Package termsafe escapes text before the command-line tools print it to a terminal.
package termsafe

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Escape returns s with control characters, other non-printable characters and invalid UTF-8
// written as Go escape sequences, keeping newlines and tabs. Errors can carry text from a chip
// or a document file, and printed raw, its escape sequences could clear the terminal, fake
// output, set the window title or, in some terminals, write the clipboard.
func Escape(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case r == '\n' || r == '\t' || unicode.IsPrint(r):
			b.WriteString(s[:size])
		default:
			quoted := strconv.QuoteRune(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		s = s[size:]
	}
	return b.String()
}
