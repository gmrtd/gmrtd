package termsafe

import "testing"

func TestEscape(t *testing.T) {
	testCases := []struct {
		name string
		in   string
		exp  string
	}{
		{name: "plain text", in: "[ReadDocument] document is not authentic", exp: "[ReadDocument] document is not authentic"},
		{name: "newlines and tabs kept", in: "a\n\tb", exp: "a\n\tb"},
		{name: "non-ASCII letters kept", in: "Müller Ωμέγα", exp: "Müller Ωμέγα"},
		{name: "window title and screen clear", in: "\x1b]0;PWNED\x07\x1b[2J", exp: `\x1b]0;PWNED\a\x1b[2J`},
		{name: "C1 control", in: "\u009b2J", exp: `\u009b2J`},
		{name: "invalid UTF-8", in: "a\xffb", exp: `a\xffb`},
		{name: "replacement character kept", in: "�", exp: "�"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Escape(tc.in); got != tc.exp {
				t.Errorf("Escape(%q) = %q, expected %q", tc.in, got, tc.exp)
			}
		})
	}
}
