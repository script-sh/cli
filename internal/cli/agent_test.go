package cli

import (
	"bufio"
	"strings"
	"testing"
)

func TestTokenStdinTakesTheFirstLineTrimmedAndRefusesAnEmptyOne(t *testing.T) {
	cases := []struct {
		input string
		want  string
		fails bool
	}{
		{input: "ssmt_abc\n", want: "ssmt_abc"},
		{input: "  ssmt_abc \r\nssmt_other\n", want: "ssmt_abc"},
		{input: "ssmt_abc", want: "ssmt_abc"},
		{input: "\n", fails: true},
		{input: "   \t\n", fails: true},
		{input: "", fails: true},
	}
	for _, c := range cases {
		got, err := tokenLine(bufio.NewReader(strings.NewReader(c.input)))
		if c.fails {
			if err == nil {
				t.Errorf("%q: got %q, want a refusal", c.input, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q: got %q, %v; want %q", c.input, got, err, c.want)
		}
	}
}
