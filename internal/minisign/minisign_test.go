package minisign

import (
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func key(t *testing.T, name string) PublicKey {
	t.Helper()
	parsed, err := ParsePublicKey(fixture(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestTheServersSignatureVerifies(t *testing.T) {
	pinned := key(t, "key.pub")

	signed, err := Verify(pinned, []byte(fixture(t, "script.sh")), fixture(t, "script.sh.minisig"))

	if err != nil {
		t.Fatal(err)
	}
	if signed.Version != "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b" {
		t.Fatalf("version %q", signed.Version)
	}
	if pinned.IDString() != strings.TrimSpace(fixture(t, "key_id")) {
		t.Fatalf("key id %s, the server says %s", pinned.IDString(), fixture(t, "key_id"))
	}
}

func TestWhatMustBeRefused(t *testing.T) {
	script := fixture(t, "script.sh")
	signature := fixture(t, "script.sh.minisig")
	lines := strings.Split(signature, "\n")
	alteredComment := strings.Join([]string{
		lines[0], lines[1], strings.Replace(lines[2], "version=0193", "version=0194", 1), lines[3], "",
	}, "\n")

	cases := map[string]struct {
		key       PublicKey
		script    string
		signature string
	}{
		"one changed byte":           {key(t, "key.pub"), strings.Replace(script, "hello", "hellO", 1), signature},
		"another key":                {key(t, "other.pub"), script, signature},
		"an altered trusted comment": {key(t, "key.pub"), script, alteredComment},
		"a hash of other bytes":      {key(t, "key.pub"), script, fixture(t, "wrong-hash.minisig")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(c.key, []byte(c.script), c.signature); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
