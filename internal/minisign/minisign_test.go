package minisign

import (
	"crypto/sha256"
	"encoding/hex"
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

func alterComment(signature, from, to string) string {
	lines := strings.Split(signature, "\n")
	lines[2] = strings.Replace(lines[2], from, to, 1)
	return strings.Join(lines, "\n")
}

func TestTheServersSignatureVerifies(t *testing.T) {
	pinned := key(t, "key.pub")

	signed, err := Verify(pinned, []byte(fixture(t, "script.sh")), fixture(t, "script.sh.minisig"))

	if err != nil {
		t.Fatal(err)
	}
	if signed.Version != "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b" || signed.Playbook != "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a00" || signed.Number != 3 {
		t.Fatalf("%+v", signed)
	}
	if pinned.IDString() != strings.TrimSpace(fixture(t, "key_id")) {
		t.Fatalf("key id %s, the server says %s", pinned.IDString(), fixture(t, "key_id"))
	}
}

func TestWhatMustBeRefused(t *testing.T) {
	script := fixture(t, "script.sh")
	signature := fixture(t, "script.sh.minisig")

	cases := map[string]struct {
		key       PublicKey
		script    string
		signature string
	}{
		"one changed byte":            {key(t, "key.pub"), strings.Replace(script, "hello", "hellO", 1), signature},
		"another key":                 {key(t, "other.pub"), script, signature},
		"an altered trusted comment":  {key(t, "key.pub"), script, alterComment(signature, "version=0193", "version=0194")},
		"a hash of other bytes":       {key(t, "key.pub"), script, fixture(t, "wrong-hash.minisig")},
		"a job signature as a script": {key(t, "key.pub"), script, fixture(t, "job.minisig")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(c.key, []byte(c.script), c.signature); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestAJobSignatureVerifiesAndIsNoScriptSignature(t *testing.T) {
	pinned := key(t, "key.pub")
	job := fixture(t, "job.minisig")

	signed, err := VerifyJob(pinned, job)

	if err != nil {
		t.Fatal(err)
	}
	if signed.Kind != "apply" || signed.Machine != "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a80" || signed.NotAfter != 1795000000 {
		t.Fatalf("%+v", signed)
	}
	for name, text := range map[string]string{
		"a script signature as a job": fixture(t, "script.sh.minisig"),
		"an altered kind":             alterComment(job, "kind=apply", "kind=check"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyJob(pinned, text); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestAVersionlessJobSignatureMadeByTheServerBindsTheHashOfItsParams(t *testing.T) {
	pinned := key(t, "key_v2.pub")
	job := fixture(t, "job_v2.minisig")

	signed, err := VerifyJob(pinned, job)

	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(`{"inspection":"top_processes","limit":5}`))
	if signed.Kind != "inspect" || signed.Version != "" || signed.ParamsSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("%+v", signed)
	}
	if _, err := VerifyJob(key(t, "key.pub"), job); err == nil {
		t.Fatal("accepted under another key")
	}
	if _, err := VerifyJob(pinned, alterComment(job, "kind=inspect", "kind=reboot")); err == nil {
		t.Fatal("accepted an altered kind")
	}
}
