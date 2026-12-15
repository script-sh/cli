package minisign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2b"
)

type PublicKey struct {
	ID  [8]byte
	Key ed25519.PublicKey
}

func (k PublicKey) IDString() string {
	reversed := make([]byte, len(k.ID))
	for i, b := range k.ID {
		reversed[len(k.ID)-1-i] = b
	}
	return strings.ToUpper(hex.EncodeToString(reversed))
}

func ParsePublicKey(text string) (PublicKey, error) {
	line := strings.TrimSpace(text)
	if lines := strings.Split(line, "\n"); len(lines) > 1 {
		line = strings.TrimSpace(lines[len(lines)-1])
	}
	raw, err := base64.StdEncoding.DecodeString(line)
	if err != nil || len(raw) != 42 || string(raw[:2]) != "Ed" {
		return PublicKey{}, errors.New("not a minisign public key")
	}
	var key PublicKey
	copy(key.ID[:], raw[2:10])
	key.Key = ed25519.PublicKey(bytes.Clone(raw[10:]))
	return key, nil
}

var ErrOtherKey = errors.New("the script was signed with a different key than the pinned one")

type Signature struct {
	TrustedComment string
	Playbook       string
	Version        string
	Number         int
	SHA256         string
	Compiler       int
}

type JobSignature struct {
	Job      string
	Machine  string
	Kind     string
	Version  string
	NotAfter int64
	// ParamsSHA256 is set for a job without a version (inspect, reboot); Version is then empty.
	ParamsSHA256 string
}

const (
	uuid     = `([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`
	positive = `([1-9][0-9]{0,9})`
	keyID    = `([0-9A-F]{16})`
)

var (
	scriptPattern = regexp.MustCompile(`^script\.sh 2 playbook=` + uuid + ` version=` + uuid + ` number=` + positive +
		` sha256=([0-9a-f]{64}) compiler=` + positive + ` key=` + keyID + `$`)
	jobPatternV2 = regexp.MustCompile(`^script\.sh-job 2 job=` + uuid + ` machine=` + uuid +
		` kind=(inspect|reboot) version= params_sha256=([0-9a-f]{64}) not_after=([1-9][0-9]{0,18}) key=` + keyID + `$`)
	jobPattern = regexp.MustCompile(`^script\.sh-job 1 job=` + uuid + ` machine=` + uuid +
		` kind=(apply|check) version=` + uuid + ` not_after=([1-9][0-9]{0,18}) key=` + keyID + `$`)
)

func Verify(key PublicKey, message []byte, signatureText string) (Signature, error) {
	trusted, err := open(key, message, signatureText)
	if err != nil {
		return Signature{}, err
	}
	match := scriptPattern.FindStringSubmatch(trusted)
	if match == nil {
		return Signature{}, fmt.Errorf("unexpected trusted comment %q", trusted)
	}
	if match[6] != key.IDString() {
		return Signature{}, fmt.Errorf("the trusted comment names key %s, and the signature is by %s", match[6], key.IDString())
	}
	sum := sha256.Sum256(message)
	if hex.EncodeToString(sum[:]) != match[4] {
		return Signature{}, errors.New("the signed hash is not the hash of the script")
	}
	number, _ := strconv.Atoi(match[3])
	compiler, _ := strconv.Atoi(match[5])
	return Signature{
		TrustedComment: trusted, Playbook: match[1], Version: match[2], Number: number, SHA256: match[4], Compiler: compiler,
	}, nil
}

func VerifyJob(key PublicKey, signatureText string) (JobSignature, error) {
	lines := strings.Split(strings.TrimRight(signatureText, "\n"), "\n")
	if len(lines) != 4 {
		return JobSignature{}, errors.New("the job signature is not in the minisign format")
	}
	line, _ := strings.CutPrefix(lines[2], "trusted comment: ")
	trusted, err := open(key, []byte(line), signatureText)
	if err != nil {
		return JobSignature{}, err
	}
	if match := jobPatternV2.FindStringSubmatch(trusted); match != nil {
		return versionless(key, match, trusted)
	}
	match := jobPattern.FindStringSubmatch(trusted)
	if match == nil {
		return JobSignature{}, fmt.Errorf("unexpected job signature %q", trusted)
	}
	if match[6] != key.IDString() {
		return JobSignature{}, fmt.Errorf("the job signature names key %s, and it is by %s", match[6], key.IDString())
	}
	notAfter, err := strconv.ParseInt(match[5], 10, 64)
	if err != nil {
		return JobSignature{}, fmt.Errorf("unexpected job signature %q", trusted)
	}
	return JobSignature{Job: match[1], Machine: match[2], Kind: match[3], Version: match[4], NotAfter: notAfter}, nil
}

func versionless(key PublicKey, match []string, trusted string) (JobSignature, error) {
	if match[6] != key.IDString() {
		return JobSignature{}, fmt.Errorf("the job signature names key %s, and it is by %s", match[6], key.IDString())
	}
	notAfter, err := strconv.ParseInt(match[5], 10, 64)
	if err != nil {
		return JobSignature{}, fmt.Errorf("unexpected job signature %q", trusted)
	}
	return JobSignature{
		Job: match[1], Machine: match[2], Kind: match[3], ParamsSHA256: match[4], NotAfter: notAfter,
	}, nil
}

func open(key PublicKey, message []byte, signatureText string) (string, error) {
	lines := strings.Split(strings.TrimRight(signatureText, "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "untrusted comment: ") {
		return "", errors.New("the signature is not in the minisign format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(raw) != 74 {
		return "", errors.New("the signature is not in the minisign format")
	}
	if string(raw[:2]) != "ED" {
		return "", fmt.Errorf("unsupported signature algorithm %q", raw[:2])
	}
	if !bytes.Equal(raw[2:10], key.ID[:]) {
		return "", ErrOtherKey
	}
	signature := raw[10:]
	digest := blake2b.Sum512(message)
	if !ed25519.Verify(key.Key, digest[:], signature) {
		return "", errors.New("the signature does not match the script")
	}
	trusted, found := strings.CutPrefix(lines[2], "trusted comment: ")
	if !found {
		return "", errors.New("the signature has no trusted comment")
	}
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != ed25519.SignatureSize {
		return "", errors.New("the signature's trusted comment is not signed")
	}
	if !ed25519.Verify(key.Key, append(bytes.Clone(signature), trusted...), global) {
		return "", errors.New("the signature's trusted comment was altered")
	}
	return trusted, nil
}
