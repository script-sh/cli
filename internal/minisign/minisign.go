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
	Version        string
	SHA256         string
}

var trustedPattern = regexp.MustCompile(`^script\.sh version=([0-9a-f-]{36}) sha256=([0-9a-f]{64})$`)

func Verify(key PublicKey, message []byte, signatureText string) (Signature, error) {
	lines := strings.Split(strings.TrimRight(signatureText, "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "untrusted comment: ") {
		return Signature{}, errors.New("the signature is not in the minisign format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(raw) != 74 {
		return Signature{}, errors.New("the signature is not in the minisign format")
	}
	if string(raw[:2]) != "ED" {
		return Signature{}, fmt.Errorf("unsupported signature algorithm %q", raw[:2])
	}
	if !bytes.Equal(raw[2:10], key.ID[:]) {
		return Signature{}, ErrOtherKey
	}
	signature := raw[10:]
	digest := blake2b.Sum512(message)
	if !ed25519.Verify(key.Key, digest[:], signature) {
		return Signature{}, errors.New("the signature does not match the script")
	}
	trusted, found := strings.CutPrefix(lines[2], "trusted comment: ")
	if !found {
		return Signature{}, errors.New("the signature has no trusted comment")
	}
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != ed25519.SignatureSize {
		return Signature{}, errors.New("the signature's trusted comment is not signed")
	}
	if !ed25519.Verify(key.Key, append(bytes.Clone(signature), trusted...), global) {
		return Signature{}, errors.New("the signature's trusted comment was altered")
	}
	match := trustedPattern.FindStringSubmatch(trusted)
	if match == nil {
		return Signature{}, fmt.Errorf("unexpected trusted comment %q", trusted)
	}
	sum := sha256.Sum256(message)
	if hex.EncodeToString(sum[:]) != match[2] {
		return Signature{}, errors.New("the signed hash is not the hash of the script")
	}
	return Signature{TrustedComment: trusted, Version: match[1], SHA256: match[2]}, nil
}
