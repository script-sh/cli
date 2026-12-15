package minisigntest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

type Signer struct {
	id      [8]byte
	private ed25519.PrivateKey
}

func New() Signer {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return FromPrivate(private)
}

func FromPrivate(private ed25519.PrivateKey) Signer {
	var s Signer
	digest := blake2b.Sum512(private.Public().(ed25519.PublicKey))
	copy(s.id[:], digest[:8])
	s.private = private
	return s
}

func (s Signer) PublicKey() string {
	raw := append(append([]byte("Ed"), s.id[:]...), s.private.Public().(ed25519.PublicKey)...)
	return base64.StdEncoding.EncodeToString(raw)
}

func (s Signer) KeyID() string {
	reversed := make([]byte, len(s.id))
	for i, b := range s.id {
		reversed[len(s.id)-1-i] = b
	}
	return strings.ToUpper(hex.EncodeToString(reversed))
}

func (s Signer) Sign(message []byte, trusted string) string {
	digest := blake2b.Sum512(message)
	signature := ed25519.Sign(s.private, digest[:])
	global := ed25519.Sign(s.private, append(append([]byte{}, signature...), trusted...))
	line := base64.StdEncoding.EncodeToString(append(append([]byte("ED"), s.id[:]...), signature...))
	return "untrusted comment: signature from script.sh key " + s.KeyID() + "\n" + line +
		"\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n"
}

type Script struct {
	Playbook string
	Version  string
	Number   int
}

func (s Signer) SignScript(script []byte, about Script) string {
	sum := sha256.Sum256(script)
	return s.Sign(script, fmt.Sprintf("script.sh 2 playbook=%s version=%s number=%d sha256=%s compiler=12 key=%s",
		about.Playbook, about.Version, about.Number, hex.EncodeToString(sum[:]), s.KeyID()))
}

type Job struct {
	Job      string
	Machine  string
	Kind     string
	Version  string
	NotAfter int64
}

type VersionlessJob struct {
	Job      string
	Machine  string
	Kind     string
	Params   string
	NotAfter int64
}

func (s Signer) SignVersionless(job VersionlessJob) string {
	sum := sha256.Sum256([]byte(job.Params))
	line := fmt.Sprintf("script.sh-job 2 job=%s machine=%s kind=%s version= params_sha256=%s not_after=%d key=%s",
		job.Job, job.Machine, job.Kind, hex.EncodeToString(sum[:]), job.NotAfter, s.KeyID())
	return s.Sign([]byte(line), line)
}

func (s Signer) SignJob(job Job) string {
	line := fmt.Sprintf("script.sh-job 1 job=%s machine=%s kind=%s version=%s not_after=%d key=%s",
		job.Job, job.Machine, job.Kind, job.Version, job.NotAfter, s.KeyID())
	return s.Sign([]byte(line), line)
}
