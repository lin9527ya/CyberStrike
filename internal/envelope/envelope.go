// Package envelope implements the at-rest two-layer key envelope: a passphrase
// is stretched with Argon2id into a KEK that encrypts per-domain DEKs stored
// in key_envelope.sealed. Deleting/wiping that small file crypto-shreds the
// database and blob stores.
package envelope

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/cyberstrike/cyberstrike/internal/memlock"
)

const (
	KDFTime    = 2
	KDFMemory  = 64 * 1024 // KiB
	KDFThreads = 4
	KeyLen     = 32
	payloadLen = KeyLen * 3 // db, blob, vault
)

var (
	fileMagic   = []byte("CSKEV001")
	sealMagic   = []byte("CSEAL001")
	aadEnvelope = []byte("cyberstrike/v1/key_envelope")
)

type header struct {
	Version   int    `json:"version"`
	KDF       string `json:"kdf"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	Salt      string `json:"salt"`
	AEAD      string `json:"aead"`
	Nonce     string `json:"nonce"`
}

// Envelope holds the three domain DEKs in locked memory.
type Envelope struct {
	db    *memlock.Buffer
	blob  *memlock.Buffer
	vault *memlock.Buffer
}

func newEnvelope(payload []byte) (*Envelope, error) {
	if len(payload) != payloadLen {
		return nil, fmt.Errorf("envelope: key payload must be %d bytes", payloadLen)
	}
	db, err := memlock.New(KeyLen)
	if err != nil {
		return nil, err
	}
	blob, err := memlock.New(KeyLen)
	if err != nil {
		_ = db.Destroy()
		return nil, err
	}
	vault, err := memlock.New(KeyLen)
	if err != nil {
		_ = db.Destroy()
		_ = blob.Destroy()
		return nil, err
	}
	copy(db.Bytes(), payload[:KeyLen])
	copy(blob.Bytes(), payload[KeyLen:2*KeyLen])
	copy(vault.Bytes(), payload[2*KeyLen:])
	return &Envelope{db: db, blob: blob, vault: vault}, nil
}

// DBKey returns the SQLite/Blob database DEK slice. Do not retain it.
func (e *Envelope) DBKey() []byte { return e.db.Bytes() }

// BlobKey returns the blob DEK slice. Do not retain it.
func (e *Envelope) BlobKey() []byte { return e.blob.Bytes() }

// VaultKey returns the vault/CA sealing DEK slice. Do not retain it.
func (e *Envelope) VaultKey() []byte { return e.vault.Bytes() }

// Destroy wipes and unmaps every key in locked memory.
func (e *Envelope) Destroy() {
	if e == nil {
		return
	}
	if e.db != nil {
		_ = e.db.Destroy()
	}
	if e.blob != nil {
		_ = e.blob.Destroy()
	}
	if e.vault != nil {
		_ = e.vault.Destroy()
	}
}

func deriveKEK(passphrase []byte, salt []byte, time uint32, memory uint32, threads uint8) *memlock.Buffer {
	raw := argon2.IDKey(passphrase, salt, time, memory, threads, KeyLen)
	buf, err := memlock.New(KeyLen)
	if err != nil {
		clear(raw)
		// The caller cannot proceed without a locked KEK; return nil so the
		// error surfaces as a missing key rather than silently using heap.
		return nil
	}
	copy(buf.Bytes(), raw)
	clear(raw)
	return buf
}

func encryptPayload(passphrase []byte, payload []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("envelope: empty passphrase")
	}
	salt := make([]byte, 16)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	kek := deriveKEK(passphrase, salt, KDFTime, KDFMemory, KDFThreads)
	if kek == nil {
		return nil, errors.New("envelope: could not allocate locked KEK")
	}
	defer kek.Destroy()
	aead, err := chacha20poly1305.NewX(kek.Bytes())
	if err != nil {
		return nil, err
	}
	h := header{
		Version: 1, KDF: "argon2id", Time: KDFTime, MemoryKiB: KDFMemory,
		Threads: KDFThreads, Salt: base64.StdEncoding.EncodeToString(salt),
		AEAD: "xchacha20poly1305", Nonce: base64.StdEncoding.EncodeToString(nonce),
	}
	headerBytes, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, fileMagic...), headerBytes...)
	ct := aead.Seal(nil, nonce, payload, aad)
	var out bytes.Buffer
	out.Write(fileMagic)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(headerBytes)))
	out.Write(lenBuf[:])
	out.Write(headerBytes)
	out.Write(ct)
	return out.Bytes(), nil
}

func decryptPayload(passphrase []byte, file []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("envelope: empty passphrase")
	}
	if len(file) < len(fileMagic)+4 || !bytes.Equal(file[:len(fileMagic)], fileMagic) {
		return nil, errors.New("envelope: bad key envelope magic")
	}
	rest := file[len(fileMagic):]
	headerLen := int(binary.BigEndian.Uint32(rest[:4]))
	rest = rest[4:]
	if headerLen <= 0 || headerLen > 64<<10 || len(rest) < headerLen {
		return nil, errors.New("envelope: bad header length")
	}
	headerBytes := rest[:headerLen]
	ct := rest[headerLen:]
	var h header
	if err := json.Unmarshal(headerBytes, &h); err != nil {
		return nil, fmt.Errorf("envelope: parse header: %w", err)
	}
	if h.Version != 1 || h.KDF != "argon2id" || h.AEAD != "xchacha20poly1305" {
		return nil, errors.New("envelope: unsupported envelope version or algorithm")
	}
	if h.Time < 1 || h.MemoryKiB < 8*1024 || h.Threads < 1 {
		return nil, errors.New("envelope: invalid KDF parameters")
	}
	salt, err := base64.StdEncoding.DecodeString(h.Salt)
	if err != nil || len(salt) < 16 {
		return nil, errors.New("envelope: invalid salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(h.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("envelope: invalid nonce")
	}
	kek := deriveKEK(passphrase, salt, h.Time, h.MemoryKiB, h.Threads)
	if kek == nil {
		return nil, errors.New("envelope: could not allocate locked KEK")
	}
	defer kek.Destroy()
	aead, err := chacha20poly1305.NewX(kek.Bytes())
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, fileMagic...), headerBytes...)
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("envelope: passphrase or key envelope is invalid")
	}
	if len(pt) != payloadLen {
		clear(pt)
		return nil, errors.New("envelope: wrong key payload size")
	}
	return pt, nil
}

// Create writes a new key_envelope.sealed at path and returns the unlocked
// DEKs. It refuses to overwrite an existing envelope.
func Create(path string, passphrase []byte) (*Envelope, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("envelope: %s already exists", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		return nil, err
	}
	defer clear(payload)
	file, err := encryptPayload(passphrase, payload)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".key_envelope-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(file); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, err
	}
	return newEnvelope(payload)
}

// Open decrypts an existing key_envelope.sealed.
func Open(path string, passphrase []byte) (*Envelope, error) {
	file, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("envelope: read %s: %w", path, err)
	}
	payload, err := decryptPayload(passphrase, file)
	if err != nil {
		return nil, err
	}
	defer clear(payload)
	return newEnvelope(payload)
}

// Shred is crypto-shredding: overwrite the envelope bytes with zeros, fsync,
// remove the file and fsync the directory. After this, DB and Blob data can no
// longer be decrypted.
func Shred(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	size := info.Size()
	zeros := make([]byte, 32*1024)
	remaining := size
	for remaining > 0 {
		n := int64(len(zeros))
		if remaining < n {
			n = remaining
		}
		if _, err := f.Write(zeros[:n]); err != nil {
			_ = f.Close()
			return err
		}
		remaining -= n
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// SealData encrypts an arbitrary file payload (e.g. CA key, server key) with
// the supplied 32-byte domain key using XChaCha20-Poly1305.
func SealData(key, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(sealMagic)+len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, sealMagic...)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, sealMagic)
	return out, nil
}

// OpenData decrypts data produced by SealData.
func OpenData(key, data []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(data) < len(sealMagic)+chacha20poly1305.NonceSizeX+aead.Overhead() ||
		!bytes.Equal(data[:len(sealMagic)], sealMagic) {
		return nil, errors.New("envelope: bad sealed data")
	}
	nonce := data[len(sealMagic) : len(sealMagic)+chacha20poly1305.NonceSizeX]
	ct := data[len(sealMagic)+chacha20poly1305.NonceSizeX:]
	pt, err := aead.Open(nil, nonce, ct, sealMagic)
	if err != nil {
		return nil, errors.New("envelope: sealed data authentication failed")
	}
	return pt, nil
}

// ReadPassphraseFile reads a passphrase file, trimming trailing CR/LF only.
func ReadPassphraseFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimRight(data, "\r\n")
	if len(data) == 0 {
		return nil, errors.New("envelope: empty passphrase file")
	}
	return data, nil
}

// IsNotExist reports whether err indicates a missing envelope file.
func IsNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist) || (err != nil && strings.Contains(err.Error(), "no such file"))
}

// Seal encrypts plaintext with the vault DEK (used for CA keys and server
// key material stored in the data directory).
func (e *Envelope) Seal(plaintext []byte) ([]byte, error) {
	if e == nil || e.vault == nil {
		return nil, errors.New("envelope: locked")
	}
	return SealData(e.vault.Bytes(), plaintext)
}

// Open decrypts data produced by Seal.
func (e *Envelope) Open(data []byte) ([]byte, error) {
	if e == nil || e.vault == nil {
		return nil, errors.New("envelope: locked")
	}
	return OpenData(e.vault.Bytes(), data)
}

// ShredConfirmationPhrase is the second explicit confirmation required for
// irreversible crypto-shredding. The first is the typed --confirm flag.
const ShredConfirmationPhrase = "SHRED-ENVELOPE"

// ShredSignMessage returns the canonical message signed by the offline
// operator hardware key (Ed25519 in lab/CLI mode) before shredding.
func ShredSignMessage(phrase string) []byte {
	return []byte("cyberstrike:envelope-shred:" + phrase)
}
