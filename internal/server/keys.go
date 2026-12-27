package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/flynn/noise"

	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
)

type serverKeyFile struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

func loadOrCreateServerKey(path string) (noise.DHKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		var f serverKeyFile
		if err := json.Unmarshal(data, &f); err != nil {
			return noise.DHKey{}, fmt.Errorf("server: parse server key: %w", err)
		}
		priv, err := base64.StdEncoding.DecodeString(f.PrivateKey)
		if err != nil {
			return noise.DHKey{}, fmt.Errorf("server: decode private key: %w", err)
		}
		pub, err := base64.StdEncoding.DecodeString(f.PublicKey)
		if err != nil {
			return noise.DHKey{}, fmt.Errorf("server: decode public key: %w", err)
		}
		if len(priv) != 32 || len(pub) != 32 {
			return noise.DHKey{}, errors.New("server: server key file has wrong key length")
		}
		return noise.DHKey{Private: priv, Public: pub}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return noise.DHKey{}, fmt.Errorf("server: read server key: %w", err)
	}
	key, err := noisechan.GenerateStatic()
	if err != nil {
		return noise.DHKey{}, err
	}
	f := serverKeyFile{
		PrivateKey: base64.StdEncoding.EncodeToString(key.Private),
		PublicKey:  base64.StdEncoding.EncodeToString(key.Public),
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return noise.DHKey{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return noise.DHKey{}, err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return noise.DHKey{}, fmt.Errorf("server: write server key: %w", err)
	}
	return key, nil
}

func loadOrCreateOperatorToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		token := string(data)
		if len(token) >= 16 {
			return token, nil
		}
		return "", errors.New("server: operator token file is too short")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("server: read operator token: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	token := randomToken(24)
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		return "", fmt.Errorf("server: write operator token: %w", err)
	}
	return token, nil
}

func loadOrCreateServerKeySealed(path string, env *envelope.Envelope) (noise.DHKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		plain, err := env.Open(data)
		if err != nil {
			return noise.DHKey{}, fmt.Errorf("server: open sealed server key: %w", err)
		}
		defer clear(plain)
		var f serverKeyFile
		if err := json.Unmarshal(plain, &f); err != nil {
			return noise.DHKey{}, fmt.Errorf("server: parse sealed server key: %w", err)
		}
		priv, err := base64.StdEncoding.DecodeString(f.PrivateKey)
		if err != nil {
			return noise.DHKey{}, err
		}
		pub, err := base64.StdEncoding.DecodeString(f.PublicKey)
		if err != nil {
			return noise.DHKey{}, err
		}
		if len(priv) != 32 || len(pub) != 32 {
			return noise.DHKey{}, errors.New("server: sealed server key has wrong length")
		}
		return noise.DHKey{Private: priv, Public: pub}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return noise.DHKey{}, fmt.Errorf("server: read sealed server key: %w", err)
	}
	key, err := noisechan.GenerateStatic()
	if err != nil {
		return noise.DHKey{}, err
	}
	f := serverKeyFile{
		PrivateKey: base64.StdEncoding.EncodeToString(key.Private),
		PublicKey:  base64.StdEncoding.EncodeToString(key.Public),
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return noise.DHKey{}, err
	}
	sealed, err := env.Seal(raw)
	clear(raw)
	if err != nil {
		return noise.DHKey{}, err
	}
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		return noise.DHKey{}, fmt.Errorf("server: write sealed server key: %w", err)
	}
	return key, nil
}

func loadOperatorTokenSealed(path string, env *envelope.Envelope) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	plain, err := env.Open(data)
	if err != nil {
		return "", fmt.Errorf("server: open sealed operator token: %w", err)
	}
	defer clear(plain)
	token := string(plain)
	if len(token) < 16 {
		return "", errors.New("server: sealed operator token is too short")
	}
	return token, nil
}
