package adapters

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"
)

type FireblocksSigner struct {
	KeyPath string
	APIKey  string
}

func (s *FireblocksSigner) Sign(req *http.Request, body []byte) error {
	key, err := loadRSAPrivateKey(s.KeyPath)
	if err != nil {
		return fmt.Errorf("fireblocks: load signing key: %w", err)
	}

	sum := sha256.Sum256(body)
	bodyHash := hex.EncodeToString(sum[:])

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("fireblocks: generate nonce: %w", err)
	}

	now := time.Now()
	payload := map[string]any{
		"uri":      req.URL.String(),
		"nonce":    hex.EncodeToString(nonce),
		"iat":      now.Unix(),
		"exp":      now.Add(5 * time.Minute).Unix(),
		"sub":      s.APIKey,
		"bodyHash": bodyHash,
	}

	jwt, err := signJWT(key, payload)
	if err != nil {
		return fmt.Errorf("fireblocks: sign JWT: %w", err)
	}

	req.Header.Set("X-API-Key", s.APIKey)
	req.Header.Set("Authorization", "Bearer "+jwt)
	return nil
}
