package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

type EncryptionAlgorithm string

const (
	AlgorithmAES256GCM EncryptionAlgorithm = "AES-256-GCM"
)

type Encryptor interface {
	Encrypt(plaintext []byte) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
	Algorithm() EncryptionAlgorithm
}

type AESGCMEncryptor struct {
	key       []byte
	algorithm EncryptionAlgorithm
}

func NewAESGCMEncryptor(key []byte) (*AESGCMEncryptor, error) {
	if len(key) != 32 {
		return nil, errors.New("key must be 32 bytes for AES-256")
	}

	return &AESGCMEncryptor{
		key:       key,
		algorithm: AlgorithmAES256GCM,
	}, nil
}

func GenerateKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}
	return key, nil
}

// DeriveKey derives a 32-byte key from a password with Argon2id
// (t=3, m=64MiB, p=4). The caller must supply a unique random salt of at
// least 16 bytes per password and store it alongside the ciphertext;
// DeriveKeyWithSalt enforces that. Note: parameters changed in 0.2.0
// (was t=1), so keys derived by older versions will not match.
func DeriveKey(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 3, 64*1024, 4, 32)
}

// DeriveKeyWithSalt is DeriveKey with salt-length validation.
func DeriveKeyWithSalt(password, salt []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("password is required")
	}
	if len(salt) < 16 {
		return nil, errors.New("salt must be at least 16 random bytes")
	}
	return DeriveKey(password, salt), nil
}

func (e *AESGCMEncryptor) Encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

func (e *AESGCMEncryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	return plaintext, nil
}

func (e *AESGCMEncryptor) Algorithm() EncryptionAlgorithm {
	return e.algorithm
}

type EncryptedData struct {
	Ciphertext string              `json:"ciphertext"`
	Algorithm  EncryptionAlgorithm `json:"algorithm"`
	KeyID      string              `json:"key_id,omitempty"`
}

func CreateEncryptedData(encryptor Encryptor, plaintext []byte, keyID string) (*EncryptedData, error) {
	ciphertext, err := encryptor.Encrypt(plaintext)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt data: %w", err)
	}

	return &EncryptedData{
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
		Algorithm:  encryptor.Algorithm(),
		KeyID:      keyID,
	}, nil
}

func DecryptData(encryptor Encryptor, encryptedData *EncryptedData) ([]byte, error) {
	if encryptedData.Algorithm != encryptor.Algorithm() {
		return nil, fmt.Errorf("algorithm mismatch: expected %s, got %s",
			encryptor.Algorithm(), encryptedData.Algorithm)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(encryptedData.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("failed to decode ciphertext: %w", err)
	}

	return encryptor.Decrypt(ciphertext)
}

func HashData(data []byte) string {
	hash := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(hash[:])
}

// VerifyHash compares in constant time. Note HashData is an unkeyed
// SHA-256: it detects accidental corruption, not tampering by anyone who
// can recompute the hash. Use a signature or MAC for authenticity.
func VerifyHash(data []byte, expectedHash string) error {
	actualHash := HashData(data)
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(expectedHash)) != 1 {
		return errors.New("hash verification failed")
	}
	return nil
}

func SecureCompare(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
