package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/argon2"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const (
	// MaxPasswordBytes caps newly created or changed passwords to prevent DoS via huge inputs.
	MaxPasswordBytes = 128
	// MaxLoginPasswordBytes caps login password inputs without locking out legacy long passwords.
	MaxLoginPasswordBytes = 4096
	// ArgonTimeout bounds how long a login request may wait for/run Argon2id.
	ArgonTimeout = 8 * time.Second

	argonMemoryKiB uint32 = 32 * 1024 // 32 MiB
	argonTime      uint32 = 3
	argonThreads   uint8  = 1
	argonKeyLen    uint32 = 32
	argonSaltLen          = 16

	maxArgonMemoryKiB uint32 = 262144
	maxArgonTime      uint32 = 10
	maxArgonThreads   uint8  = 8
	minArgonSaltLen          = 8
	maxArgonSaltLen          = 64
	minArgonHashLen          = 16
	maxArgonHashLen          = 128
)

// globalArgonSem enforces single-concurrency Argon2id execution to prevent OOM on low-RAM VPSes.
var globalArgonSem = make(chan struct{}, 1)

func withArgonTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, ArgonTimeout)
}

// ValidateUsername trims surrounding whitespace and enforces UTF-8 length 3..64 while rejecting
// whitespace, control (Cc), and format (Cf) runes (newlines, zero-width spaces, bidi overrides).
func ValidateUsername(raw string) (string, error) {
	username := strings.TrimSpace(raw)
	if len(username) < 3 || len(username) > 64 {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "username must be 3..64 bytes").
			WithField("username")
	}
	for _, r := range username {
		if unicode.IsSpace(r) || unicode.In(r, unicode.Cc, unicode.Cf) {
			return "", apierr.BadRequest(apierr.CodeValidationFailed, "username must not contain whitespace or control characters").
				WithField("username")
		}
	}
	return username, nil
}

// ValidateNewPassword validates complexity rules and enforces MaxPasswordBytes for newly set passwords.
func ValidateNewPassword(password string) error {
	if err := ValidatePasswordPolicy(password); err != nil {
		return err
	}
	if len(password) > MaxPasswordBytes {
		return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("password must not exceed %d bytes", MaxPasswordBytes)).
			WithField("password")
	}
	return nil
}

// ValidatePasswordPolicy checks the spec policy: >=8 chars, containing uppercase, lowercase, and digit.
func ValidatePasswordPolicy(password string) error {
	if len(password) < 8 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "password must be at least 8 characters long").
			WithField("password").
			WithSuggestion("use at least 8 characters including uppercase, lowercase, and a digit")
	}
	var hasUpper, hasLower, hasDigit bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return apierr.BadRequest(apierr.CodeValidationFailed, "password must contain uppercase letters, lowercase letters, and digits").
			WithField("password").
			WithSuggestion("include at least one uppercase letter, one lowercase letter, and one number")
	}
	return nil
}

// HashPassword computes an Argon2id PHC hash guarded by the global single-concurrency semaphore.
func HashPassword(ctx context.Context, password string) (string, error) {
	if err := acquireArgonSem(ctx); err != nil {
		return "", err
	}
	defer releaseArgonSem()

	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate argon2 salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemoryKiB,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies a plaintext password against a stored Argon2id PHC hash
// guarded by the global single-concurrency semaphore.
func VerifyPassword(ctx context.Context, password, encodedHash string) (bool, error) {
	if len(password) > MaxLoginPasswordBytes {
		return false, nil
	}

	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, fmt.Errorf("invalid argon2id hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || fmt.Sprintf("v=%d", version) != parts[2] {
		return false, fmt.Errorf("parse argon2 version")
	}
	if version != argon2.Version {
		return false, fmt.Errorf("unsupported argon2 version: %d", version)
	}
	var mem, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil || fmt.Sprintf("m=%d,t=%d,p=%d", mem, timeCost, threads) != parts[3] {
		return false, fmt.Errorf("parse argon2 params")
	}
	if mem == 0 || mem > maxArgonMemoryKiB || timeCost < 1 || timeCost > maxArgonTime || threads < 1 || threads > maxArgonThreads {
		return false, fmt.Errorf("argon2 params out of allowed bounds")
	}
	if len(parts[4]) < base64.RawStdEncoding.EncodedLen(minArgonSaltLen) || len(parts[4]) > base64.RawStdEncoding.EncodedLen(maxArgonSaltLen) {
		return false, fmt.Errorf("argon2 salt length out of allowed bounds")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("decode argon2 salt: %w", err)
	}
	if len(salt) < minArgonSaltLen || len(salt) > maxArgonSaltLen {
		return false, fmt.Errorf("argon2 salt length out of allowed bounds")
	}
	if len(parts[5]) < base64.RawStdEncoding.EncodedLen(minArgonHashLen) || len(parts[5]) > base64.RawStdEncoding.EncodedLen(maxArgonHashLen) {
		return false, fmt.Errorf("argon2 hash length out of allowed bounds")
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("decode argon2 hash: %w", err)
	}
	if len(expectedHash) < minArgonHashLen || len(expectedHash) > maxArgonHashLen {
		return false, fmt.Errorf("argon2 hash length out of allowed bounds")
	}

	if err := acquireArgonSem(ctx); err != nil {
		return false, err
	}
	defer releaseArgonSem()

	computed := argon2.IDKey([]byte(password), salt, timeCost, mem, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

func acquireArgonSem(ctx context.Context) error {
	select {
	case globalArgonSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseArgonSem() {
	<-globalArgonSem
}
