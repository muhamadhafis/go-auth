package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2Params configures the Argon2id password hashing cost parameters.
type Argon2Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Params returns OWASP-aligned Argon2id defaults (19 MiB, 2 iterations, 1 thread).
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:      19456,
		Iterations:  2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}

func (p Argon2Params) validate() error {
	if p.Memory == 0 || p.Iterations == 0 || p.Parallelism == 0 {
		return errors.New("auth: argon2 memory, iterations, and parallelism must be positive")
	}
	if p.SaltLength < 16 || p.KeyLength < 16 {
		return errors.New("auth: argon2 salt and key length must be at least 16 bytes")
	}
	return nil
}

// PasswordPolicy defines length and optional character-class requirements for new passwords.
type PasswordPolicy struct {
	MinLength        int
	MaxLength        int
	RequireUppercase bool
	RequireDigit     bool
	RequireSymbol    bool
}

// DefaultPasswordPolicy requires 12–128 Unicode runes with optional complexity flags disabled.
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLength: 12,
		MaxLength: 128,
	}
}

func (p PasswordPolicy) normalized() (PasswordPolicy, error) {
	if p.MinLength < 0 || p.MaxLength < 0 {
		return PasswordPolicy{}, errors.New("auth: password policy lengths cannot be negative")
	}
	if p.MinLength == 0 {
		p.MinLength = 12
	}
	if p.MaxLength == 0 {
		p.MaxLength = 128
	}
	if p.MinLength > p.MaxLength {
		return PasswordPolicy{}, errors.New("auth: password policy min length cannot exceed max length")
	}
	return p, nil
}

// Validate checks password against the policy rules.
func (p PasswordPolicy) Validate(password string) error {
	pol, err := p.normalized()
	if err != nil {
		return err
	}

	n := utf8.RuneCountInString(password)
	if n < pol.MinLength || n > pol.MaxLength {
		return fmt.Errorf("password must be between %d and %d characters", pol.MinLength, pol.MaxLength)
	}

	if !pol.RequireUppercase && !pol.RequireDigit && !pol.RequireSymbol {
		return nil
	}

	var hasUpper, hasDigit, hasSymbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSymbol = true
		}
	}

	if pol.RequireUppercase && !hasUpper {
		return errors.New("password must contain at least one uppercase letter")
	}
	if pol.RequireDigit && !hasDigit {
		return errors.New("password must contain at least one digit")
	}
	if pol.RequireSymbol && !hasSymbol {
		return errors.New("password must contain at least one symbol")
	}
	return nil
}

// HashPassword hashes password with Argon2id and returns a PHC-formatted string.
func HashPassword(password string, params Argon2Params) (string, error) {
	if err := params.validate(); err != nil {
		return "", err
	}

	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, params.Iterations, params.Memory, params.Parallelism, params.KeyLength)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.Memory,
		params.Iterations,
		params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies a plaintext password against a PHC-formatted Argon2id hash in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("auth: invalid argon2id hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, errors.New("auth: invalid argon2id version")
	}
	if version != argon2.Version {
		return false, errors.New("auth: incompatible argon2id version")
	}

	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, errors.New("auth: invalid argon2id parameters")
	}
	if memory == 0 || iterations == 0 || parallelism == 0 {
		return false, errors.New("auth: argon2id parameters must be positive")
	}

	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, errors.New("auth: invalid argon2id salt")
	}

	expectedHash, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(expectedHash) == 0 {
		return false, errors.New("auth: invalid argon2id digest")
	}

	actualHash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1, nil
}
