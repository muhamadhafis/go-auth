package auth

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	params := DefaultArgon2Params()

	hash1, err := HashPassword("correct-horse-battery", params)
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if !strings.HasPrefix(hash1, "$argon2id$v=19$") {
		t.Fatalf("unexpected PHC prefix: %s", hash1)
	}

	hash2, err := HashPassword("correct-horse-battery", params)
	if err != nil {
		t.Fatalf("second HashPassword returned error: %v", err)
	}
	if hash1 == hash2 {
		t.Fatal("expected distinct hashes due to unique random salt")
	}

	ok, err := VerifyPassword("correct-horse-battery", hash1)
	if err != nil || !ok {
		t.Fatalf("expected valid password match, got ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("wrong-password", hash1)
	if err != nil {
		t.Fatalf("unexpected error verifying wrong password: %v", err)
	}
	if ok {
		t.Fatal("expected wrong password to fail verification")
	}
}

func TestVerifyPasswordAcrossChangedParams(t *testing.T) {
	custom := Argon2Params{
		Memory:      32768,
		Iterations:  3,
		Parallelism: 2,
		SaltLength:  16,
		KeyLength:   32,
	}

	hash, err := HashPassword("custom-params-secret", custom)
	if err != nil {
		t.Fatalf("HashPassword with custom params failed: %v", err)
	}

	ok, err := VerifyPassword("custom-params-secret", hash)
	if err != nil || !ok {
		t.Fatalf("expected custom-param PHC hash to verify, got ok=%v err=%v", ok, err)
	}
}

func TestVerifyPasswordRejectsMalformed(t *testing.T) {
	cases := []string{
		"",
		"$bcrypt$v=19$m=19456,t=2,p=1$abcd$efgh",
		"$argon2id$v=99$m=19456,t=2,p=1$abcd$efgh",
		"$argon2id$v=19$m=0,t=2,p=1$abcd$efgh",
		"$argon2id$v=19$m=19456,t=2,p=1$!!!invalid$efgh",
		"$argon2id$v=19$m=19456,t=2,p=1$YWJjZA$!!!invalid",
	}

	for _, tc := range cases {
		ok, err := VerifyPassword("anything", tc)
		if err == nil || ok {
			t.Errorf("expected error for malformed hash %q, got ok=%v err=%v", tc, ok, err)
		}
	}
}

func TestPasswordPolicyValidation(t *testing.T) {
	def := DefaultPasswordPolicy()
	if err := def.Validate("short11char"); err == nil {
		t.Fatal("expected default policy to reject 11-character password")
	}
	if err := def.Validate("valid12chars"); err != nil {
		t.Fatalf("expected default policy to accept 12-character password, got %v", err)
	}
	if err := def.Validate(strings.Repeat("a", 129)); err == nil {
		t.Fatal("expected default policy to reject password > 128 runes")
	}
	if err := def.Validate("passphraseéé"); err != nil {
		t.Fatalf("expected 12 unicode runes to pass, got %v", err)
	}

	strict := PasswordPolicy{
		MinLength:        12,
		RequireUppercase: true,
		RequireDigit:     true,
		RequireSymbol:    true,
	}
	for _, tc := range []struct {
		name    string
		pw      string
		wantErr bool
	}{
		{"missing upper", "abcdefghij1!", true},
		{"missing digit", "Abcdefghijk!", true},
		{"missing symbol", "Abcdefghij12", true},
		{"too short even with complexity", "Abcdef123!@", true},
		{"satisfies all", "Abcdefghij1!", false},
	} {
		err := strict.Validate(tc.pw)
		if tc.wantErr && err == nil {
			t.Errorf("%s: expected validation error for %q", tc.name, tc.pw)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: unexpected error for %q: %v", tc.name, tc.pw, err)
		}
	}

	invalid := PasswordPolicy{MinLength: 20, MaxLength: 10}
	if err := invalid.Validate("longenoughpassword123"); err == nil {
		t.Fatal("expected error when MinLength > MaxLength")
	}
}
