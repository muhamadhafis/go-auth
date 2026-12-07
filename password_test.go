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
