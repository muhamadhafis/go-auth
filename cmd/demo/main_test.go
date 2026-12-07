package main

import (
	"strings"
	"testing"
)

func TestReadDemoPasswordPolicyFromEnv(t *testing.T) {
	t.Setenv("AUTH_PASSWORD_MIN_LENGTH", "16")
	t.Setenv("AUTH_PASSWORD_REQUIRE_UPPER", "true")
	t.Setenv("AUTH_PASSWORD_REQUIRE_DIGIT", "true")
	t.Setenv("AUTH_PASSWORD_REQUIRE_SYMBOL", "true")

	p := readDemoPasswordPolicy()
	if p.MinLength != 16 || !p.RequireUppercase || !p.RequireDigit || !p.RequireSymbol {
		t.Fatalf("unexpected demo password policy: %+v", p)
	}
}

func TestEnvBoolDefaultsClosed(t *testing.T) {
	t.Setenv("DEMO_ALLOW_ROLE_SWITCH", "")
	if envBool("DEMO_ALLOW_ROLE_SWITCH", false) {
		t.Fatal("expected empty DEMO_ALLOW_ROLE_SWITCH to default false")
	}

	t.Setenv("DEMO_ALLOW_ROLE_SWITCH", "invalid")
	if envBool("DEMO_ALLOW_ROLE_SWITCH", false) {
		t.Fatal("expected invalid DEMO_ALLOW_ROLE_SWITCH to fall back to false")
	}

	t.Setenv("DEMO_ALLOW_ROLE_SWITCH", "true")
	if !envBool("DEMO_ALLOW_ROLE_SWITCH", false) {
		t.Fatal("expected DEMO_ALLOW_ROLE_SWITCH=true to parse true")
	}
}

func TestEmbeddedIndexHTMLContainsAccessibleConsoleControls(t *testing.T) {
	html := string(indexHTML)
	required := []string{
		`lang="en"`,
		`prefers-color-scheme: dark`,
		`prefers-reduced-motion: reduce`,
		`:focus-visible`,
		`role="tablist"`,
		`/api/demo/config`,
		`/api/manager`,
		`/api/audit`,
		`/api/demo/role`,
		`"staff"`,
	}
	for _, needle := range required {
		if !strings.Contains(html, needle) {
			t.Errorf("embedded index.html missing expected marker %q", needle)
		}
	}
	if strings.Contains(html, "innerHTML") {
		t.Fatal("embedded index.html must avoid innerHTML to prevent DOM XSS")
	}
}
