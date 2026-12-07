# Glossary

- **Identifier:** Single login input accepting either an `email` or a `username` case-insensitively.
- **PHC String:** Structured text format (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`) storing algorithm, version, parameters, salt, and digest in a single column.
- **PKCE (Proof Key for Code Exchange):** OAuth2 extension using `code_verifier` and `S256` `code_challenge` to protect authorization codes from interception.
- **Session Fixation:** Attack where an adversary forces a known session ID before login; mitigated by calling `RenewToken` + `Clear` on every login.
- **Pre-Account Takeover (Pre-ATO):** Attack where an adversary pre-registers a victim's unverified email locally and waits for the victim to sign in via OAuth; mitigated by blocking auto-link onto accounts where `email_verified = FALSE`.
- **Headless API:** Direct Go methods on `*Auth` (`Register`, `Authenticate`, `SetRole`, `SetUsername`, `SetPassword`, `ChangePassword`, `LoginSession`, `LogoutSession`) usable outside `a.Handler()`.
