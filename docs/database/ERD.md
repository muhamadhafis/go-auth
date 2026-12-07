# Database ERD

```mermaid
erDiagram
    auth_users ||--o{ auth_oauth_accounts : has
    auth_users {
        uuid id PK
        text username "nullable, unique case-insensitive"
        text email "not null, unique case-insensitive"
        text password_hash "nullable, PHC Argon2id"
        timestamptz created_at
        timestamptz updated_at
    }
    auth_oauth_accounts {
        text provider PK
        text provider_user_id PK
        uuid user_id FK
        timestamptz created_at
    }
    sessions {
        text token PK
        bytea data
        timestamptz expiry
    }
```

## Indexes

- `auth_users_email_lower_uq`: `UNIQUE (LOWER(email))`
- `auth_users_username_lower_uq`: `UNIQUE (LOWER(username)) WHERE username IS NOT NULL`
- `auth_oauth_accounts_user_id_idx`: `INDEX (user_id)`
- `sessions_expiry_idx`: `INDEX (expiry)`
