package auth

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/001_init.sql
var initialMigrationSQL string

var errRetryOAuthTx = errors.New("auth: retry oauth transaction")

// MigrationSQL returns the embedded, idempotent PostgreSQL DDL for external migration tools.
func MigrationSQL() string {
	return initialMigrationSQL
}

type userRecord struct {
	ID             string
	Username       *string
	Email          string
	EmailVerified  bool
	Role           string
	PasswordHash   *string
	SessionVersion int
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func (r *userRecord) toUser() *User {
	var username *string
	if r.Username != nil {
		v := *r.Username
		username = &v
	}
	return &User{
		ID:            r.ID,
		Username:      username,
		Email:         r.Email,
		EmailVerified: r.EmailVerified,
		Role:          r.Role,
		HasPassword:   r.PasswordHash != nil && *r.PasswordHash != "",
		CreatedAt:     r.CreatedAt,
		UpdatedAt:     r.UpdatedAt,
	}
}

type userRepository interface {
	Migrate(ctx context.Context) error
	CreateUser(ctx context.Context, email string, username *string, passwordHash, role string) (*userRecord, error)
	FindByIdentifier(ctx context.Context, identifier string) (*userRecord, error)
	FindByID(ctx context.Context, id string) (*userRecord, error)
	SetUsername(ctx context.Context, userID, username string) (*userRecord, error)
	SetRole(ctx context.Context, userID, role string) (*userRecord, error)
	SetPasswordHash(ctx context.Context, userID, passwordHash string) error
	FindOrCreateOAuthUser(ctx context.Context, provider, providerUserID, email, defaultRole string) (*userRecord, bool, error)
}

type pgStore struct {
	pool *pgxpool.Pool
}

func newPGStore(pool *pgxpool.Pool) *pgStore {
	return &pgStore{pool: pool}
}

func scanUserRecord(row pgx.Row) (*userRecord, error) {
	var rec userRecord
	err := row.Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.EmailVerified,
		&rec.Role,
		&rec.PasswordHash,
		&rec.SessionVersion,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *pgStore) Migrate(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, initialMigrationSQL); err != nil {
		return fmt.Errorf("auth: migrate schema: %w", err)
	}
	return nil
}

func (s *pgStore) CreateUser(ctx context.Context, email string, username *string, passwordHash, role string) (*userRecord, error) {
	const query = `
		INSERT INTO auth_users (email, username, password_hash, role)
		VALUES ($1, $2, $3, $4)
		RETURNING id::text, username, email, email_verified, role, password_hash, session_version, created_at, updated_at
	`
	rec, err := scanUserRecord(s.pool.QueryRow(ctx, query, email, username, passwordHash, role))
	if err != nil {
		return nil, mapPGError(err)
	}
	return rec, nil
}

func (s *pgStore) FindByIdentifier(ctx context.Context, identifier string) (*userRecord, error) {
	const query = `
		SELECT id::text, username, email, email_verified, role, password_hash, session_version, created_at, updated_at
		FROM auth_users
		WHERE LOWER(email) = LOWER($1) OR LOWER(username) = LOWER($1)
		LIMIT 1
	`
	rec, err := scanUserRecord(s.pool.QueryRow(ctx, query, identifier))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return rec, nil
}

func (s *pgStore) FindByID(ctx context.Context, id string) (*userRecord, error) {
	const query = `
		SELECT id::text, username, email, email_verified, role, password_hash, session_version, created_at, updated_at
		FROM auth_users
		WHERE id = $1::uuid
	`
	rec, err := scanUserRecord(s.pool.QueryRow(ctx, query, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || isPGCode(err, "22P02") {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return rec, nil
}

func (s *pgStore) SetUsername(ctx context.Context, userID, username string) (*userRecord, error) {
	const query = `
		UPDATE auth_users
		SET username = $2, updated_at = NOW()
		WHERE id = $1::uuid
		RETURNING id::text, username, email, email_verified, role, password_hash, session_version, created_at, updated_at
	`
	rec, err := scanUserRecord(s.pool.QueryRow(ctx, query, userID, username))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || isPGCode(err, "22P02") {
			return nil, ErrUserNotFound
		}
		return nil, mapPGError(err)
	}
	return rec, nil
}

func (s *pgStore) SetRole(ctx context.Context, userID, role string) (*userRecord, error) {
	const query = `
		UPDATE auth_users
		SET role = $2, updated_at = NOW()
		WHERE id = $1::uuid
		RETURNING id::text, username, email, email_verified, role, password_hash, session_version, created_at, updated_at
	`
	rec, err := scanUserRecord(s.pool.QueryRow(ctx, query, userID, role))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || isPGCode(err, "22P02") {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return rec, nil
}

func (s *pgStore) SetPasswordHash(ctx context.Context, userID, passwordHash string) error {
	const query = `
		UPDATE auth_users
		SET password_hash = $2, session_version = session_version + 1, updated_at = NOW()
		WHERE id = $1::uuid
	`
	tag, err := s.pool.Exec(ctx, query, userID, passwordHash)
	if err != nil {
		if isPGCode(err, "22P02") {
			return ErrUserNotFound
		}
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *pgStore) FindOrCreateOAuthUser(ctx context.Context, provider, providerUserID, email, defaultRole string) (*userRecord, bool, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		rec, created, err := s.findOrCreateOAuthUserOnce(ctx, provider, providerUserID, email, defaultRole)
		if !errors.Is(err, errRetryOAuthTx) {
			return rec, created, err
		}
		lastErr = err
	}
	return nil, false, lastErr
}

func (s *pgStore) findOrCreateOAuthUserOnce(ctx context.Context, provider, providerUserID, email, defaultRole string) (*userRecord, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback(ctx)

	const findLinkedQuery = `
		SELECT u.id::text, u.username, u.email, u.email_verified, u.role, u.password_hash, u.session_version, u.created_at, u.updated_at
		FROM auth_oauth_accounts oa
		JOIN auth_users u ON u.id = oa.user_id
		WHERE oa.provider = $1 AND oa.provider_user_id = $2
	`
	rec, err := scanUserRecord(tx.QueryRow(ctx, findLinkedQuery, provider, providerUserID))
	if err == nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, false, err
		}
		return rec, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}

	const findByEmailQuery = `
		SELECT id::text, username, email, email_verified, role, password_hash, session_version, created_at, updated_at
		FROM auth_users
		WHERE LOWER(email) = LOWER($1)
		LIMIT 1
	`
	rec, err = scanUserRecord(tx.QueryRow(ctx, findByEmailQuery, email))
	if err == nil {
		// Prevent pre-account takeover: never auto-link a verified OAuth identity to an unverified local account.
		if !rec.EmailVerified {
			return nil, false, ErrAccountLinkBlocked
		}
		const linkQuery = `
			INSERT INTO auth_oauth_accounts (provider, provider_user_id, user_id)
			VALUES ($1, $2, $3::uuid)
		`
		if _, err := tx.Exec(ctx, linkQuery, provider, providerUserID, rec.ID); err != nil {
			if isPGCode(err, "23505") {
				return nil, false, errRetryOAuthTx
			}
			return nil, false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, false, err
		}
		return rec, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}

	const createUserQuery = `
		INSERT INTO auth_users (email, email_verified, role)
		VALUES ($1, TRUE, $2)
		RETURNING id::text, username, email, email_verified, role, password_hash, session_version, created_at, updated_at
	`
	rec, err = scanUserRecord(tx.QueryRow(ctx, createUserQuery, email, defaultRole))
	if err != nil {
		if isPGCode(err, "23505") {
			return nil, false, errRetryOAuthTx
		}
		return nil, false, mapPGError(err)
	}

	const insertOAuthQuery = `
		INSERT INTO auth_oauth_accounts (provider, provider_user_id, user_id)
		VALUES ($1, $2, $3::uuid)
	`
	if _, err := tx.Exec(ctx, insertOAuthQuery, provider, providerUserID, rec.ID); err != nil {
		if isPGCode(err, "23505") {
			return nil, false, errRetryOAuthTx
		}
		return nil, false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	return rec, true, nil
}

func mapPGError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		switch pgErr.ConstraintName {
		case "auth_users_email_lower_uq":
			return ErrEmailTaken
		case "auth_users_username_lower_uq":
			return ErrUsernameTaken
		}
	}
	return err
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}
