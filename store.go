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

func MigrationSQL() string {
	return initialMigrationSQL
}

type userRecord struct {
	ID           string
	Username     *string
	Email        string
	PasswordHash *string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func (r *userRecord) toUser() *User {
	var username *string
	if r.Username != nil {
		v := *r.Username
		username = &v
	}
	return &User{
		ID:          r.ID,
		Username:    username,
		Email:       r.Email,
		HasPassword: r.PasswordHash != nil && *r.PasswordHash != "",
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
}

type userRepository interface {
	Migrate(ctx context.Context) error
	CreateUser(ctx context.Context, email string, username *string, passwordHash string) (*userRecord, error)
	FindByIdentifier(ctx context.Context, identifier string) (*userRecord, error)
	FindByID(ctx context.Context, id string) (*userRecord, error)
	SetUsername(ctx context.Context, userID, username string) (*userRecord, error)
	SetPasswordHash(ctx context.Context, userID, passwordHash string) error
	FindOrCreateOAuthUser(ctx context.Context, provider, providerUserID, email string) (*userRecord, bool, error)
}

type pgStore struct {
	pool *pgxpool.Pool
}

func newPGStore(pool *pgxpool.Pool) *pgStore {
	return &pgStore{pool: pool}
}

func (s *pgStore) Migrate(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, initialMigrationSQL); err != nil {
		return fmt.Errorf("auth: migrate schema: %w", err)
	}
	return nil
}

func (s *pgStore) CreateUser(ctx context.Context, email string, username *string, passwordHash string) (*userRecord, error) {
	const query = `
		INSERT INTO auth_users (email, username, password_hash)
		VALUES ($1, $2, $3)
		RETURNING id::text, username, email, password_hash, created_at, updated_at
	`
	var rec userRecord
	err := s.pool.QueryRow(ctx, query, email, username, passwordHash).Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.PasswordHash,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	return &rec, nil
}

func (s *pgStore) FindByIdentifier(ctx context.Context, identifier string) (*userRecord, error) {
	const query = `
		SELECT id::text, username, email, password_hash, created_at, updated_at
		FROM auth_users
		WHERE LOWER(email) = LOWER($1) OR LOWER(username) = LOWER($1)
		LIMIT 1
	`
	var rec userRecord
	err := s.pool.QueryRow(ctx, query, identifier).Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.PasswordHash,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *pgStore) FindByID(ctx context.Context, id string) (*userRecord, error) {
	const query = `
		SELECT id::text, username, email, password_hash, created_at, updated_at
		FROM auth_users
		WHERE id = $1::uuid
	`
	var rec userRecord
	err := s.pool.QueryRow(ctx, query, id).Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.PasswordHash,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || isPGCode(err, "22P02") {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *pgStore) SetUsername(ctx context.Context, userID, username string) (*userRecord, error) {
	const query = `
		UPDATE auth_users
		SET username = $2, updated_at = NOW()
		WHERE id = $1::uuid
		RETURNING id::text, username, email, password_hash, created_at, updated_at
	`
	var rec userRecord
	err := s.pool.QueryRow(ctx, query, userID, username).Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.PasswordHash,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || isPGCode(err, "22P02") {
			return nil, ErrUserNotFound
		}
		return nil, mapPGError(err)
	}
	return &rec, nil
}

func (s *pgStore) SetPasswordHash(ctx context.Context, userID, passwordHash string) error {
	const query = `
		UPDATE auth_users
		SET password_hash = $2, updated_at = NOW()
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

func (s *pgStore) FindOrCreateOAuthUser(ctx context.Context, provider, providerUserID, email string) (*userRecord, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback(ctx)

	const findLinkedQuery = `
		SELECT u.id::text, u.username, u.email, u.password_hash, u.created_at, u.updated_at
		FROM auth_oauth_accounts oa
		JOIN auth_users u ON u.id = oa.user_id
		WHERE oa.provider = $1 AND oa.provider_user_id = $2
	`
	var rec userRecord
	err = tx.QueryRow(ctx, findLinkedQuery, provider, providerUserID).Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.PasswordHash,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err == nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, false, err
		}
		return &rec, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}

	const findByEmailQuery = `
		SELECT id::text, username, email, password_hash, created_at, updated_at
		FROM auth_users
		WHERE LOWER(email) = LOWER($1)
		LIMIT 1
	`
	err = tx.QueryRow(ctx, findByEmailQuery, email).Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.PasswordHash,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err == nil {
		const linkQuery = `
			INSERT INTO auth_oauth_accounts (provider, provider_user_id, user_id)
			VALUES ($1, $2, $3::uuid)
			ON CONFLICT (provider, provider_user_id) DO NOTHING
		`
		if _, err := tx.Exec(ctx, linkQuery, provider, providerUserID, rec.ID); err != nil {
			return nil, false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, false, err
		}
		return &rec, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}

	const createUserQuery = `
		INSERT INTO auth_users (email)
		VALUES ($1)
		RETURNING id::text, username, email, password_hash, created_at, updated_at
	`
	err = tx.QueryRow(ctx, createUserQuery, email).Scan(
		&rec.ID,
		&rec.Username,
		&rec.Email,
		&rec.PasswordHash,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		return nil, false, mapPGError(err)
	}

	const insertOAuthQuery = `
		INSERT INTO auth_oauth_accounts (provider, provider_user_id, user_id)
		VALUES ($1, $2, $3::uuid)
	`
	if _, err := tx.Exec(ctx, insertOAuthQuery, provider, providerUserID, rec.ID); err != nil {
		return nil, false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	return &rec, true, nil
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
