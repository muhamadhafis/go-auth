package auth

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPGStoreOAuthPreATOAndConcurrency(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL store OAuth test")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("pgxpool.New failed: %v", err)
	}
	t.Cleanup(pool.Close)

	store := newPGStore(pool)
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}

	cleanup := func() {
		_, _ = pool.Exec(ctx, "DELETE FROM auth_users WHERE LOWER(email) IN ($1, $2)",
			"pg_oauth_race@example.com", "pg_preato_local@example.com")
	}
	cleanup()
	t.Cleanup(cleanup)

	// Pre-ATO check against real PostgreSQL: unverified local account blocks Google auto-link.
	localRec, err := store.CreateUser(ctx, "pg_preato_local@example.com", nil, "dummyhash", "staff")
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if localRec.EmailVerified || localRec.Role != "staff" || localRec.SessionVersion != 1 {
		t.Fatalf("unexpected local user record: %+v", localRec)
	}
	if _, _, err := store.FindOrCreateOAuthUser(ctx, ProviderGoogle, "sub-preato", "pg_preato_local@example.com", "staff"); !errors.Is(err, ErrAccountLinkBlocked) {
		t.Fatalf("expected ErrAccountLinkBlocked for unverified local user, got %v", err)
	}

	// Concurrent first-time Google logins for the same email/sub should both succeed without 23505 failure.
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	ids := make(chan string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec, _, err := store.FindOrCreateOAuthUser(ctx, ProviderGoogle, "sub-race-1", "pg_oauth_race@example.com", "staff")
			if err != nil {
				errs <- err
				return
			}
			ids <- rec.ID
		}()
	}
	wg.Wait()
	close(errs)
	close(ids)

	for err := range errs {
		t.Fatalf("concurrent FindOrCreateOAuthUser failed: %v", err)
	}
	var firstID string
	for id := range ids {
		if firstID == "" {
			firstID = id
		} else if id != firstID {
			t.Fatalf("expected both concurrent logins to resolve to same user ID, got %s and %s", firstID, id)
		}
	}
}
