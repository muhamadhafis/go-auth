package auth_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	auth "github.com/muhamadhafis/go-auth"
)

func ExamplePasswordPolicy_Validate() {
	policy := auth.PasswordPolicy{
		MinLength:        12,
		RequireUppercase: true,
		RequireDigit:     true,
		RequireSymbol:    true,
	}

	fmt.Println(policy.Validate("weakpass") != nil)
	fmt.Println(policy.Validate("StrongPass123!") == nil)
	// Output:
	// true
	// true
}

func ExampleContextWithUser() {
	req := httptest.NewRequest(http.MethodGet, "/api/profile", nil)
	req = req.WithContext(auth.ContextWithUser(req.Context(), &auth.User{
		ID:    "user-1",
		Email: "manager@example.com",
		Role:  "manager",
	}))

	user, ok := auth.UserFromContext(req.Context())
	fmt.Println(ok, user.Email, user.Role)
	// Output:
	// true manager@example.com manager
}

func ExampleMigrationSQL() {
	sql := auth.MigrationSQL()
	fmt.Println(strings.Contains(sql, "CREATE TABLE IF NOT EXISTS auth_users"))
	fmt.Println(strings.Contains(strings.ToLower(sql), "public."))
	// Output:
	// true
	// false
}

func ExampleNew() {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	a, err := auth.New(pool)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	if err := a.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	_ = a.Middleware(mux)
}

func ExampleWithRoleHierarchy() {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	a, err := auth.New(
		pool,
		auth.WithRoleHierarchy("staff", "supervisor", "manager", "director", "admin"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mux := http.NewServeMux()
	mux.Handle("GET /api/audit", a.RequireRoles("supervisor", "director")(okHandler))
	mux.Handle("GET /api/approval", a.RequireMinRole("manager")(okHandler))
	_ = a.Middleware(mux)
}
