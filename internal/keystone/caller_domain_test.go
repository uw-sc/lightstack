package keystone

import (
	"context"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/golang-jwt/jwt/v5"
)

// countingDB counts the statements a validation sends.
type countingDB struct {
	database.DB
	n int
}

func (d *countingDB) QueryRow(ctx context.Context, sql string, args ...any) database.Row {
	d.n++
	return d.DB.QueryRow(ctx, sql, args...)
}

func (d *countingDB) Query(ctx context.Context, sql string, args ...any) (database.Rows, error) {
	d.n++
	return d.DB.Query(ctx, sql, args...)
}

func (d *countingDB) Exec(ctx context.Context, sql string, args ...any) (database.Result, error) {
	d.n++
	return d.DB.Exec(ctx, sql, args...)
}

// TestValidateTokenCarriesProjectDomain: validation returns the token project's domain, read by the
// liveness check it already runs, so Identity's domain-bound rules need no query of their own
// (SPEC-039 R3, T005). An unscoped token carries none.
func TestValidateTokenCarriesProjectDomain(t *testing.T) {
	requireDB(t)
	const project, domain = "00000000-0000-0000-0000-000000000002", "00000000-0000-0000-0000-000000000100"
	db := &countingDB{DB: testPool}
	svc := NewAuthService(db, rgwCompatTestSecret, time.Hour)
	exp := time.Now().Add(time.Hour)

	scoped := mintTestToken(t, &TokenClaims{UserID: "00000000-0000-0000-0000-000000000001", ProjectID: project,
		Roles: []string{"admin"}, RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(exp)}})
	claims, err := svc.ValidateTokenContext(context.Background(), scoped)
	if err != nil {
		t.Fatalf("validate a scoped token: %v", err)
	}
	if claims.ProjectDomainID != domain {
		t.Errorf("ProjectDomainID = %q; want the project's domain %q", claims.ProjectDomainID, domain)
	}
	if db.n != 2 {
		t.Errorf("validation sent %d statements; want 2 (revocation, liveness): the domain must come from the liveness query", db.n)
	}

	unscoped := mintTestToken(t, &TokenClaims{UserID: "00000000-0000-0000-0000-000000000001",
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(exp)}})
	claims, err = svc.ValidateTokenContext(context.Background(), unscoped)
	if err != nil {
		t.Fatalf("validate an unscoped token: %v", err)
	}
	if claims.ProjectDomainID != "" {
		t.Errorf("unscoped token: ProjectDomainID = %q; want empty", claims.ProjectDomainID)
	}
}
