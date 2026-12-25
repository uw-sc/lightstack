package keystone

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// failRevocationDB fails the revocation event written inside a transaction; the pool's own
// statements pass, so an event written through the pool instead of the transaction succeeds.
type failRevocationDB struct{ database.DB }
type failRevocationTx struct{ database.Tx }

func (d failRevocationDB) Begin(ctx context.Context) (database.Tx, error) {
	tx, err := d.DB.Begin(ctx)
	return failRevocationTx{tx}, err
}

func (tx failRevocationTx) Exec(ctx context.Context, query string, args ...any) (database.Result, error) {
	if strings.Contains(query, "INSERT INTO token_revocation_events") {
		return nil, errors.New("injected revocation failure")
	}
	return tx.Tx.Exec(ctx, query, args...)
}

// TestPasswordChangeAndRevocationShareATransaction: a password change and the user event ending the
// user's tokens commit together (writeUser). When the event cannot be written, both PATCH
// /v3/users/{id} with a password and POST /v3/users/{id}/password answer 500 and the password stays.
func TestPasswordChangeAndRevocationShareATransaction(t *testing.T) {
	requireDB(t)
	ctx := context.Background()
	userID := uuid.NewString()
	hash, err := bcrypt.GenerateFromPassword([]byte("original-secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testPool.Exec(ctx, "INSERT INTO users (id, name, password_hash, enabled, domain_id) VALUES ($1, $2, $3, true, $4)",
		userID, "atomic-"+userID[:8], string(hash), defaultDomainID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = testPool.Exec(ctx, "DELETE FROM users WHERE id = $1", userID) })

	db := failRevocationDB{testPool}
	r := gin.New()
	NewService(db, testRelease, NewAuthService(db, rgwCompatTestSecret, time.Hour)).RegisterRoutes(&r.RouterGroup, func(c *gin.Context) {
		c.Set("user_id", userID)
		c.Set("roles", []string{"admin"})
	}, passBody)
	stored := func() string {
		t.Helper()
		var h string
		if err := testPool.QueryRow(ctx, "SELECT password_hash FROM users WHERE id = $1", userID).Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}

	for _, req := range []struct{ method, path, body string }{
		{http.MethodPatch, "/v3/users/" + userID, `{"user": {"password": "new-secret"}}`},
		{http.MethodPost, "/v3/users/" + userID + "/password", `{"user": {"original_password": "original-secret", "password": "new-secret"}}`},
	} {
		if code, body := doReqBody(r, req.method, req.path, req.body, nil); code != http.StatusInternalServerError {
			t.Errorf("%s %s with the revocation failing: %d %s; want 500", req.method, req.path, code, body)
		}
		if got := stored(); got != string(hash) {
			t.Errorf("%s %s: the password changed although its revocation failed", req.method, req.path)
		}
	}
}
