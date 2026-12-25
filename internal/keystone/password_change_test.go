package keystone

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The password change authenticates the user as a token issue does (identity/core.py:1678-1686,
// identity/backends/sql.py:63-76): a wrong original password first, then a disabled user, each 401.
// A change, by the user or by an administrator's PATCH, and an administrator disabling the user end
// every token the user holds with one user event (core.py:1375-1379, :1702).

// passwordChange sends POST /v3/users/{id}/password without a token.
func passwordChange(r http.Handler, userID, original, password string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v3/users/"+userID+"/password",
		strings.NewReader(`{"user": {"original_password": "`+original+`", "password": "`+password+`"}}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// adminPatchUser sends PATCH /v3/users/{id} as an administrator.
func adminPatchUser(r http.Handler, userID, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPatch, "/v3/users/"+userID, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", userID)
	req.Header.Set("X-Test-Roles", "admin")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func passwordHash(t *testing.T, userID string) string {
	t.Helper()
	var hash string
	if err := testPool.QueryRow(context.Background(), "SELECT password_hash FROM users WHERE id = $1", userID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestChangePasswordOfDisabledUser(t *testing.T) {
	requireIdentityDB(t)
	authSvc := newTokenAuthService()
	r := newTokenRouter(testRelease, authSvc)
	id, _, password := seedPasswordUser(t, authSvc)
	mustExecIdentity(t, "UPDATE users SET enabled = false WHERE id = $1", id)
	before := passwordHash(t, id)

	w := passwordChange(r, id, "wrong", "Spec039-changed")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), authFailed) {
		t.Errorf("wrong original of a disabled user: %d %s; want 401 %q (the password is checked first)", w.Code, w.Body.String(), authFailed)
	}
	w = passwordChange(r, id, password, "Spec039-changed")
	if want := "The account is disabled for user: " + id + "."; w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), want) {
		t.Errorf("right original of a disabled user: %d %s; want 401 %q", w.Code, w.Body.String(), want)
	}
	if passwordHash(t, id) != before {
		t.Error("a disabled user's password changed")
	}
}

func TestChangePasswordEndsTheUsersTokens(t *testing.T) {
	requireIdentityDB(t)
	authSvc := newTokenAuthService()
	r := newTokenRouter(testRelease, authSvc)
	id, name, password := seedPasswordUser(t, authSvc)
	old := issueUserToken(t, r, name, password)

	if w := passwordChange(r, id, password, "Spec039-changed"); w.Code != http.StatusNoContent {
		t.Fatalf("password change: %d %s; want 204", w.Code, w.Body.String())
	}
	if code, _ := validate(r, old); code != refused {
		t.Errorf("a token issued before the change: code=%d; want %d", code, refused)
	}
	if code, _ := validate(r, issueUserToken(t, r, name, "Spec039-changed")); code != http.StatusOK {
		t.Errorf("a token issued with the new password: code=%d; want 200", code)
	}
	if n := userEvents(t, id); n != 1 {
		t.Errorf("user events: %d; want 1", n)
	}
}

func TestUpdateUserEndsTheUsersTokens(t *testing.T) {
	requireIdentityDB(t)
	authSvc := newTokenAuthService()
	r := newTokenRouter(testRelease, authSvc)
	for _, c := range []struct {
		name, body string
		revokes    bool
	}{
		{"description", `{"user": {"description": "spec039"}}`, false},
		{"enable", `{"user": {"enabled": true}}`, false},
		{"password", `{"user": {"password": "Spec039-set"}}`, true},
		{"disable", `{"user": {"enabled": false}}`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			id, name, password := seedPasswordUser(t, authSvc)
			tok := issueUserToken(t, r, name, password)
			if w := adminPatchUser(r, id, c.body); w.Code != http.StatusOK {
				t.Fatalf("PATCH: %d %s; want 200", w.Code, w.Body.String())
			}
			want, events := http.StatusOK, 0
			if c.revokes {
				want, events = refused, 1
			}
			if code, _ := validate(r, tok); code != want {
				t.Errorf("the user's earlier token: code=%d; want %d", code, want)
			}
			if n := userEvents(t, id); n != events {
				t.Errorf("user events: %d; want %d", n, events)
			}
		})
	}
}
