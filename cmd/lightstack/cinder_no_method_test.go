package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/cinder"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/keystone"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/golang-jwt/jwt/v5"
)

// SPEC-039 US5, R7 (contracts/block-storage-api.md *Removed routes*): Block Storage answers no 405.
// A method a served path does not route answers Lightstack's not-found envelope, as any unrouted
// path does, through the engine createCinderServer builds — upstream's routes mapper answers 404.
// Which paths are routed is pinned in internal/cinder (removed_routes_test.go).
func TestCinderServerAnswersNoMethodNotAllowed(t *testing.T) {
	const (
		secret  = "cinder-no-method-test"
		project = "03900000-0000-4000-8000-0000000000a1"
		id      = "03900000-0000-4000-8000-0000000000ff"
	)
	// No database: validation is stateless without one, and no request here reaches a handler.
	auth := keystone.NewAuthService(nil, secret, time.Hour)
	svc := cinder.NewService(nil, testRelease, "stub", "", "", reservation.NewOwner(nil, "cinder-no-method-test"))
	srv := createCinderServer(&common.Config{}, svc, auth)
	token := signUserToken(t, secret, project, []string{"admin", "member", "reader"})

	want := map[string]map[string]any{"itemNotFound": {"code": float64(404), "message": "Resource could not be found."}}
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/v3/no-such-collection"}, // an unrouted path: the answer the others must match
		{http.MethodPatch, "/v3/types/" + id},
		{http.MethodPatch, "/v3/" + project + "/types/" + id},
		{http.MethodPost, "/v3/volumes/" + id},
		{http.MethodPost, "/v3/" + project + "/volumes/" + id},
		{http.MethodPut, "/v3/backups/" + id},
		{http.MethodDelete, "/v3/types/" + id + "/action"},
	} {
		req := httptest.NewRequest(r.method, r.path, strings.NewReader(`{}`))
		req.Header.Set("X-Auth-Token", token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, req)
		var got map[string]map[string]any
		if w.Code != http.StatusNotFound || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s %s: %d %s; want 404 %v, never 405", r.method, r.path, w.Code, w.Body.String(), want)
		}
	}
}

// signUserToken signs a user token for project with roles, as keystone issues one: HS256 over its
// claims, with the audit chain and issue instant validation requires (SPEC-037).
func signUserToken(t *testing.T, secret, project string, roles []string) string {
	t.Helper()
	now := time.Now()
	claims := &keystone.TokenClaims{
		UserID:         "03900000-0000-4000-8000-0000000000a2",
		ProjectID:      project,
		Roles:          roles,
		AuditIDs:       []string{"Y2luZGVyLW5vLW1ldGhvZA"},
		IssuedAtMicros: now.UnixMicro(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
