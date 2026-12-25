package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/cinder"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/health"
	"github.com/cobaltcore-dev/lightstack/internal/keystone"
	"github.com/cobaltcore-dev/lightstack/internal/middleware"
	"github.com/cobaltcore-dev/lightstack/internal/nova"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/rs/zerolog"
)

// TestRequestSizeLimitOnTheEngines: Compute, Block Storage and Identity run oslo's sizelimit
// (oslo_middleware/sizelimit.py; nova's and cinder's api-paste.ini, keystone/server/flask/core.py),
// through the engines createNovaServer, createCinderServer and createKeystoneServer build. A
// Content-Length over max_request_body_size is refused before authentication, so without a token. A
// body without one is refused when it is read, which upstream does after authentication: without a
// token the route that needs one answers 401, with one 413. A route that needs no token reads it at
// once.
func TestRequestSizeLimitOnTheEngines(t *testing.T) {
	const (
		secret  = "request-size-test"
		project = "03900000-0000-4000-8000-0000000000b1"
		id      = "03900000-0000-4000-8000-0000000000bf"
	)
	// No database: validation is stateless without one, and no request here reaches a handler.
	auth := keystone.NewAuthService(nil, secret, time.Hour)
	cfg := &common.Config{}
	engines := map[string]http.Handler{
		"compute": createNovaServer(cfg, nova.NewService(nil, testRelease, "", "stub", nil), auth).Handler,
		"block storage": createCinderServer(cfg, cinder.NewService(nil, testRelease, "stub", "", "",
			reservation.NewOwner(nil, "request-size-test")), auth).Handler,
		"identity": createKeystoneServer(cfg, keystone.NewService(nil, testRelease, auth), auth,
			health.New(zerolog.Nop())).Handler,
	}
	token := signUserToken(t, secret, project, []string{"admin", "member", "reader"})
	const (
		declared = "Request is too large. Larger than max_request_body_size (%s)."
		read     = "Request is too large. Larger than 114688."
	)

	for _, tc := range []struct {
		name, engine, path string
		chunked            bool
		token              string
		code               int
		message            string
	}{
		{"declared, no token", "compute", "/v2.1/servers/" + id + "/action", false, "", http.StatusRequestEntityTooLarge, declared},
		{"declared, no token", "block storage", "/v3/volumes/" + id + "/action", false, "", http.StatusRequestEntityTooLarge, declared},
		{"declared, no token", "identity", "/v3/users", false, "", http.StatusRequestEntityTooLarge, declared},
		{"chunked, no token", "compute", "/v2.1/servers/" + id + "/action", true, "", http.StatusUnauthorized, ""},
		{"chunked, no token", "block storage", "/v3/volumes/" + id + "/action", true, "", http.StatusUnauthorized, ""},
		{"chunked, no token", "identity", "/v3/users", true, "", http.StatusUnauthorized, ""},
		{"chunked, token", "compute", "/v2.1/servers/" + id + "/action", true, token, http.StatusRequestEntityTooLarge, read},
		{"chunked, token", "block storage", "/v3/volumes/" + id + "/action", true, token, http.StatusRequestEntityTooLarge, read},
		{"chunked, token", "identity", "/v3/users", true, token, http.StatusRequestEntityTooLarge, read},
		// Token issue needs no token: its body is read at once.
		{"chunked, token issue", "identity", "/v3/auth/tokens", true, "", http.StatusRequestEntityTooLarge, read},
	} {
		t.Run(tc.engine+"/"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(strings.Repeat("x", middleware.MaxRequestBodySize+1)))
			if tc.chunked {
				req.ContentLength = -1
			}
			req.Header.Set("Content-Type", "application/json")
			if tc.token != "" {
				req.Header.Set("X-Auth-Token", tc.token)
			}
			w := httptest.NewRecorder()
			engines[tc.engine].ServeHTTP(w, req)
			if w.Code != tc.code {
				t.Fatalf("POST %s: %d %s; want %d", tc.path, w.Code, w.Body, tc.code)
			}
			if tc.message != "" && !strings.Contains(w.Body.String(), `"message":"`+tc.message+`"`) {
				t.Errorf("POST %s: body %s; want the message %q", tc.path, w.Body, tc.message)
			}
		})
	}
}
