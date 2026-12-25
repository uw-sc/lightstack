package keystone

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// TestRegisterRoutesMiddlewareWiring verifies the val/mgmt split end-to-end via
// the real RegisterRoutes: (1) it registers without panicking, (2) the UUID
// middleware guards the non-authz-gated routes (malformed id → 404 before the
// handler ever runs), and (3) the authz-gated routes are NOT behind the
// middleware, so their in-handler authz check still runs first. No DB needed —
// the middleware aborts on the val route, and the gated handler returns 403
// before any DB access.
func TestRegisterRoutesMiddlewareWiring(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	// Counted, not just permissive: the assertions below need to tell "the route is on
	// an authenticated group" apart from "the route is public", and a pass-through stub
	// cannot. Registering a management route on `v3` instead of `mgmt` is a one-token
	// slip that would leave the resource readable without a token.
	authCalls := 0
	stubAuth := func(c *gin.Context) { // authenticated; admin only via header
		authCalls++
		if c.GetHeader("X-Test-Admin") != "" {
			c.Set("roles", common.ImpliedRoles([]string{"admin"}))
		}
		c.Next()
	}
	svc := NewService(testPool, testRelease, nil)
	svc.RegisterRoutes(&r.RouterGroup, stubAuth, passBody)

	// Lookup-first route (on val): malformed id → middleware 404, handler never runs,
	// as upstream looks the role up before identity:get_role.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v3/roles/not-a-uuid", nil))
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Could not find role: not-a-uuid.") {
		t.Fatalf("GET /roles/not-a-uuid: code=%d body=%s; want 404 verbatim", w.Code, w.Body.String())
	}

	// Authz-gated route (on mgmt, NOT behind the uuid middleware): a non-admin
	// caller is rejected by the handler's own authz check (403), proving the
	// middleware did not pre-empt it with a 404.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/v3/users/not-a-uuid", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("DELETE /users/not-a-uuid (non-admin): code=%d body=%s; want 403 (authz precedes)", w.Code, w.Body.String())
	}

	// GET /domains/:id lives on `mgmt` so it can resolve the `default` alias
	// (SPEC-022 FR-001a), and it is admin-only like the rest of the domain
	// management surface. A non-admin gets 403 before the
	// resolver runs; an admin still gets the #515 verbatim 404 for any other
	// non-identifier value, now produced in-handler.
	w = httptest.NewRecorder()
	authBefore := authCalls
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v3/domains/not-a-uuid", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("GET /domains/not-a-uuid (non-admin): code=%d body=%s; want 403 (admin-only)", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	adminReq := httptest.NewRequest(http.MethodGet, "/v3/domains/not-a-uuid", nil)
	adminReq.Header.Set("X-Test-Admin", "1")
	r.ServeHTTP(w, adminReq)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Could not find domain: not-a-uuid.") {
		t.Fatalf("GET /domains/not-a-uuid (admin): code=%d body=%s; want 404 verbatim from the handler", w.Code, w.Body.String())
	}

	// Moving the route off `val` must not have moved it off the authenticated tree as
	// well: registered on the public `v3` group by mistake, it would answer the same
	// 403/404 above while leaving every domain readable without a token. The status
	// alone cannot see that, so assert the middleware ran. This piggybacks on the
	// malformed id deliberately — resolveDomainRef answers it without a query, so the
	// assertion needs no database (TestResolveDomainRefMalformedNeedsNoDatabase pins that).
	if authCalls == authBefore {
		t.Fatal("GET /v3/domains/:id bypassed the auth middleware — it must be on mgmt, not the public v3 group")
	}

	// Upstream looks the domain up before identity:update_domain and
	// identity:delete_domain (SPEC-039), so those two sit on `val`: everyone gets
	// the middleware's 404 for a malformed id.
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		for _, admin := range []bool{false, true} {
			w = httptest.NewRecorder()
			req := httptest.NewRequest(method, "/v3/domains/not-a-uuid", nil)
			if admin {
				req.Header.Set("X-Test-Admin", "1")
			}
			r.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Could not find domain: not-a-uuid.") {
				t.Fatalf("%s /v3/domains/not-a-uuid (admin %v): code=%d body=%s; want the lookup's 404", method, admin, w.Code, w.Body.String())
			}
		}
	}

	// The config route checks its rule first, on `mgmt`, so its malformed-id 404 is
	// produced in-handler, after the rule.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v3/domains/not-a-uuid/config"},
	} {
		w = httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s %s (non-admin): code=%d body=%s; want 403 (admin-only)", tc.method, tc.path, w.Code, w.Body.String())
		}
		w = httptest.NewRecorder()
		req = httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("X-Test-Admin", "1")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Could not find domain: not-a-uuid.") {
			t.Fatalf("%s %s (admin): code=%d body=%s; want the in-handler 404", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

// TestUserTokensRoutePerRelease pins SPEC-037 FR-009 and FR-014: DELETE /v3/users/{user_id}/tokens is
// registered exactly when the entry says the release has it (Hibiscus), never by the setting's name.
func TestUserTokensRoutePerRelease(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, rel := range bothReleases(t) {
		r := gin.New()
		NewService(nil, rel, nil).RegisterRoutes(&r.RouterGroup, func(c *gin.Context) { c.Next() }, passBody)
		registered := false
		for _, route := range r.Routes() {
			if route.Method == http.MethodDelete && route.Path == "/v3/users/:id/tokens" {
				registered = true
			}
		}
		if registered != rel.Identity.UserTokens {
			t.Errorf("%s: DELETE /v3/users/:id/tokens registered=%v; want %v (Identity.UserTokens)",
				name, registered, rel.Identity.UserTokens)
		}
	}
	if !testRelease.Identity.UserTokens || previousRelease(t).Identity.UserTokens {
		t.Error("actual must have the user-token endpoint and previous must not (SPEC-037 R5)")
	}
}

// passBody stands in for the engine's bounded body read (middleware.RequestBodyLimitMiddleware,
// which this package cannot import) on the routers the tests build.
func passBody(*gin.Context) {}
