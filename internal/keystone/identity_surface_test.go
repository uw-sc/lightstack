package keystone

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/gin-gonic/gin"
)

// newIdentityTestRouter wires the real RegisterRoutes with a stub auth middleware
// that sets roles / user_id from the X-Test-Roles / X-Test-User headers, so tests
// can simulate admin / owner / plain callers without minting JWTs.
func newIdentityTestRouter() *gin.Engine {
	return newIdentityTestRouterOn(testPool)
}

// newIdentityTestRouterOn is newIdentityTestRouter over a caller-chosen pool, for
// tests that need the database to fail rather than answer.
func newIdentityTestRouterOn(pool database.DB) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	NewService(pool, testRelease, NewAuthService(pool, rgwCompatTestSecret, time.Hour)).RegisterRoutes(&r.RouterGroup, func(c *gin.Context) {
		c.Set("roles", policytest.HeaderRoles(c))
		if uid := c.GetHeader("X-Test-User"); uid != "" {
			c.Set("user_id", uid)
		}
		c.Next()
	}, passBody)
	return r
}

func doReq(r *gin.Engine, method, path string, headers map[string]string) (int, string) {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

var adminHdr = map[string]string{"X-Test-Roles": "admin", "X-Test-User": "00000000-0000-0000-0000-00000000a0a0"}

// TestIdentityNotFound_Surface (US2) asserts that a malformed OR a valid-but-unknown
// id returns the identical Keystone-verbatim 404 across the whole identity by-id
// surface (not just projects/users/roles), including nested paths.
func TestIdentityNotFound_Surface(t *testing.T) {
	requireDB(t)
	r := newIdentityTestRouter()
	const unknown = "00000000-0000-0000-0000-0000000000ff"
	const valid = "00000000-0000-0000-0000-000000000001"

	check := func(method, path, noun, id string) {
		t.Helper()
		code, body := doReq(r, method, path, adminHdr)
		want := fmt.Sprintf("Could not find %s: %s.", noun, id)
		if code != http.StatusNotFound || !strings.Contains(body, want) {
			t.Errorf("%s %s: code=%d body=%s; want 404 %q", method, path, code, body, want)
		}
	}

	// Single-id endpoints: malformed (middleware) and valid-unknown (handler).
	for _, tc := range []struct{ method, tmpl, noun string }{
		{"GET", "/v3/groups/%s", "group"},
		{"GET", "/v3/domains/%s", "domain"},
		{"GET", "/v3/domains/%s/config", "domain"},
		{"GET", "/v3/services/%s", "service"},
		{"GET", "/v3/credentials/%s", "credential"},
		{"GET", "/v3/users/%s/projects", "user"},
		{"DELETE", "/v3/endpoints/%s", "endpoint"},
	} {
		check(tc.method, fmt.Sprintf(tc.tmpl, "not-a-uuid"), tc.noun, "not-a-uuid")
		check(tc.method, fmt.Sprintf(tc.tmpl, unknown), tc.noun, unknown)
	}

	// Nested paths: the middleware reports the first malformed segment's noun; a grant route names
	// the first of its role, user and project, upstream's lookup order.
	check("GET", "/v3/projects/"+seededProject+"/users/not-a-uuid/roles/"+seededAdminRole, "user", "not-a-uuid")
	check("GET", "/v3/projects/not-a-uuid/users/"+valid+"/roles/"+seededAdminRole, "project", "not-a-uuid")
	check("DELETE", "/v3/groups/"+valid+"/users/not-a-uuid", "user", "not-a-uuid")
	check("DELETE", "/v3/groups/not-a-uuid/users/"+valid, "group", "not-a-uuid")
}

// The seeded project and admin role, for the grant routes' lookups.
const (
	seededProject   = "00000000-0000-0000-0000-000000000002"
	seededAdminRole = "00000000-0000-0000-0000-000000000003"
)

// TestGrantMalformedIDsInUpstreamOrder: the grant routes look their ids up in upstream's order —
// role, user, project (api/projects.py _build_enforcement_target_attr) — malformed ones included, so
// the first malformed id in that order is the one named, not the first in the path. revoke_grant
// tolerates a missing user (allow_non_existing=True): a reader revoking with a malformed user meets
// the rule's 403, an administrator the missing assignment's 404.
func TestGrantMalformedIDsInUpstreamOrder(t *testing.T) {
	requireDB(t)
	r := newIdentityTestRouter()
	const user = "00000000-0000-0000-0000-000000000001"
	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodGet} {
		code, body := doReq(r, method, "/v3/projects/bad/users/"+user+"/roles/bad", adminHdr)
		if want := "Could not find role: bad."; code != http.StatusNotFound || !strings.Contains(body, want) {
			t.Errorf("%s with a malformed project and role: %d %s; want 404 %q", method, code, body, want)
		}
	}
	code, body := doReq(r, http.MethodGet, "/v3/projects/bad/users/bad/roles", adminHdr)
	if want := "Could not find user: bad."; code != http.StatusNotFound || !strings.Contains(body, want) {
		t.Errorf("list grants with a malformed project and user: %d %s; want 404 %q", code, body, want)
	}

	revoke := "/v3/projects/" + seededProject + "/users/not-a-uuid/roles/" + seededAdminRole
	reader := map[string]string{"X-Test-Roles": "reader", "X-Test-User": user}
	if code, body := doReq(r, http.MethodDelete, revoke, reader); code != http.StatusForbidden || !strings.Contains(body, "identity:revoke_grant") {
		t.Errorf("reader revoking with a malformed user: %d %s; want 403 naming identity:revoke_grant", code, body)
	}
	if code, body := doReq(r, http.MethodDelete, revoke, adminHdr); code != http.StatusNotFound || !strings.Contains(body, "Could not find role assignment") {
		t.Errorf("admin revoking with a malformed user: %d %s; want the missing assignment's 404", code, body)
	}
}

// TestIdentityNotFound_MutatingVerbs (US2) exercises the handler not-found paths a
// GET can't reach: PATCH/DELETE on a valid-but-unknown id must return the verbatim
// 404 (RowsAffected==0 / fetch-ErrNoRows / existsOr404), and the two-param
// application-credential lookup too. (ChangePassword answers a missing user 401,
// as upstream: TestKeystoneIdentityRows.)
func TestIdentityNotFound_MutatingVerbs(t *testing.T) {
	requireDB(t)
	r := newIdentityTestRouter()
	const unknown = "00000000-0000-0000-0000-0000000000ff"
	const valid = "00000000-0000-0000-0000-000000000001"

	want404 := func(method, path, jsonBody, noun, id string) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(jsonBody))
		if jsonBody != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range adminHdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		expect := fmt.Sprintf("Could not find %s: %s.", noun, id)
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), expect) {
			t.Errorf("%s %s: code=%d body=%s; want 404 %q", method, path, w.Code, w.Body.String(), expect)
		}
	}

	// DELETE, valid-but-unknown (RowsAffected==0 / DeleteDomain fetch); users is admin-gated.
	want404("DELETE", "/v3/roles/"+unknown, "", "role", unknown)
	want404("DELETE", "/v3/projects/"+unknown, "", "project", unknown)
	want404("DELETE", "/v3/groups/"+unknown, "", "group", unknown)
	want404("DELETE", "/v3/credentials/"+unknown, "", "credential", unknown)
	want404("DELETE", "/v3/domains/"+unknown, "", "domain", unknown)
	want404("DELETE", "/v3/users/"+unknown, "", "user", unknown)

	// PATCH, valid-but-unknown (fetch-after-update ErrNoRows).
	want404("PATCH", "/v3/roles/"+unknown, `{"role":{"name":"x"}}`, "role", unknown)
	want404("PATCH", "/v3/projects/"+unknown, `{"project":{"name":"x"}}`, "project", unknown)

	// Two-param application-credential lookup (GetApplicationCredential).
	want404("GET", "/v3/users/"+valid+"/application_credentials/"+unknown, "", "Application Credential", unknown)
}

// TestRoleAssignmentNotFoundMessage (US2) covers the two role-assignment endpoints,
// whose 404 uses Keystone's RoleAssignmentNotFound triple message rather than the
// "Could not find <resource>: <id>." form — an assignment has no single id.
func TestRoleAssignmentNotFoundMessage(t *testing.T) {
	requireDB(t)
	r := newIdentityTestRouter()
	// The seeded project, admin user and reader role: all three exist, since the grant
	// routes look each up before the rule (SPEC-039), and the admin holds no reader
	// assignment, so the handler's own assignment lookup produces the 404.
	const proj, user, role = "00000000-0000-0000-0000-000000000002",
		"00000000-0000-0000-0000-000000000001",
		"00000000-0000-0000-0000-000000000005"

	// existing but unassigned triple -> verbatim RoleAssignmentNotFound
	path := "/v3/projects/" + proj + "/users/" + user + "/roles/" + role
	want := "Could not find role assignment with role: " + role +
		", user or group: " + user +
		", project, domain, or system: " + proj + "."
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		code, body := doReq(r, method, path, adminHdr)
		if code != http.StatusNotFound || !strings.Contains(body, want) {
			t.Errorf("%s %s: code=%d body=%s; want 404 %q", method, path, code, body, want)
		}
	}
}
