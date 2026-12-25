package keystone

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// SPEC-039 US3, FR-005, FR-019a: every Identity route, as every caller, under both releases, against
// contracts/identity-policy.md. The tables below are that contract written out; nothing here reads the
// rules under test.

// ksWhen is the contract's *When* column, read as where the rule stands against the target's 404.
type ksWhen uint8

const (
	// ksBefore: the rule is checked before any 404 — collections and the rows whose target is the
	// URL ("policy", "policy → 404", "policy (missing swallowed) → 404").
	ksBefore ksWhen = iota
	// ksSchema: the body or query is checked first, then the rule, before any 404 ("schema → policy",
	// "schema → policy → 404"; the role and role-assignment lists, whose query selects a sub-rule):
	// the handler checks the rule, recorded after-lookup.
	ksSchema
	// ksAfter: the lookup's 404 comes first ("404 → policy", "lookups (404) → policy", "credential
	// lookup 404 → policy", "subject validated (404) → policy").
	ksAfter
	// ksEither: the target comes from a lookup, but a missing one fails the check rather than
	// answering 404 ("credential lookup (missing → URL user kept) → policy → 404", "policy (missing →
	// non-admin 403) → 404" on credentials). Checked before or after a lookup alike; the order is
	// asserted by TestKeystoneLookupOrder, not by the record.
	ksEither
	// ksUnenforced: no rule (`none`).
	ksUnenforced
)

// ksRow is one row of the contract's route tables.
type ksRow struct {
	when       ksWhen
	rule       string   // the upstream rule; "" when unenforced
	personas   []string // the contract's Persona column; any one passing lets the caller through
	actualOnly bool     // registered under actual only (SPEC-037)
}

// The contract's personas (*Personas*), plus userOnly for create_application_credential, which has no
// administrator clause.
const (
	pAdmin         = "admin"
	pSelf          = "self"
	pOwner         = "owner"
	pSelfMember    = "self+member"
	pOwnerMember   = "owner+member"
	pProject       = "project"
	pDomainOfProj  = "domain-of-project"
	pManagerOfRole = "manager:role-name"
	pSubject       = "subject"
	pService       = "service"
	pAny           = "any"
	pUserOnly      = "user-only"
)

func ks(when ksWhen, rule string, personas ...string) ksRow {
	return ksRow{when: when, rule: rule, personas: personas}
}

// ksRoutes is contracts/identity-policy.md's route tables, by method and gin path. 66 routes of
// RegisterRoutes under actual, and GET /.
var ksRoutes = map[string]ksRow{
	// Version and authentication.
	"GET /":                  ks(ksUnenforced, ""),
	"GET /v3":                ks(ksUnenforced, ""),
	"POST /v3/auth/tokens":   ks(ksUnenforced, ""),
	"GET /v3/auth/tokens":    ks(ksAfter, "identity:validate_token", pAdmin, pService, pSubject),
	"DELETE /v3/auth/tokens": ks(ksAfter, "identity:revoke_token", pAdmin, pSubject),
	"GET /v3/auth/projects":  ks(ksBefore, "identity:get_auth_projects", pAny),
	// Upstream's rule in both releases (spec clarification 2026-12-21), checked before the signature.
	"POST /v3/s3tokens":  ks(ksBefore, "identity:s3tokens_validate", pAdmin, pService),
	"POST /v3/ec2tokens": ks(ksBefore, "identity:ec2tokens_validate", pAdmin, pService),

	// Users.
	"GET /v3/users":               ks(ksBefore, "identity:list_users", pAdmin),
	"POST /v3/users":              ks(ksSchema, "identity:create_user", pAdmin),
	"GET /v3/users/:id":           ks(ksBefore, "identity:get_user", pAdmin, pSelf),
	"PATCH /v3/users/:id":         ks(ksSchema, "identity:update_user", pAdmin),
	"DELETE /v3/users/:id":        ks(ksBefore, "identity:delete_user", pAdmin),
	"POST /v3/users/:id/password": ks(ksUnenforced, ""),
	"GET /v3/users/:id/projects":  ks(ksBefore, "identity:list_user_projects", pAdmin, pSelf),
	"GET /v3/users/:id/groups":    ks(ksBefore, "identity:list_groups_for_user", pAdmin, pSelf),
	"DELETE /v3/users/:id/tokens": {when: ksBefore, rule: "identity:revoke_tokens_for_user", personas: []string{pAdmin, pSelf}, actualOnly: true},

	// Application credentials.
	"POST /v3/users/:id/application_credentials":            ks(ksSchema, "identity:create_application_credential", pUserOnly),
	"GET /v3/users/:id/application_credentials":             ks(ksBefore, "identity:list_application_credentials", pAdmin, pSelf),
	"GET /v3/users/:id/application_credentials/:cred_id":    ks(ksEither, "identity:get_application_credential", pAdmin, pOwner),
	"DELETE /v3/users/:id/application_credentials/:cred_id": ks(ksEither, "identity:delete_application_credential", pAdmin, pOwner),

	// EC2 credentials.
	"POST /v3/users/:id/credentials/OS-EC2":           ks(ksBefore, "identity:ec2_create_credential", pAdmin, pSelfMember),
	"GET /v3/users/:id/credentials/OS-EC2":            ks(ksBefore, "identity:ec2_list_credentials", pAdmin, pSelf),
	"GET /v3/users/:id/credentials/OS-EC2/:access":    ks(ksAfter, "identity:ec2_get_credential", pAdmin, pOwner),
	"DELETE /v3/users/:id/credentials/OS-EC2/:access": ks(ksAfter, "identity:ec2_delete_credential", pAdmin, pOwnerMember),

	// Projects and grants.
	"GET /v3/projects":                                      ks(ksBefore, "identity:list_projects", pAdmin),
	"POST /v3/projects":                                     ks(ksSchema, "identity:create_project", pAdmin),
	"GET /v3/projects/:id":                                  ks(ksBefore, "identity:get_project", pAdmin, pProject),
	"PATCH /v3/projects/:id":                                ks(ksSchema, "identity:update_project", pAdmin),
	"DELETE /v3/projects/:id":                               ks(ksBefore, "identity:delete_project", pAdmin),
	"PUT /v3/projects/:id/users/:user_id/roles/:role_id":    ks(ksAfter, "identity:create_grant", pAdmin),
	"DELETE /v3/projects/:id/users/:user_id/roles/:role_id": ks(ksAfter, "identity:revoke_grant", pAdmin),
	"GET /v3/projects/:id/users/:user_id/roles":             ks(ksAfter, "identity:list_grants", pAdmin),
	"GET /v3/projects/:id/users/:user_id/roles/:role_id":    ks(ksAfter, "identity:check_grant", pAdmin),

	// Groups.
	"GET /v3/groups":                       ks(ksBefore, "identity:list_groups", pAdmin),
	"POST /v3/groups":                      ks(ksSchema, "identity:create_group", pAdmin),
	"GET /v3/groups/:id":                   ks(ksBefore, "identity:get_group", pAdmin),
	"PATCH /v3/groups/:id":                 ks(ksSchema, "identity:update_group", pAdmin),
	"DELETE /v3/groups/:id":                ks(ksAfter, "identity:delete_group", pAdmin),
	"GET /v3/groups/:id/users":             ks(ksBefore, "identity:list_users_in_group", pAdmin),
	"PUT /v3/groups/:id/users/:user_id":    ks(ksBefore, "identity:add_user_to_group", pAdmin),
	"DELETE /v3/groups/:id/users/:user_id": ks(ksBefore, "identity:remove_user_from_group", pAdmin),

	// Roles and role assignments (no ?domain_id, no body domain_id, no ?include_subtree here).
	"GET /v3/roles":            ks(ksSchema, "identity:list_roles", pAdmin),
	"POST /v3/roles":           ks(ksSchema, "identity:create_role", pAdmin),
	"GET /v3/roles/:id":        ks(ksAfter, "identity:get_role", pAdmin, pManagerOfRole),
	"PATCH /v3/roles/:id":      ks(ksAfter, "identity:update_role", pAdmin),
	"DELETE /v3/roles/:id":     ks(ksAfter, "identity:delete_role", pAdmin),
	"GET /v3/role_assignments": ks(ksSchema, "identity:list_role_assignments", pAdmin),

	// Domains.
	"GET /v3/domains":            ks(ksBefore, "identity:list_domains", pAdmin),
	"POST /v3/domains":           ks(ksSchema, "identity:create_domain", pAdmin),
	"GET /v3/domains/:id":        ks(ksBefore, "identity:get_domain", pAdmin, pDomainOfProj),
	"PATCH /v3/domains/:id":      ks(ksAfter, "identity:update_domain", pAdmin),
	"DELETE /v3/domains/:id":     ks(ksAfter, "identity:delete_domain", pAdmin),
	"GET /v3/domains/:id/config": ks(ksBefore, "identity:get_domain_config", pAdmin),

	// Services and endpoints.
	"GET /v3/services":         ks(ksBefore, "identity:list_services", pAdmin),
	"POST /v3/services":        ks(ksSchema, "identity:create_service", pAdmin),
	"GET /v3/services/:id":     ks(ksBefore, "identity:get_service", pAdmin),
	"PATCH /v3/services/:id":   ks(ksSchema, "identity:update_service", pAdmin),
	"DELETE /v3/services/:id":  ks(ksBefore, "identity:delete_service", pAdmin),
	"GET /v3/endpoints":        ks(ksBefore, "identity:list_endpoints", pAdmin),
	"POST /v3/endpoints":       ks(ksSchema, "identity:create_endpoint", pAdmin),
	"DELETE /v3/endpoints/:id": ks(ksBefore, "identity:delete_endpoint", pAdmin),

	// Credentials. The list is any caller's, filtered to its own rows; create binds to the body's user.
	"GET /v3/credentials":        ks(ksBefore, "identity:list_credentials", pAny),
	"POST /v3/credentials":       ks(ksEither, "identity:create_credential", pAdmin, pSelf),
	"GET /v3/credentials/:id":    ks(ksEither, "identity:get_credential", pAdmin, pOwner),
	"PATCH /v3/credentials/:id":  ks(ksEither, "identity:update_credential", pAdmin, pOwner),
	"DELETE /v3/credentials/:id": ks(ksEither, "identity:delete_credential", pAdmin, pOwner),
}

// ksChecks is a persona as checks (data-model.md *Check*, the Identity rows).
func ksChecks(persona string) []common.Check {
	switch persona {
	case pAdmin:
		return []common.Check{{Persona: common.Admin, On: common.None}}
	case pSelf, pOwner, pSubject, pUserOnly:
		return []common.Check{{Persona: common.Any, On: common.User}}
	case pSelfMember, pOwnerMember:
		return []common.Check{{Persona: common.Member, On: common.User}}
	case pProject:
		return []common.Check{{Persona: common.Any, On: common.Project}}
	case pDomainOfProj:
		return []common.Check{{Persona: common.Any, On: common.Domain}}
	case pManagerOfRole:
		return []common.Check{{Persona: common.Manager, On: common.ManagedRole}}
	case pService:
		return []common.Check{{Persona: common.Service, On: common.None}}
	case pAny:
		return []common.Check{{Persona: common.Any, On: common.None}}
	}
	panic("unknown persona " + persona)
}

func sortedChecks(checks []common.Check) []common.Check {
	out := slices.Clone(checks)
	slices.SortFunc(out, func(a, b common.Check) int {
		return cmp.Or(cmp.Compare(a.Persona, b.Persona), cmp.Compare(a.On, b.On))
	})
	return out
}

// ksForbidden is Identity's refusal text (keystone/exception.py:395-398).
func ksForbidden(rule string) string {
	return "You are not authorized to perform the requested action: " + rule + "."
}

// The fixtures, restored before every request. The callers are user ksU, scoped to project ksP in
// domain ksDom; ksOther is another user of ksP.
const (
	ksDom          = "03910000-0000-4000-8000-000000000001"
	ksP            = "03910000-0000-4000-8000-000000000002" // the callers' project
	ksQ            = "03910000-0000-4000-8000-000000000003" // another project of ksDom
	ksU            = "03910000-0000-4000-8000-000000000010" // the caller
	ksOther        = "03910000-0000-4000-8000-000000000011" // another user
	ksGroup        = "03910000-0000-4000-8000-000000000020"
	ksRole         = "03910000-0000-4000-8000-000000000030" // a role no manager may read (not manager/member/reader)
	ksSvc          = "03910000-0000-4000-8000-000000000040"
	ksEp           = "03910000-0000-4000-8000-000000000041"
	ksCred         = "03910000-0000-4000-8000-000000000050" // ksU's
	ksOtherCred    = "03910000-0000-4000-8000-000000000051" // ksOther's
	ksAppCred      = "03910000-0000-4000-8000-000000000060" // ksU's
	ksOtherAppCred = "03910000-0000-4000-8000-000000000061" // ksOther's
	ksEC2          = "03910000-0000-4000-8000-000000000070" // ksU's EC2 credential row
	ksOtherEC2     = "03910000-0000-4000-8000-000000000071" // ksOther's
	ksAccess       = "spec039ksaccessown"
	ksOtherAccess  = "spec039ksaccessother"
	ksGone         = "03910000-0000-4000-8000-0000000000ff" // an id nothing has
	ksMemberRole   = "00000000-0000-0000-0000-000000000004" // seeded member: a role a manager may read
	ksReaderRole   = "00000000-0000-0000-0000-000000000005" // seeded reader
	ksEndpointURL  = "http://spec039-ks.invalid"
	ksPrefix       = "spec039-ks-"
)

// ksSubject is the caller's own token, minted by every seed: the X-Subject-Token of every request.
var ksSubject string

func ksCleanupStatements() []struct {
	sql  string
	args []any
} {
	users := []any{ksU, ksOther}
	return []struct {
		sql  string
		args []any
	}{
		{"DELETE FROM token_revocation_events WHERE user_id = $1 OR user_id = $2", users},
		{"DELETE FROM credentials WHERE user_id = $1 OR user_id = $2", users},
		{"DELETE FROM application_credentials WHERE user_id = $1 OR user_id = $2", users},
		{"DELETE FROM group_members WHERE group_id = $1 OR user_id = $2 OR user_id = $3", []any{ksGroup, ksU, ksOther}},
		{"DELETE FROM role_assignments WHERE user_id = $1 OR user_id = $2 OR project_id = $3 OR project_id = $4", []any{ksU, ksOther, ksP, ksQ}},
		{"DELETE FROM groups WHERE id = $1 OR name LIKE 'spec039-ks-%'", []any{ksGroup}},
		{"DELETE FROM users WHERE id = $1 OR id = $2 OR name LIKE 'spec039-ks-%'", users},
		{"DELETE FROM endpoints WHERE id = $1 OR service_id = $2 OR url = $3", []any{ksEp, ksSvc, ksEndpointURL}},
		{"DELETE FROM services WHERE id = $1 OR name LIKE 'spec039-ks-%' OR type LIKE 'spec039-ks-%'", []any{ksSvc}},
		{"DELETE FROM roles WHERE id = $1 OR name LIKE 'spec039-ks-%'", []any{ksRole}},
		{"DELETE FROM projects WHERE id = $1 OR id = $2 OR name LIKE 'spec039-ks-%'", []any{ksP, ksQ}},
		{"DELETE FROM domains WHERE id = $1 OR name LIKE 'spec039-ks-%'", []any{ksDom}},
	}
}

// seedKeystoneFixtures restores the fixtures: everything of them removed, then recreated, in one
// transaction; then a fresh subject token for the caller.
func seedKeystoneFixtures(t *testing.T) {
	t.Helper()
	blobOf := func(access, user string) string {
		b, _ := json.Marshal(ec2Blob{Access: access, Secret: "spec039-secret", UserID: user, TenantID: ksP})
		return string(b)
	}
	stmts := append(ksCleanupStatements(), []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO domains (id, name, description, enabled) VALUES ($1, 'spec039-ks-domain', '', true)", []any{ksDom}},
		{"INSERT INTO projects (id, name, description, enabled, domain_id) VALUES ($1, 'spec039-ks-project', '', true, $2)", []any{ksP, ksDom}},
		{"INSERT INTO projects (id, name, description, enabled, domain_id) VALUES ($1, 'spec039-ks-other-project', '', true, $2)", []any{ksQ, ksDom}},
		{"INSERT INTO users (id, name, password_hash, enabled, domain_id, email, description) VALUES ($1, 'spec039-ks-user', $2, true, $3, '', '')", []any{ksU, seededSecretHash, ksDom}},
		{"INSERT INTO users (id, name, password_hash, enabled, domain_id, email, description) VALUES ($1, 'spec039-ks-other-user', $2, true, $3, '', '')", []any{ksOther, seededSecretHash, ksDom}},
		{"INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)", []any{ksU, ksP, ksMemberRole}},
		{"INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)", []any{ksOther, ksP, ksReaderRole}},
		{"INSERT INTO roles (id, name) VALUES ($1, 'spec039-ks-role')", []any{ksRole}},
		{"INSERT INTO groups (id, name, domain_id, description) VALUES ($1, 'spec039-ks-group', $2, '')", []any{ksGroup, ksDom}},
		{"INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)", []any{ksGroup, ksU}},
		{"INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)", []any{ksGroup, ksOther}},
		{"INSERT INTO services (id, type, name, description, enabled) VALUES ($1, 'spec039-ks', 'spec039-ks-service', '', true)", []any{ksSvc}},
		{"INSERT INTO endpoints (id, service_id, interface, url, region, enabled) VALUES ($1, $2, 'public', $3, 'RegionOne', true)", []any{ksEp, ksSvc, ksEndpointURL}},
		{"INSERT INTO credentials (id, user_id, type, blob) VALUES ($1, $2, 'cert', 'spec039')", []any{ksCred, ksU}},
		{"INSERT INTO credentials (id, user_id, type, blob) VALUES ($1, $2, 'cert', 'spec039')", []any{ksOtherCred, ksOther}},
		{"INSERT INTO credentials (id, user_id, project_id, type, blob, access_key) VALUES ($1, $2, $3, 'ec2', $4, $5)", []any{ksEC2, ksU, ksP, blobOf(ksAccess, ksU), ksAccess}},
		{"INSERT INTO credentials (id, user_id, project_id, type, blob, access_key) VALUES ($1, $2, $3, 'ec2', $4, $5)", []any{ksOtherEC2, ksOther, ksP, blobOf(ksOtherAccess, ksOther), ksOtherAccess}},
		{"INSERT INTO application_credentials (id, name, user_id, project_id, secret_hash) VALUES ($1, 'spec039-ks-appcred', $2, $3, 'x')", []any{ksAppCred, ksU, ksP}},
		{"INSERT INTO application_credentials (id, name, user_id, project_id, secret_hash) VALUES ($1, 'spec039-ks-appcred', $2, $3, 'x')", []any{ksOtherAppCred, ksOther, ksP}},
	}...)
	ctx := context.Background()
	if err := database.WithTx(ctx, testPool, func(tx database.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s.sql, s.args...); err != nil {
				return fmt.Errorf("%s: %w", s.sql, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ksSubject = ksMintSubject(t, ksU, common.RoleMember, common.RoleReader)
}

// ksMintSubject is a fresh password token of a fixture user scoped to ksP, carrying roles.
func ksMintSubject(t *testing.T, userID string, roles ...string) string {
	t.Helper()
	now := time.Now()
	return mintTestToken(t, &TokenClaims{
		UserID:    userID,
		Methods:   []string{"password"},
		ProjectID: ksP,
		Roles:     roles,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	})
}

// seedKeystonePolicy seeds the fixtures for the test and removes them at its end.
func seedKeystonePolicy(t *testing.T) {
	t.Helper()
	seedKeystoneFixtures(t)
	t.Cleanup(func() {
		for _, s := range ksCleanupStatements() {
			if _, err := testPool.Exec(context.Background(), s.sql, s.args...); err != nil {
				t.Errorf("cleanup %q: %v", s.sql, err)
			}
		}
	})
}

// ksPolicyAuth is the test auth stand-in: the caller's project, its domain, user and roles from the
// X-Test-* headers, on the keys the auth middleware sets. A request without X-Test-User carries no
// token: 401, as the auth middleware answers it.
func ksPolicyAuth(c *gin.Context) {
	if c.GetHeader("X-Test-User") == "" {
		common.AbortWithError(c, common.NewUnauthorizedError("authentication required"))
		return
	}
	if p := c.GetHeader("X-Test-Project"); p != "" {
		c.Set("project_id", p)
		c.Set(common.CallerProjectKey, p)
	}
	if d := c.GetHeader("X-Test-Domain"); d != "" {
		c.Set(common.CallerDomainKey, d)
	}
	if u := c.GetHeader("X-Test-User"); u != "" {
		c.Set("user_id", u)
	}
	c.Set("roles", policytest.HeaderRoles(c))
	c.Next()
}

// ksPolicyEngine is Identity's router for an entry, as production builds it (RegisterRoutes on the
// engine root, 405s on), behind the test auth stand-in and a real AuthService.
func ksPolicyEngine(t *testing.T, rel apiversion.Release) (*Service, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.HandleMethodNotAllowed = true
	svc := NewService(testPool, rel, newTokenAuthService())
	svc.RegisterRoutes(&r.RouterGroup, ksPolicyAuth, passBody)
	return svc, r
}

// ksCallerHeaders are the stand-in's headers for a caller of ksP holding roles.
func ksCallerHeaders(roles string) map[string]string {
	return map[string]string{
		"X-Test-Project": ksP, "X-Test-Domain": ksDom, "X-Test-User": ksU, "X-Test-Roles": roles,
		"X-Subject-Token": ksSubject,
	}
}

func ksAuthenticate(req *http.Request, c policytest.Caller) {
	for k, v := range ksCallerHeaders(strings.Join(c.Roles, ",")) {
		req.Header.Set(k, v)
	}
}

// The two worlds a case is sent in: own, where every user-, project-, domain- and role-bound target is
// the caller's own (its user, its credentials, its project, its project's domain, a role a manager may
// read); other, where each is someone else's.
const (
	ksOwnWorld   = "own"
	ksOtherWorld = "other"
)

// ksParams are the fixture ids a case's path names in a world.
func ksParams(world string) func(c policytest.Case) map[string]string {
	other := world == ksOtherWorld
	pick := func(own, oth string) string {
		if other {
			return oth
		}
		return own
	}
	return func(c policytest.Case) map[string]string {
		p := map[string]string{}
		switch path := c.Path; {
		case strings.HasPrefix(path, "/v3/users/"):
			p["id"] = pick(ksU, ksOther)
			p["cred_id"] = pick(ksAppCred, ksOtherAppCred)
			p["access"] = pick(ksAccess, ksOtherAccess)
		case strings.HasPrefix(path, "/v3/projects/:id/users/"):
			p["id"], p["user_id"], p["role_id"] = ksP, ksOther, ksReaderRole
		case path == "/v3/projects/:id" && c.Method == http.MethodGet:
			p["id"] = pick(ksP, ksQ)
		case strings.HasPrefix(path, "/v3/projects/"):
			p["id"] = ksQ
		case strings.HasPrefix(path, "/v3/groups/"):
			p["id"], p["user_id"] = ksGroup, ksOther
		case path == "/v3/roles/:id" && c.Method == http.MethodGet:
			p["id"] = pick(ksMemberRole, ksRole)
		case strings.HasPrefix(path, "/v3/roles/"):
			p["id"] = ksRole
		case path == "/v3/domains/:id" && c.Method == http.MethodGet:
			p["id"] = pick(ksDom, defaultDomainID)
		case strings.HasPrefix(path, "/v3/domains/"):
			p["id"] = ksDom
		case strings.HasPrefix(path, "/v3/services/"):
			p["id"] = ksSvc
		case strings.HasPrefix(path, "/v3/endpoints/"):
			p["id"] = ksEp
		case strings.HasPrefix(path, "/v3/credentials/"):
			p["id"] = pick(ksCred, ksOtherCred)
		}
		return p
	}
}

// ksBodies are valid request bodies, so a refused caller meets the policy rather than a body check
// upstream runs first. The own world's; ksBody swaps the user of POST /v3/credentials in the other.
var ksBodies = map[string]string{
	"POST /v3/auth/tokens":                       passwordAuthBody(""),
	"POST /v3/s3tokens":                          `{}`,
	"POST /v3/ec2tokens":                         `{}`,
	"POST /v3/users":                             `{"user": {"name": "spec039-ks-created", "password": "secret", "domain_id": "` + ksDom + `"}}`,
	"PATCH /v3/users/:id":                        `{"user": {"description": "spec039"}}`,
	"POST /v3/users/:id/password":                `{"user": {"original_password": "secret", "password": "secret"}}`,
	"POST /v3/users/:id/application_credentials": `{"application_credential": {"name": "spec039-ks-created"}}`,
	"POST /v3/users/:id/credentials/OS-EC2":      `{"tenant_id": "` + ksP + `"}`,
	"POST /v3/projects":                          `{"project": {"name": "spec039-ks-created", "domain_id": "` + ksDom + `"}}`,
	"PATCH /v3/projects/:id":                     `{"project": {"description": "spec039"}}`,
	"POST /v3/groups":                            `{"group": {"name": "spec039-ks-created", "domain_id": "` + ksDom + `"}}`,
	"PATCH /v3/groups/:id":                       `{"group": {"description": "spec039"}}`,
	"POST /v3/roles":                             `{"role": {"name": "spec039-ks-created"}}`,
	"PATCH /v3/roles/:id":                        `{"role": {"name": "spec039-ks-role"}}`,
	"POST /v3/domains":                           `{"domain": {"name": "spec039-ks-created"}}`,
	"PATCH /v3/domains/:id":                      `{"domain": {"description": "spec039"}}`,
	"POST /v3/services":                          `{"service": {"type": "spec039-ks", "name": "spec039-ks-created"}}`,
	"PATCH /v3/services/:id":                     `{"service": {"description": "spec039"}}`,
	"POST /v3/endpoints":                         `{"endpoint": {"service_id": "` + ksSvc + `", "interface": "internal", "url": "` + ksEndpointURL + `"}}`,
	"POST /v3/credentials":                       `{"credential": {"user_id": "` + ksU + `", "type": "cert", "blob": "spec039-created"}}`,
	"PATCH /v3/credentials/:id":                  `{"credential": {"blob": "spec039-after"}}`,
}

func ksBody(world string) func(c policytest.Case) string {
	return func(c policytest.Case) string {
		key := c.Method + " " + c.Path
		if key == "POST /v3/credentials" && world == ksOtherWorld {
			return strings.Replace(ksBodies[key], ksU, ksOther, 1)
		}
		return ksBodies[key]
	}
}

// ksPasses reports whether a caller of ksP passes a persona on the world's target.
func ksPasses(caller policytest.Caller, persona, world string) bool {
	own := world == ksOwnWorld
	has := func(role string) bool { return slices.Contains(caller.Roles, role) }
	switch persona {
	case pAny:
		return true
	case pAdmin:
		return has(common.RoleAdmin)
	case pService:
		return has(common.RoleService)
	case pSelf, pOwner, pSubject, pUserOnly, pProject, pDomainOfProj:
		return own
	case pSelfMember, pOwnerMember:
		return own && has(common.RoleMember)
	case pManagerOfRole:
		return own && has(common.RoleManager)
	}
	panic("unknown persona " + persona)
}

// ksRefusal is the contract's verdict for a case in a world: 403 naming the rule unless one of the
// row's personas passes.
func ksRefusal(world string) func(c policytest.Case, caller policytest.Caller, entry string) *policytest.Refusal {
	return func(c policytest.Case, caller policytest.Caller, entry string) *policytest.Refusal {
		row, ok := ksRoutes[c.Method+" "+c.Path]
		if !ok || row.when == ksUnenforced || row.actualOnly && entry != apiversion.Actual {
			return nil
		}
		for _, p := range row.personas {
			if ksPasses(caller, p, world) {
				return nil
			}
		}
		return &policytest.Refusal{Status: http.StatusForbidden, Body: ksForbidden(row.rule)}
	}
}

// ksCases are the routes the engine serves, each with the contract's rule. Built from what is served
// and what the contract says, not from the record under test. In the other world only the rows whose
// persona binds to the target's user, project, domain or role; the subject token stays the caller's
// own (another user's subject is SPEC-039 T064's, after the routes move behind authentication).
func ksCases(t *testing.T, engine *gin.Engine, world string) []policytest.Case {
	t.Helper()
	var cases []policytest.Case
	for _, r := range engine.Routes() {
		key := r.Method + " " + r.Path
		row, ok := ksRoutes[key]
		if !ok {
			t.Errorf("%s: served, but the contract lists no row for it", key)
			continue
		}
		if world == ksOtherWorld && !slices.ContainsFunc(row.personas, func(p string) bool {
			return slices.Contains([]string{pSelf, pOwner, pSelfMember, pOwnerMember, pProject, pDomainOfProj, pManagerOfRole, pUserOnly}, p)
		}) {
			continue
		}
		cases = append(cases, policytest.Case{Method: r.Method, Path: r.Path, Rule: common.Rule{Name: row.rule}})
	}
	return cases
}

// TestKeystoneRouteRecord: under both releases the engine serves exactly the recorded routes, each
// recorded with the contract's rule, its checks (data-model.md *Check*), and where it is checked; and
// every contract row is served (GET / included: RegisterRoutes serves it, SPEC-039 T054).
func TestKeystoneRouteRecord(t *testing.T) {
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		svc, engine := ksPolicyEngine(t, rel)
		record := svc.RouteRecord()
		policytest.CompareRoutes(t, engine, record)

		listed := map[string]bool{}
		for _, e := range record {
			key := e.Method + " " + e.Path
			row, ok := ksRoutes[key]
			if !ok {
				t.Errorf("%s: %s recorded, but the contract lists no row for it", entry, key)
				continue
			}
			listed[key] = true
			if row.actualOnly && entry != apiversion.Actual {
				t.Errorf("%s: %s recorded; the contract registers it under actual only", entry, key)
			}
			switch row.when {
			case ksUnenforced:
				if e.When != common.Unenforced {
					t.Errorf("%s: %s recorded %s; the contract does not enforce it", entry, key, e.When)
				}
				continue
			case ksBefore:
				if e.When != common.Before {
					t.Errorf("%s: %s recorded %s; the contract checks it before any 404", entry, key, e.When)
				}
			case ksSchema:
				if e.When != common.AfterLookup {
					t.Errorf("%s: %s recorded %s; the contract checks it after the body", entry, key, e.When)
				}
			case ksAfter:
				if e.When != common.AfterLookup {
					t.Errorf("%s: %s recorded %s; the contract checks it after the lookup's 404", entry, key, e.When)
				}
			case ksEither:
				if e.When == common.Unenforced {
					t.Errorf("%s: %s recorded unenforced; the contract checks %s", entry, key, row.rule)
				}
			}
			if e.Rule.Name != row.rule {
				t.Errorf("%s: %s recorded rule %q; the contract checks %q", entry, key, e.Rule.Name, row.rule)
			}
			var want []common.Check
			for _, p := range row.personas {
				want = append(want, ksChecks(p)...)
			}
			if got := sortedChecks(e.Rule.Checks); !slices.Equal(got, sortedChecks(want)) {
				t.Errorf("%s: %s rule %s has checks %v; the contract's personas %v are %v",
					entry, key, row.rule, got, row.personas, sortedChecks(want))
			}
			if e.Rule.Hide || e.Rule.Show != nil || len(e.Rule.Deprecated) > 0 {
				t.Errorf("%s: %s rule %s hides, shows or has a deprecated default; Identity refuses with 403 only",
					entry, key, row.rule)
			}
		}
		for key, row := range ksRoutes {
			if row.actualOnly && entry != apiversion.Actual {
				continue
			}
			if !listed[key] {
				t.Errorf("%s: contract row %s is not recorded", entry, key)
			}
		}
	}
}

// TestKeystoneRoutePersonas: every case as every caller under both releases answers the contract's
// verdict — in the own world (the targets are the caller's) and in the other world (they are someone
// else's) (FR-005, SC-002). A reader is refused the EC2 credential create and delete on its own user
// and may list and show its own.
func TestKeystoneRoutePersonas(t *testing.T) {
	requireDB(t)
	seedKeystonePolicy(t)
	_, engine := ksPolicyEngine(t, testRelease)
	for _, world := range []string{ksOwnWorld, ksOtherWorld} {
		t.Run(world, func(t *testing.T) {
			policytest.Suite{
				Engine: func(t *testing.T, rel apiversion.Release) *gin.Engine {
					_, e := ksPolicyEngine(t, rel)
					return e
				},
				Authenticate: ksAuthenticate,
				Params:       ksParams(world),
				Body:         ksBody(world),
				Seed:         seedKeystoneFixtures,
				Refusal:      ksRefusal(world),
				RefusalText:  "You are not authorized to perform the requested action",
			}.Run(t, ksCases(t, engine, world))
		})
	}
}

// ksSend sends one request to engine as the stand-in's caller.
func ksSend(engine *gin.Engine, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

// TestKeystoneLookupOrder: the contract's *When the target is looked up* (404 vs 403), with a target
// that does not exist. Where the policy comes first a reader meets the 403 naming the rule whether or
// not the target exists, and an administrator the 404; where the lookup comes first (the inferred
// target of groups, domains and roles, the grants, the EC2 credential) everyone meets the 404.
func TestKeystoneLookupOrder(t *testing.T) {
	requireDB(t)
	seedKeystonePolicy(t)
	const goneAccess = "spec039ksaccessgone"
	grant := "/v3/projects/" + ksP + "/users/" + ksU + "/roles/"
	rows := []struct {
		method, path, body, rule string
		lookupFirst              bool
		adminWant                int // the administrator's answer; 0: not asserted here
		actualOnly               bool
	}{
		// policy → 404
		{method: http.MethodGet, path: "/v3/users/" + ksGone, rule: "identity:get_user", adminWant: 404},
		{method: http.MethodPatch, path: "/v3/users/" + ksGone, body: ksBodies["PATCH /v3/users/:id"], rule: "identity:update_user", adminWant: 404},
		{method: http.MethodDelete, path: "/v3/users/" + ksGone, rule: "identity:delete_user", adminWant: 404},
		{method: http.MethodGet, path: "/v3/users/" + ksGone + "/projects", rule: "identity:list_user_projects"},
		{method: http.MethodGet, path: "/v3/users/" + ksGone + "/groups", rule: "identity:list_groups_for_user"},
		{method: http.MethodDelete, path: "/v3/users/" + ksGone + "/tokens", rule: "identity:revoke_tokens_for_user", adminWant: 404, actualOnly: true},
		{method: http.MethodGet, path: "/v3/users/" + ksOther + "/application_credentials/" + ksGone, rule: "identity:get_application_credential", adminWant: 404},
		{method: http.MethodDelete, path: "/v3/users/" + ksOther + "/application_credentials/" + ksGone, rule: "identity:delete_application_credential", adminWant: 404},
		{method: http.MethodPost, path: "/v3/users/" + ksGone + "/credentials/OS-EC2", body: ksBodies["POST /v3/users/:id/credentials/OS-EC2"], rule: "identity:ec2_create_credential", adminWant: 404},
		{method: http.MethodGet, path: "/v3/users/" + ksGone + "/credentials/OS-EC2", rule: "identity:ec2_list_credentials", adminWant: 404},
		{method: http.MethodGet, path: "/v3/projects/" + ksGone, rule: "identity:get_project", adminWant: 404},
		{method: http.MethodPatch, path: "/v3/projects/" + ksGone, body: ksBodies["PATCH /v3/projects/:id"], rule: "identity:update_project", adminWant: 404},
		{method: http.MethodDelete, path: "/v3/projects/" + ksGone, rule: "identity:delete_project", adminWant: 404},
		{method: http.MethodGet, path: "/v3/groups/" + ksGone, rule: "identity:get_group", adminWant: 404},
		{method: http.MethodPatch, path: "/v3/groups/" + ksGone, body: ksBodies["PATCH /v3/groups/:id"], rule: "identity:update_group", adminWant: 404},
		{method: http.MethodGet, path: "/v3/groups/" + ksGone + "/users", rule: "identity:list_users_in_group", adminWant: 404},
		{method: http.MethodPut, path: "/v3/groups/" + ksGone + "/users/" + ksU, rule: "identity:add_user_to_group", adminWant: 404},
		{method: http.MethodDelete, path: "/v3/groups/" + ksGone + "/users/" + ksU, rule: "identity:remove_user_from_group", adminWant: 404},
		{method: http.MethodGet, path: "/v3/domains/" + ksGone, rule: "identity:get_domain", adminWant: 404},
		{method: http.MethodGet, path: "/v3/domains/" + ksGone + "/config", rule: "identity:get_domain_config", adminWant: 404},
		{method: http.MethodGet, path: "/v3/services/" + ksGone, rule: "identity:get_service", adminWant: 404},
		{method: http.MethodPatch, path: "/v3/services/" + ksGone, body: ksBodies["PATCH /v3/services/:id"], rule: "identity:update_service", adminWant: 404},
		{method: http.MethodDelete, path: "/v3/services/" + ksGone, rule: "identity:delete_service", adminWant: 404},
		{method: http.MethodDelete, path: "/v3/endpoints/" + ksGone, rule: "identity:delete_endpoint", adminWant: 404},
		{method: http.MethodGet, path: "/v3/credentials/" + ksGone, rule: "identity:get_credential", adminWant: 404},
		{method: http.MethodPatch, path: "/v3/credentials/" + ksGone, body: ksBodies["PATCH /v3/credentials/:id"], rule: "identity:update_credential", adminWant: 404},
		{method: http.MethodDelete, path: "/v3/credentials/" + ksGone, rule: "identity:delete_credential", adminWant: 404},

		// 404 → policy
		{method: http.MethodDelete, path: "/v3/groups/" + ksGone, rule: "identity:delete_group", lookupFirst: true, adminWant: 404},
		{method: http.MethodPatch, path: "/v3/domains/" + ksGone, body: ksBodies["PATCH /v3/domains/:id"], rule: "identity:update_domain", lookupFirst: true, adminWant: 404},
		{method: http.MethodDelete, path: "/v3/domains/" + ksGone, rule: "identity:delete_domain", lookupFirst: true, adminWant: 404},
		{method: http.MethodGet, path: "/v3/roles/" + ksGone, rule: "identity:get_role", lookupFirst: true, adminWant: 404},
		{method: http.MethodPatch, path: "/v3/roles/" + ksGone, body: ksBodies["PATCH /v3/roles/:id"], rule: "identity:update_role", lookupFirst: true, adminWant: 404},
		{method: http.MethodDelete, path: "/v3/roles/" + ksGone, rule: "identity:delete_role", lookupFirst: true, adminWant: 404},
		{method: http.MethodPut, path: grant + ksGone, rule: "identity:create_grant", lookupFirst: true, adminWant: 404},
		{method: http.MethodDelete, path: grant + ksGone, rule: "identity:revoke_grant", lookupFirst: true, adminWant: 404},
		{method: http.MethodGet, path: grant + ksGone, rule: "identity:check_grant", lookupFirst: true, adminWant: 404},
		{method: http.MethodGet, path: "/v3/projects/" + ksGone + "/users/" + ksU + "/roles", rule: "identity:list_grants", lookupFirst: true, adminWant: 404},
		{method: http.MethodGet, path: "/v3/users/" + ksU + "/credentials/OS-EC2/" + goneAccess, rule: "identity:ec2_get_credential", lookupFirst: true, adminWant: 404},
		{method: http.MethodDelete, path: "/v3/users/" + ksU + "/credentials/OS-EC2/" + goneAccess, rule: "identity:ec2_delete_credential", lookupFirst: true, adminWant: 404},
	}
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := ksPolicyEngine(t, rel)
		for _, r := range rows {
			if r.actualOnly && entry != apiversion.Actual {
				continue
			}
			name := entry + " " + r.method + " " + r.path
			w := ksSend(engine, r.method, r.path, r.body, ksCallerHeaders(common.RoleReader))
			switch {
			case r.lookupFirst && (w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "not authorized")):
				t.Errorf("%s as a reader: %d %s; want the lookup's 404 before %s", name, w.Code, w.Body.String(), r.rule)
			case !r.lookupFirst && (w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), ksForbidden(r.rule))):
				t.Errorf("%s as a reader: %d %s; want 403 %q before any 404", name, w.Code, w.Body.String(), ksForbidden(r.rule))
			}
			if r.adminWant == 0 {
				continue
			}
			w = ksSend(engine, r.method, r.path, r.body, ksCallerHeaders(common.RoleAdmin))
			if w.Code != r.adminWant {
				t.Errorf("%s as an administrator: %d %s; want %d", name, w.Code, w.Body.String(), r.adminWant)
			}
		}
	}
}

// TestKeystoneBodyBeforePolicy: a body the route's schema refuses answers 400 before the rule, as
// upstream's request_body_schema runs before enforce_call (contract *schema → …*): a reader, whom
// every one of these rules refuses, meets the 400. A role's or domain's PATCH checks the body before
// its lookup's 404 too.
func TestKeystoneBodyBeforePolicy(t *testing.T) {
	requireDB(t)
	seedKeystonePolicy(t)
	rows := []struct{ method, path, body string }{
		{http.MethodPost, "/v3/users", `{"user": {"name": 1}}`},
		{http.MethodPatch, "/v3/users/" + ksOther, `{"user": {"enabled": "notabool"}}`},
		{http.MethodPost, "/v3/users/" + ksOther + "/application_credentials", `{"application_credential": {"name": 1}}`},
		{http.MethodPost, "/v3/projects", `{"project": {"name": 1}}`},
		{http.MethodPatch, "/v3/projects/" + ksQ, `{"project": {"enabled": "notabool"}}`},
		{http.MethodPost, "/v3/groups", `{"group": {"name": 1}}`},
		{http.MethodPatch, "/v3/groups/" + ksGroup, `{"group": {"name": 1}}`},
		{http.MethodPost, "/v3/roles", `{"role": {"name": 1}}`},
		{http.MethodPatch, "/v3/roles/" + ksGone, `{"role": {"name": 1}}`},
		{http.MethodPost, "/v3/domains", `{"domain": {"name": 1}}`},
		{http.MethodPatch, "/v3/domains/" + ksGone, `{"domain": "notanobject"}`},
		{http.MethodPost, "/v3/services", `{"service": {"type": 1}}`},
		{http.MethodPatch, "/v3/services/" + ksSvc, `{"service": {"enabled": "notabool"}}`},
		{http.MethodPost, "/v3/endpoints", `{"endpoint": {"url": 1}}`},
		{http.MethodPost, "/v3/credentials", `{"credential": {"type": 1}}`},
		{http.MethodPatch, "/v3/credentials/" + ksOtherCred, `{"credential": {"blob": 1}}`},
	}
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := ksPolicyEngine(t, rel)
		for _, r := range rows {
			w := ksSend(engine, r.method, r.path, r.body, ksCallerHeaders(common.RoleReader))
			if w.Code != http.StatusBadRequest {
				t.Errorf("%s %s %s as a reader: %d %s; want the body's 400 before the rule", entry, r.method, r.path, w.Code, w.Body.String())
			}
		}
	}
}

// TestKeystoneServiceCreateNeedsTypeOnly: upstream's service_create requires `type` alone
// (catalog/schema.py), so a body without a name is created for an administrator and refused by the
// rule, not by the body, for a reader. Upstream's service table has no unique key and keeps the name
// in `extra` (catalog/backends/sql.py): the same type-only body creates a second service, and a
// nameless service renders no `name` in create, show, list or update.
func TestKeystoneServiceCreateNeedsTypeOnly(t *testing.T) {
	requireDB(t)
	seedKeystonePolicy(t)
	rel, err := apiversion.Select("actual")
	if err != nil {
		t.Fatal(err)
	}
	_, engine := ksPolicyEngine(t, rel)
	body := `{"service": {"type": "spec039-ks-typeonly"}}`
	if w := ksSend(engine, http.MethodPost, "/v3/services", body, ksCallerHeaders(common.RoleReader)); w.Code != http.StatusForbidden {
		t.Errorf("reader: %d %s; want 403 naming identity:create_service", w.Code, w.Body.String())
	}
	var ids []string
	for i := range 2 {
		w := ksSend(engine, http.MethodPost, "/v3/services", body, ksCallerHeaders(common.RoleAdmin))
		if w.Code != http.StatusCreated {
			t.Fatalf("admin, create %d: %d %s; want 201", i+1, w.Code, w.Body.String())
		}
		ids = append(ids, ksServiceWithoutName(t, "create", w.Body.Bytes()))
	}
	admin := ksCallerHeaders(common.RoleAdmin)
	w := ksSend(engine, http.MethodGet, "/v3/services/"+ids[0], "", admin)
	ksServiceWithoutName(t, "show", w.Body.Bytes())
	w = ksSend(engine, http.MethodPatch, "/v3/services/"+ids[1], `{"service": {"enabled": false}}`, admin)
	ksServiceWithoutName(t, "update", w.Body.Bytes())
	w = ksSend(engine, http.MethodGet, "/v3/services?type=spec039-ks-typeonly", "", admin)
	var list struct {
		Services []map[string]any `json:"services"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Services) != 2 {
		t.Fatalf("list: %d %s; want both services", w.Code, w.Body.String())
	}
	for _, s := range list.Services {
		if _, ok := s["name"]; ok {
			t.Errorf("list: %v renders a name; want none", s)
		}
	}
}

// ksServiceWithoutName decodes a {"service": …} body, fails the test when it renders a name, and
// returns its id.
func ksServiceWithoutName(t *testing.T, what string, body []byte) string {
	t.Helper()
	var resp struct {
		Service map[string]any `json:"service"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Service["id"] == nil {
		t.Fatalf("%s: %s; want a service", what, body)
	}
	if _, ok := resp.Service["name"]; ok {
		t.Errorf("%s: %s renders a name; want none", what, body)
	}
	id, _ := resp.Service["id"].(string)
	return id
}
