package keystone

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
)

// SPEC-039 US4a, T064: the rows of contracts/identity-policy.md *Lightstack today vs upstream* no
// other test pins, under both releases. Pinned elsewhere: PATCH /v3/users/{self} by a non-admin
// (TestKeystoneRoutePersonas, TestKeystoneRefusalTexts), 404 before 403 on the role, group, domain and
// grant routes (TestKeystoneLookupOrder), the administrator's application-credential create for
// another user (TestKeystoneRoutePersonas, other world), s3tokens and ec2tokens (TestKeystoneRoutePersonas),
// the enabled-domain delete text (TestKeystoneRefusalTexts), a manager reading the member role
// (TestRoleChainEndToEnd), and a revoke of a subject that does not validate
// (TestRevokeRevokedOrExpiredToken).

// ksRowCase is one request and the answer upstream gives it.
type ksRowCase struct {
	name, method, path, body string
	// user and roles are the caller's (a user of ksP); user "" sends no token at all.
	user, roles string
	// subject is the X-Subject-Token; nil sends the caller's own (ksSubject).
	subject func(t *testing.T) string
	status  int
	// message is the start of the error message in Keystone's envelope; "" asserts the status alone.
	message string
	// bodyHas is a text the success body contains; "" asserts nothing.
	bodyHas string
}

// ksOtherSubject is a fresh token of ksOther: a subject token that is not the caller's.
func ksOtherSubject(t *testing.T) string {
	return ksMintSubject(t, ksOther, common.RoleReader)
}

func ksRowCases(t *testing.T) []ksRowCase {
	var managerRole string
	if err := testPool.QueryRow(context.Background(), "SELECT id FROM roles WHERE name = 'manager'").Scan(&managerRole); err != nil {
		t.Fatalf("the seeded manager role: %v", err)
	}
	const (
		member   = common.RoleMember
		reader   = common.RoleReader
		admin    = common.RoleAdmin
		service  = common.RoleService
		manager  = common.RoleManager
		operator = "heat_stack_owner" // an operator-defined role: no persona
		garbage  = "not-a-token"
		gone     = "spec039ksaccessgone"
	)
	const goneProject = "03910000-0000-4000-8000-0000000000fe" // a second id nothing has
	grantOf := func(project, user, role string) string {
		return "/v3/projects/" + project + "/users/" + user + "/roles/" + role
	}
	garbageSubject := func(*testing.T) string { return garbage }
	ownAppCred := "/v3/users/" + ksU + "/application_credentials/"
	ownEC2 := "/v3/users/" + ksU + "/credentials/OS-EC2/"
	otherEC2 := "/v3/users/" + ksOther + "/credentials/OS-EC2/"
	return []ksRowCase{
		// Token validation and revocation: behind authentication, then the subject (404), then the
		// rule on the subject's user (auth.py:279-292, :338-347; enforcer.py:258-292).
		{name: "validate without a caller token", method: http.MethodGet, path: "/v3/auth/tokens",
			status: http.StatusUnauthorized},
		{name: "revoke without a caller token", method: http.MethodDelete, path: "/v3/auth/tokens",
			status: http.StatusUnauthorized},
		{name: "member validates another user's token", method: http.MethodGet, path: "/v3/auth/tokens",
			user: ksU, roles: member, subject: ksOtherSubject,
			status: http.StatusForbidden, message: ksForbidden("identity:validate_token")},
		{name: "member revokes another user's token", method: http.MethodDelete, path: "/v3/auth/tokens",
			user: ksU, roles: member, subject: ksOtherSubject,
			status: http.StatusForbidden, message: ksForbidden("identity:revoke_token")},
		{name: "service validates another user's token", method: http.MethodGet, path: "/v3/auth/tokens",
			user: ksU, roles: service, subject: ksOtherSubject, status: http.StatusOK, bodyHas: ksOther},
		{name: "service revokes another user's token", method: http.MethodDelete, path: "/v3/auth/tokens",
			user: ksU, roles: service, subject: ksOtherSubject,
			status: http.StatusForbidden, message: ksForbidden("identity:revoke_token")},
		{name: "administrator validates another user's token", method: http.MethodGet, path: "/v3/auth/tokens",
			user: ksU, roles: admin, subject: ksOtherSubject, status: http.StatusOK, bodyHas: ksOther},
		{name: "administrator revokes another user's token", method: http.MethodDelete, path: "/v3/auth/tokens",
			user: ksU, roles: admin, subject: ksOtherSubject, status: http.StatusNoContent},
		// The JWS provider, the one like Lightstack's signed tokens: TokenNotFound(token_id)
		// (token/providers/jws/core.py:233; provider.py:150-152 for one that no longer validates).
		{name: "validate a subject that is no token", method: http.MethodGet, path: "/v3/auth/tokens",
			user: ksU, roles: member, subject: garbageSubject,
			status: http.StatusNotFound, message: "Could not find token: "},

		// The password change: no token, no policy; the original password authorizes it, and a wrong
		// one, or a user that does not exist, is AssertionError → 401 (users.py:366-383,
		// identity/backends/sql.py:63-74).
		{name: "password change without a token", method: http.MethodPost, path: "/v3/users/" + ksU + "/password",
			body: `{"user": {"original_password": "secret", "password": "spec039-changed"}}`, status: http.StatusNoContent},
		{name: "password change with a wrong original", method: http.MethodPost, path: "/v3/users/" + ksU + "/password",
			body: `{"user": {"original_password": "wrong", "password": "spec039-changed"}}`, status: http.StatusUnauthorized},
		{name: "password change of a user that does not exist", method: http.MethodPost, path: "/v3/users/" + ksGone + "/password",
			body: `{"user": {"original_password": "secret", "password": "spec039-changed"}}`, status: http.StatusUnauthorized},

		// The token's project and its domain: any role on the project (project_id:%(target.project.id)s,
		// token.project.domain.id:%(target.domain.id)s).
		{name: "member reads its project", method: http.MethodGet, path: "/v3/projects/" + ksP,
			user: ksU, roles: member, status: http.StatusOK, bodyHas: ksP},
		{name: "operator role reads its project", method: http.MethodGet, path: "/v3/projects/" + ksP,
			user: ksU, roles: operator, status: http.StatusOK, bodyHas: ksP},
		{name: "member reads its project's domain", method: http.MethodGet, path: "/v3/domains/" + ksDom,
			user: ksU, roles: member, status: http.StatusOK, bodyHas: ksDom},
		{name: "operator role reads its project's domain", method: http.MethodGet, path: "/v3/domains/" + ksDom,
			user: ksU, roles: operator, status: http.StatusOK, bodyHas: ksDom},

		// A manager reads the manager role (domain_managed_target_role, common/policies/base.py:107).
		{name: "manager reads the manager role", method: http.MethodGet, path: "/v3/roles/" + managerRole,
			user: ksU, roles: manager, status: http.StatusOK, bodyHas: managerRole},

		// Application credentials: the URL user is replaced by the credential's owner
		// (users.py:182-215); a missing credential keeps the URL user, then 404.
		{name: "app credential of another user under one's own id", method: http.MethodGet, path: ownAppCred + ksOtherAppCred,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:get_application_credential")},
		{name: "delete app credential of another user under one's own id", method: http.MethodDelete, path: ownAppCred + ksOtherAppCred,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:delete_application_credential")},
		{name: "owner reads its app credential under another user's id", method: http.MethodGet, path: ownAppCred + ksOtherAppCred,
			user: ksOther, roles: reader, status: http.StatusOK, bodyHas: ksOtherAppCred},
		{name: "missing app credential under one's own id", method: http.MethodGet, path: ownAppCred + ksGone,
			user: ksU, roles: member, status: http.StatusNotFound},

		// EC2 credentials: the credential is looked up by its access key first (404), the rule binds to
		// its owner, then the URL user must exist (users.py:516-542).
		{name: "EC2 credential of another user under one's own id", method: http.MethodGet, path: ownEC2 + ksOtherAccess,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:ec2_get_credential")},
		{name: "delete EC2 credential of another user under one's own id", method: http.MethodDelete, path: ownEC2 + ksOtherAccess,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:ec2_delete_credential")},
		{name: "owner reads its EC2 credential under another user's id", method: http.MethodGet, path: ownEC2 + ksOtherAccess,
			user: ksOther, roles: reader, status: http.StatusOK, bodyHas: ksOtherAccess},
		{name: "missing EC2 credential under another user's id", method: http.MethodGet, path: otherEC2 + gone,
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find credential: " + ec2CredentialID(gone) + "."},
		{name: "delete missing EC2 credential under another user's id", method: http.MethodDelete, path: otherEC2 + gone,
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find credential: " + ec2CredentialID(gone) + "."},
		{name: "own EC2 credential under a user that does not exist", method: http.MethodGet, path: "/v3/users/" + ksGone + "/credentials/OS-EC2/" + ksAccess,
			user: ksU, roles: member, status: http.StatusNotFound, message: "Could not find user: " + ksGone + "."},
		// tenant_id may name any existing project; no role on it is required (users.py:473-485).
		{name: "member creates an EC2 credential for another project", method: http.MethodPost, path: "/v3/users/" + ksU + "/credentials/OS-EC2",
			body: `{"tenant_id": "` + ksQ + `"}`, user: ksU, roles: member, status: http.StatusCreated, bodyHas: `"tenant_id":"` + ksQ + `"`},

		// A grant route's targets are looked up role, user, project (projects.py:362-390): the 404
		// names the first missing one in that order.
		{name: "grant with project and role missing", method: http.MethodPut, path: grantOf(goneProject, ksU, ksGone),
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find role: " + ksGone + "."},
		{name: "grant check with project and role missing", method: http.MethodGet, path: grantOf(goneProject, ksU, ksGone),
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find role: " + ksGone + "."},
		{name: "grant revoke with project and role missing", method: http.MethodDelete, path: grantOf(goneProject, ksU, ksGone),
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find role: " + ksGone + "."},
		{name: "grant with project and user missing", method: http.MethodPut, path: grantOf(goneProject, ksGone, ksReaderRole),
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find user: " + ksGone + "."},
		{name: "grant list with project and user missing", method: http.MethodGet, path: "/v3/projects/" + goneProject + "/users/" + ksGone + "/roles",
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find user: " + ksGone + "."},

		// Domain roles and the project tree have rules of their own (roles.py:46-60, :76-88,
		// role_assignments.py:45-50, :98-127); include_subtree needs scope.project.id (the query
		// schema's dependentRequired, 400 before the rule), whose project is looked up (404) before
		// the rule.
		{name: "member lists a domain's roles", method: http.MethodGet, path: "/v3/roles?domain_id=" + ksDom,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:list_domain_roles")},
		{name: "administrator lists a domain's roles", method: http.MethodGet, path: "/v3/roles?domain_id=" + ksDom,
			user: ksU, roles: admin, status: http.StatusOK},
		{name: "member creates a domain role", method: http.MethodPost, path: "/v3/roles",
			body: `{"role": {"name": "spec039-ks-domain-role", "domain_id": "` + ksDom + `"}}`,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:create_domain_role")},
		{name: "administrator creates a domain role", method: http.MethodPost, path: "/v3/roles",
			body: `{"role": {"name": "spec039-ks-domain-role", "domain_id": "` + ksDom + `"}}`,
			user: ksU, roles: admin, status: http.StatusCreated},
		{name: "member creates a role with a null domain", method: http.MethodPost, path: "/v3/roles",
			body: `{"role": {"name": "spec039-ks-domain-role", "domain_id": null}}`,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:create_role")},
		{name: "member lists a project tree's assignments", method: http.MethodGet, path: "/v3/role_assignments?include_subtree=true&scope.project.id=" + ksP,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:list_role_assignments_for_tree")},
		{name: "member lists a project tree's assignments, the flag without a value", method: http.MethodGet, path: "/v3/role_assignments?include_subtree&scope.project.id=" + ksP,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:list_role_assignments_for_tree")},
		{name: "administrator lists a project tree's assignments", method: http.MethodGet, path: "/v3/role_assignments?include_subtree=true&scope.project.id=" + ksP,
			user: ksU, roles: admin, status: http.StatusOK, bodyHas: ksU},
		{name: "member lists assignments with include_subtree=0", method: http.MethodGet, path: "/v3/role_assignments?include_subtree=0&scope.project.id=" + ksP,
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:list_role_assignments")},
		{name: "include_subtree without a project", method: http.MethodGet, path: "/v3/role_assignments?include_subtree=true",
			user: ksU, roles: reader, status: http.StatusBadRequest, message: "'scope.project.id' is a dependency of 'include_subtree'"},
		{name: "include_subtree=0 without a project", method: http.MethodGet, path: "/v3/role_assignments?include_subtree=0",
			user: ksU, roles: reader, status: http.StatusBadRequest, message: "'scope.project.id' is a dependency of 'include_subtree'"},
		{name: "include_subtree of a project that does not exist", method: http.MethodGet, path: "/v3/role_assignments?include_subtree=true&scope.project.id=" + goneProject,
			user: ksU, roles: reader, status: http.StatusNotFound, message: "Could not find project: " + goneProject + "."},

		// A malformed credential id is a missing target: a non-administrator fails the owner clause
		// (403), an administrator gets the 404 (credentials.py:269-284).
		{name: "member reads a malformed credential id", method: http.MethodGet, path: "/v3/credentials/not-a-uuid",
			user: ksU, roles: member, status: http.StatusForbidden, message: ksForbidden("identity:get_credential")},
		{name: "administrator reads a malformed credential id", method: http.MethodGet, path: "/v3/credentials/not-a-uuid",
			user: ksU, roles: admin, status: http.StatusNotFound, message: "Could not find credential: not-a-uuid."},
	}
}

// TestKeystoneIdentityRows: each row answers upstream's status, and its message or body, under both
// releases.
func TestKeystoneIdentityRows(t *testing.T) {
	requireDB(t)
	seedKeystonePolicy(t)
	cases := ksRowCases(t)
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := ksPolicyEngine(t, rel)
		for _, c := range cases {
			t.Run(entry+"/"+c.name, func(t *testing.T) {
				seedKeystoneFixtures(t)
				headers := map[string]string{}
				if c.user != "" {
					headers = ksCallerHeaders(c.roles)
					headers["X-Test-User"] = c.user
					if c.subject != nil {
						headers["X-Subject-Token"] = c.subject(t)
					}
				}
				w := ksSend(engine, c.method, c.path, c.body, headers)
				body := w.Body.String()
				if w.Code != c.status {
					t.Fatalf("%s %s: %d %s; want %d", c.method, c.path, w.Code, body, c.status)
				}
				if c.bodyHas != "" && !strings.Contains(body, c.bodyHas) {
					t.Errorf("%s %s: body %s; want it to contain %q", c.method, c.path, body, c.bodyHas)
				}
				if c.message == "" {
					return
				}
				var env identityErrorBody
				if json.Unmarshal(w.Body.Bytes(), &env) != nil || !strings.HasPrefix(env.Error.Message, c.message) {
					t.Errorf("%s %s: %s; want Keystone's envelope with a message starting %q", c.method, c.path, body, c.message)
				}
			})
		}
	}
}
