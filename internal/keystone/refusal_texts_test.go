package keystone

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
)

// SPEC-039 FR-005: every Identity refusal Lightstack words itself (contracts/identity-policy.md
// *Lightstack refusal texts to replace*) answers upstream's text instead, in Keystone's envelope.

// identityManagement is the text of the 38 sites that refused with "keystone:identity-management"
// (internal/common/authz.go).
const identityManagement = "keystone:identity-management"

// ksRefusalTextRow is one refusal: a request that meets it, Lightstack's text, and upstream's
// message ("" where upstream refuses nothing).
type ksRefusalTextRow struct {
	site                 string // the Lightstack file:line or function the refusal comes from
	method, path, body   string
	roles                string // the caller's roles; the caller is ksU of ksP
	lightstack, upstream string
	actualOnly           bool
}

func ksRefusalTextRows() []ksRefusalTextRow {
	member := common.RoleMember
	admin := common.RoleAdmin
	grant := "/v3/projects/" + ksP + "/users/" + ksOther + "/roles"
	other := "/v3/users/" + ksOther
	ra := func(site, method, path, body, rule string) ksRefusalTextRow {
		return ksRefusalTextRow{site: site, method: method, path: path, body: body, roles: member,
			lightstack: identityManagement, upstream: ksForbidden(rule)}
	}
	const deny = "cannot manage another user's resources"
	return []ksRefusalTextRow{
		// The 38 identity-management sites: services.go (8).
		ra("services.go ListServices", http.MethodGet, "/v3/services", "", "identity:list_services"),
		ra("services.go CreateService", http.MethodPost, "/v3/services", ksBodies["POST /v3/services"], "identity:create_service"),
		ra("services.go GetService", http.MethodGet, "/v3/services/"+ksSvc, "", "identity:get_service"),
		ra("services.go DeleteService", http.MethodDelete, "/v3/services/"+ksSvc, "", "identity:delete_service"),
		ra("services.go UpdateService", http.MethodPatch, "/v3/services/"+ksSvc, ksBodies["PATCH /v3/services/:id"], "identity:update_service"),
		ra("services.go ListEndpoints", http.MethodGet, "/v3/endpoints", "", "identity:list_endpoints"),
		ra("services.go CreateEndpoint", http.MethodPost, "/v3/endpoints", ksBodies["POST /v3/endpoints"], "identity:create_endpoint"),
		ra("services.go DeleteEndpoint", http.MethodDelete, "/v3/endpoints/"+ksEp, "", "identity:delete_endpoint"),
		// domains.go (6). The member reads a domain that is not its project's.
		ra("domains.go ListDomains", http.MethodGet, "/v3/domains", "", "identity:list_domains"),
		ra("domains.go CreateDomain", http.MethodPost, "/v3/domains", ksBodies["POST /v3/domains"], "identity:create_domain"),
		ra("domains.go GetDomain", http.MethodGet, "/v3/domains/"+defaultDomainID, "", "identity:get_domain"),
		ra("domains.go UpdateDomain", http.MethodPatch, "/v3/domains/"+ksDom, ksBodies["PATCH /v3/domains/:id"], "identity:update_domain"),
		ra("domains.go DeleteDomain", http.MethodDelete, "/v3/domains/"+ksDom, "", "identity:delete_domain"),
		ra("domains.go GetDomainConfig", http.MethodGet, "/v3/domains/"+ksDom+"/config", "", "identity:get_domain_config"),
		// groups.go (8).
		ra("groups.go ListGroups", http.MethodGet, "/v3/groups", "", "identity:list_groups"),
		ra("groups.go CreateGroup", http.MethodPost, "/v3/groups", ksBodies["POST /v3/groups"], "identity:create_group"),
		ra("groups.go GetGroup", http.MethodGet, "/v3/groups/"+ksGroup, "", "identity:get_group"),
		ra("groups.go UpdateGroup", http.MethodPatch, "/v3/groups/"+ksGroup, ksBodies["PATCH /v3/groups/:id"], "identity:update_group"),
		ra("groups.go DeleteGroup", http.MethodDelete, "/v3/groups/"+ksGroup, "", "identity:delete_group"),
		ra("groups.go ListGroupUsers", http.MethodGet, "/v3/groups/"+ksGroup+"/users", "", "identity:list_users_in_group"),
		ra("groups.go AddUserToGroup", http.MethodPut, "/v3/groups/"+ksGroup+"/users/"+ksOther, "", "identity:add_user_to_group"),
		ra("groups.go RemoveUserFromGroup", http.MethodDelete, "/v3/groups/"+ksGroup+"/users/"+ksOther, "", "identity:remove_user_from_group"),
		// handlers.go (16). The member reads a project that is not its own and a role no manager reads.
		ra("handlers.go ListUsers", http.MethodGet, "/v3/users", "", "identity:list_users"),
		ra("handlers.go ListProjects", http.MethodGet, "/v3/projects", "", "identity:list_projects"),
		ra("handlers.go GetProject", http.MethodGet, "/v3/projects/"+ksQ, "", "identity:get_project"),
		ra("handlers.go CreateProject", http.MethodPost, "/v3/projects", ksBodies["POST /v3/projects"], "identity:create_project"),
		ra("handlers.go UpdateProject", http.MethodPatch, "/v3/projects/"+ksQ, ksBodies["PATCH /v3/projects/:id"], "identity:update_project"),
		ra("handlers.go DeleteProject", http.MethodDelete, "/v3/projects/"+ksQ, "", "identity:delete_project"),
		ra("handlers.go ListRoles", http.MethodGet, "/v3/roles", "", "identity:list_roles"),
		ra("handlers.go GetRole", http.MethodGet, "/v3/roles/"+ksRole, "", "identity:get_role"),
		ra("handlers.go CreateRole", http.MethodPost, "/v3/roles", ksBodies["POST /v3/roles"], "identity:create_role"),
		ra("handlers.go UpdateRole", http.MethodPatch, "/v3/roles/"+ksRole, ksBodies["PATCH /v3/roles/:id"], "identity:update_role"),
		ra("handlers.go DeleteRole", http.MethodDelete, "/v3/roles/"+ksRole, "", "identity:delete_role"),
		ra("handlers.go AssignRole", http.MethodPut, grant+"/"+ksReaderRole, "", "identity:create_grant"),
		ra("handlers.go UnassignRole", http.MethodDelete, grant+"/"+ksReaderRole, "", "identity:revoke_grant"),
		ra("handlers.go ListUserProjectRoles", http.MethodGet, grant, "", "identity:list_grants"),
		ra("handlers.go CheckRoleAssignment", http.MethodGet, grant+"/"+ksReaderRole, "", "identity:check_grant"),
		ra("handlers.go ListRoleAssignments", http.MethodGet, "/v3/role_assignments", "", "identity:list_role_assignments"),

		// The users' own texts.
		{site: "handlers.go:1374", method: http.MethodPost, path: "/v3/users", body: ksBodies["POST /v3/users"], roles: member,
			lightstack: "admin role required to create users", upstream: ksForbidden("identity:create_user")},
		{site: "handlers.go:1478", method: http.MethodPatch, path: other, body: ksBodies["PATCH /v3/users/:id"], roles: member,
			lightstack: "cannot update another user", upstream: ksForbidden("identity:update_user")},
		{site: "handlers.go:1506", method: http.MethodPatch, path: "/v3/users/" + ksU, body: `{"user": {"password": "spec039-changed"}}`, roles: member,
			lightstack: "admin role required to set password or enabled", upstream: ksForbidden("identity:update_user")},
		{site: "handlers.go:1597", method: http.MethodDelete, path: other, roles: member,
			lightstack: "admin role required to delete users", upstream: ksForbidden("identity:delete_user")},
		// Upstream has no policy on the password change: the original password authorizes it.
		{site: "handlers.go:1635", method: http.MethodPost, path: other + "/password", body: ksBodies["POST /v3/users/:id/password"], roles: member,
			lightstack: "cannot change another user's password"},

		// denyIfNotSelfOrAdmin (ec2_credentials.go:60), per caller.
		{site: "handlers.go:535", method: http.MethodGet, path: other, roles: member,
			lightstack: deny, upstream: ksForbidden("identity:get_user")},
		{site: "handlers.go:1703", method: http.MethodGet, path: other + "/projects", roles: member,
			lightstack: deny, upstream: ksForbidden("identity:list_user_projects")},
		{site: "handlers.go:1763", method: http.MethodGet, path: other + "/groups", roles: member,
			lightstack: deny, upstream: ksForbidden("identity:list_groups_for_user")},
		{site: "application_credentials.go:25", method: http.MethodGet, path: other + "/application_credentials", roles: member,
			lightstack: deny, upstream: ksForbidden("identity:list_application_credentials")},
		{site: "application_credentials.go:98", method: http.MethodPost, path: other + "/application_credentials",
			body: ksBodies["POST /v3/users/:id/application_credentials"], roles: member,
			lightstack: deny, upstream: ksForbidden("identity:create_application_credential")},
		{site: "application_credentials.go:264", method: http.MethodGet, path: other + "/application_credentials/" + ksOtherAppCred, roles: member,
			lightstack: deny, upstream: ksForbidden("identity:get_application_credential")},
		{site: "application_credentials.go:328", method: http.MethodDelete, path: other + "/application_credentials/" + ksOtherAppCred, roles: member,
			lightstack: deny, upstream: ksForbidden("identity:delete_application_credential")},
		{site: "user_tokens.go:16", method: http.MethodDelete, path: other + "/tokens", roles: member,
			lightstack: deny, upstream: ksForbidden("identity:revoke_tokens_for_user"), actualOnly: true},
		{site: "ec2_credentials.go:77", method: http.MethodPost, path: other + "/credentials/OS-EC2",
			body: ksBodies["POST /v3/users/:id/credentials/OS-EC2"], roles: member,
			lightstack: deny, upstream: ksForbidden("identity:ec2_create_credential")},
		{site: "ec2_credentials.go:158", method: http.MethodGet, path: other + "/credentials/OS-EC2", roles: member,
			lightstack: deny, upstream: ksForbidden("identity:ec2_list_credentials")},
		{site: "ec2_credentials.go:201", method: http.MethodGet, path: other + "/credentials/OS-EC2/" + ksOtherAccess, roles: member,
			lightstack: deny, upstream: ksForbidden("identity:ec2_get_credential")},
		{site: "ec2_credentials.go:234", method: http.MethodDelete, path: other + "/credentials/OS-EC2/" + ksOtherAccess, roles: member,
			lightstack: deny, upstream: ksForbidden("identity:ec2_delete_credential")},

		// credentials.go.
		{site: "credentials.go:90", method: http.MethodPost, path: "/v3/credentials",
			body: strings.Replace(ksBodies["POST /v3/credentials"], ksU, ksOther, 1), roles: member,
			lightstack: "cannot create credentials for another user", upstream: ksForbidden("identity:create_credential")},
		{site: "credentials.go:145 (get)", method: http.MethodGet, path: "/v3/credentials/" + ksOtherCred, roles: member,
			lightstack: "cannot manage another user's credentials", upstream: ksForbidden("identity:get_credential")},
		{site: "credentials.go:145 (update)", method: http.MethodPatch, path: "/v3/credentials/" + ksOtherCred,
			body: ksBodies["PATCH /v3/credentials/:id"], roles: member,
			lightstack: "cannot manage another user's credentials", upstream: ksForbidden("identity:update_credential")},
		{site: "credentials.go:145 (delete)", method: http.MethodDelete, path: "/v3/credentials/" + ksOtherCred, roles: member,
			lightstack: "cannot manage another user's credentials", upstream: ksForbidden("identity:delete_credential")},

		// domains.go:320: not a policy refusal; upstream's ForbiddenNotSecurity text.
		{site: "domains.go:320", method: http.MethodDelete, path: "/v3/domains/" + ksDom, roles: admin,
			lightstack: "cannot delete enabled domain; disable it first",
			upstream:   "Cannot delete a domain that is enabled, please disable it first."},
	}
}

// identityErrorBody is Keystone's error envelope.
type identityErrorBody struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Title   string `json:"title"`
	} `json:"error"`
}

// TestKeystoneRefusalTexts: under both releases, each refusal of the contract's table no longer
// speaks Lightstack's text and answers upstream's 403 in Keystone's envelope; the password change of
// another user is refused by no policy.
func TestKeystoneRefusalTexts(t *testing.T) {
	requireDB(t)
	seedKeystonePolicy(t)
	rows := ksRefusalTextRows()
	sites := 0
	for _, r := range rows {
		if r.lightstack == identityManagement {
			sites++
		}
	}
	if sites != 38 {
		t.Fatalf("%d identity-management sites listed; the contract counts 38", sites)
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
			seedKeystoneFixtures(t)
			name := entry + " " + r.site + " (" + r.method + " " + r.path + " as " + r.roles + ")"
			w := ksSend(engine, r.method, r.path, r.body, ksCallerHeaders(r.roles))
			body := w.Body.String()
			if strings.Contains(body, r.lightstack) {
				t.Errorf("%s: %d %s; Lightstack's text %q, want upstream's", name, w.Code, body, r.lightstack)
			}
			if r.upstream == "" {
				if w.Code == http.StatusForbidden {
					t.Errorf("%s: %d %s; upstream refuses nothing here", name, w.Code, body)
				}
				continue
			}
			var env identityErrorBody
			if w.Code != http.StatusForbidden || json.Unmarshal(w.Body.Bytes(), &env) != nil ||
				env.Error.Code != http.StatusForbidden || env.Error.Title != "Forbidden" || env.Error.Message != r.upstream {
				t.Errorf("%s: %d %s; want 403 {\"error\": {\"code\": 403, \"message\": %q, \"title\": \"Forbidden\"}}",
					name, w.Code, body, r.upstream)
			}
		}
	}
}
