package keystone

import (
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// Identity's policy: upstream Keystone's rules (keystone/common/policies/, the same in 2026.1 and
// 2026.2 but for revoke_tokens_for_user), each with the personas a project-scoped or unscoped token
// can pass (SPEC-039 R3). contracts/identity-policy.md lists every route's rule and when it is
// checked. Identity has no deprecated defaults in force and hides nothing: a refusal is always 403.

// The personas of contracts/identity-policy.md, as checks (data-model.md *Check*).
var (
	// adminOnly is admin_required.
	adminOnly = common.AdminOr()
	// adminOrUser is admin or the user the rule binds to: self (the URL user), owner (a credential's
	// user), subject (the subject token's user).
	adminOrUser = common.AdminOr(common.Check{Persona: common.Any, On: common.User})
	// adminOrMemberUser is self+member / owner+member.
	adminOrMemberUser = common.AdminOr(common.Check{Persona: common.Member, On: common.User})
	// anyCaller is the empty rule.
	anyCaller = []common.Check{{Persona: common.Any, On: common.None}}
	// serviceOrAdmin is service_or_admin.
	serviceOrAdmin = common.AdminOr(common.Check{Persona: common.Service, On: common.None})
)

func rule(name string, checks []common.Check) common.Rule {
	return common.Rule{Name: "identity:" + name, Checks: checks}
}

// Version and authentication.
var (
	ruleValidateToken     = rule("validate_token", common.AdminOr(common.Check{Persona: common.Service, On: common.None}, common.Check{Persona: common.Any, On: common.User}))
	ruleRevokeToken       = rule("revoke_token", adminOrUser)
	ruleGetAuthProjects   = rule("get_auth_projects", anyCaller)
	ruleS3TokensValidate  = rule("s3tokens_validate", serviceOrAdmin)
	ruleEC2TokensValidate = rule("ec2tokens_validate", serviceOrAdmin)
)

// Users, credentials, projects and grants, groups, roles, domains, services and endpoints.
var (
	ruleListUsers           = rule("list_users", adminOnly)
	ruleCreateUser          = rule("create_user", adminOnly)
	ruleGetUser             = rule("get_user", adminOrUser)
	ruleUpdateUser          = rule("update_user", adminOnly)
	ruleDeleteUser          = rule("delete_user", adminOnly)
	ruleListUserProjects    = rule("list_user_projects", adminOrUser)
	ruleListGroupsForUser   = rule("list_groups_for_user", adminOrUser)
	ruleRevokeTokensForUser = rule("revoke_tokens_for_user", adminOrUser)
	ruleCreateAppCredential = rule("create_application_credential", []common.Check{{Persona: common.Any, On: common.User}})
	ruleListAppCredentials  = rule("list_application_credentials", adminOrUser)
	ruleGetAppCredential    = rule("get_application_credential", adminOrUser)
	ruleDeleteAppCredential = rule("delete_application_credential", adminOrUser)
	ruleEC2CreateCredential = rule("ec2_create_credential", adminOrMemberUser)
	ruleEC2ListCredentials  = rule("ec2_list_credentials", adminOrUser)
	ruleEC2GetCredential    = rule("ec2_get_credential", adminOrUser)
	ruleEC2DeleteCredential = rule("ec2_delete_credential", adminOrMemberUser)
	ruleListCredentials     = rule("list_credentials", anyCaller)
	ruleCreateCredential    = rule("create_credential", adminOrUser)
	ruleGetCredential       = rule("get_credential", adminOrUser)
	ruleUpdateCredential    = rule("update_credential", adminOrUser)
	ruleDeleteCredential    = rule("delete_credential", adminOrUser)
	ruleListRoleAssignments = rule("list_role_assignments", adminOnly)
	ruleListProjects        = rule("list_projects", adminOnly)
	ruleCreateProject       = rule("create_project", adminOnly)
	ruleGetProject          = rule("get_project", common.AdminOr(common.Check{Persona: common.Any, On: common.Project}))
	ruleUpdateProject       = rule("update_project", adminOnly)
	ruleDeleteProject       = rule("delete_project", adminOnly)
	ruleCreateGrant         = rule("create_grant", adminOnly)
	ruleRevokeGrant         = rule("revoke_grant", adminOnly)
	ruleListGrants          = rule("list_grants", adminOnly)
	ruleCheckGrant          = rule("check_grant", adminOnly)
	ruleListGroups          = rule("list_groups", adminOnly)
	ruleCreateGroup         = rule("create_group", adminOnly)
	ruleGetGroup            = rule("get_group", adminOnly)
	ruleUpdateGroup         = rule("update_group", adminOnly)
	ruleDeleteGroup         = rule("delete_group", adminOnly)
	ruleListUsersInGroup    = rule("list_users_in_group", adminOnly)
	ruleAddUserToGroup      = rule("add_user_to_group", adminOnly)
	ruleRemoveUserFromGroup = rule("remove_user_from_group", adminOnly)
	ruleListRoles           = rule("list_roles", adminOnly)
	ruleCreateRole          = rule("create_role", adminOnly)
	ruleGetRole             = rule("get_role", common.AdminOr(common.Check{Persona: common.Manager, On: common.ManagedRole}))
	ruleUpdateRole          = rule("update_role", adminOnly)
	ruleDeleteRole          = rule("delete_role", adminOnly)
	ruleListDomains         = rule("list_domains", adminOnly)
	ruleCreateDomain        = rule("create_domain", adminOnly)
	ruleGetDomain           = rule("get_domain", common.AdminOr(common.Check{Persona: common.Any, On: common.Domain}))
	ruleUpdateDomain        = rule("update_domain", adminOnly)
	ruleDeleteDomain        = rule("delete_domain", adminOnly)
	ruleGetDomainConfig     = rule("get_domain_config", adminOnly)
	ruleListServices        = rule("list_services", adminOnly)
	ruleCreateService       = rule("create_service", adminOnly)
	ruleGetService          = rule("get_service", adminOnly)
	ruleUpdateService       = rule("update_service", adminOnly)
	ruleDeleteService       = rule("delete_service", adminOnly)
	ruleListEndpoints       = rule("list_endpoints", adminOnly)
	ruleCreateEndpoint      = rule("create_endpoint", adminOnly)
	ruleDeleteEndpoint      = rule("delete_endpoint", adminOnly)
)

// The sub-rules a request parameter selects in its route's rule's place (authorizeSub): list_roles
// with ?domain_id, create_role with a body domain_id, list_role_assignments with ?include_subtree.
var (
	ruleListDomainRoles            = rule("list_domain_roles", adminOnly)
	ruleCreateDomainRole           = rule("create_domain_role", adminOnly)
	ruleListRoleAssignmentsForTree = rule("list_role_assignments_for_tree", adminOnly)
)

// notAuthorized is Keystone's ForbiddenAction text (keystone/exception.py:395-398): the action is the
// refused rule's name.
func notAuthorized(action string) string {
	return "You are not authorized to perform the requested action: " + action + "."
}

// newEnforcer is Identity's enforcer: the new defaults only, refusals in Keystone's envelope (the
// route group's MarkIdentityErrors).
func newEnforcer() common.Enforcer {
	return common.Enforcer{
		NewDefaults: true,
		Forbidden: func(c *gin.Context, rules []common.Rule, failed int) {
			common.SendError(c, common.NewForbiddenError(notAuthorized(rules[failed].Name)))
		},
	}
}

// RouteRecord is every route Identity serves and its rule (FR-019a).
func (svc *Service) RouteRecord() []common.RouteEntry { return svc.routes.Record() }

// authorize checks the route's rule on t where upstream does, after the handler's body check or
// lookup (an after-lookup route).
func (svc *Service) authorize(c *gin.Context, t common.Target) bool {
	return svc.routes.Authorize(c, t, nil)
}

// authorizeSub checks sub on t in the route's rule's place when the request selects it — a parameter
// upstream gives a rule of its own (?domain_id, a body domain_id, ?include_subtree) — else the
// route's rule.
func (svc *Service) authorizeSub(c *gin.Context, t common.Target, sub common.Rule, selected bool) bool {
	if selected {
		return svc.enforcer.Authorize(c, t, sub)
	}
	return svc.authorize(c, t)
}

// userTarget is a rule's target user: a URL user, a credential's owner, a subject token's user.
func userTarget(user string) common.Target { return common.Target{User: user} }

// urlUser binds a before rule to the user the path names.
func urlUser(c *gin.Context) common.Target { return userTarget(c.Param("id")) }

// urlProject binds a before rule to the project the path names.
func urlProject(c *gin.Context) common.Target {
	return common.Target{Projects: []string{c.Param("id")}}
}

// urlDomain binds a before rule to the domain the path names, the `default` alias resolved to the
// Default domain's id: the caller's project's domain is always an id.
func (svc *Service) urlDomain(c *gin.Context) common.Target {
	ref := c.Param("id")
	if ref == defaultDomainAlias {
		if id, outcome := resolveDomainRef(c.Request.Context(), svc.pool, ref, anyDomainState); outcome == domainResolved {
			ref = id
		}
	}
	return common.Target{Domain: ref}
}
