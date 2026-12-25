package common

import (
	"slices"

	"github.com/gin-gonic/gin"
)

// The fixed role chain, upstream Keystone's bootstrap: admin implies manager, manager implies member,
// member implies reader. A token carries its assigned roles and every role they imply (ImpliedRoles),
// so each persona check is one role test (SPEC-039 R1). The baseline, `001`, seeds admin, member and
// reader; the fragment 677-seed-manager-role seeds manager. Roles are not a closed set: operators
// may define their own, and an operator-defined role implies nothing.
const (
	// RoleAdmin is the administrative role.
	RoleAdmin = "admin"
	// RoleManager is a project's manager, upstream's persona between member and administrator.
	RoleManager = "manager"
	// RoleMember is a project's member: it may change the project's resources.
	RoleMember = "member"
	// RoleReader is a project's reader: it may read the project's resources and change nothing.
	RoleReader = "reader"
)

// roleChain is the chain from the top: each role implies every role after it.
var roleChain = []string{RoleAdmin, RoleManager, RoleMember, RoleReader}

// ImpliedRoles returns a token's roles for its assigned roles: the assigned roles in their order, then
// every role a chain role among them implies that is not yet present, in chain order, each role once
// (SPEC-039 R1, data-model.md *Role chain*).
func ImpliedRoles(assigned []string) []string {
	all := slices.Clone(assigned)
	if top := slices.IndexFunc(roleChain, func(r string) bool { return slices.Contains(assigned, r) }); top >= 0 {
		all = append(all, roleChain[top+1:]...)
	}
	out := make([]string, 0, len(all))
	for _, r := range all {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// RoleService is the role upstream gives other services' users (its `service` persona). Where
// upstream's policy grants a call to an administrator or a service, Lightstack's does too: the
// stores' details (`stores_info_detail`, SPEC-038).
const RoleService = "service"

// NodeTokenAudience is the audience of the tokens Lightstack's nodes sign for each other's calls
// (SPEC-033 research R27). They are signed with the same secret as a user's token, so a user token
// carrying it is refused, and a node token without it.
const NodeTokenAudience = "lightstack-node"

// HasRole reports whether the authenticated request carries the given role in the
// JWT-derived "roles" slice that the auth middleware sets on the gin context. It is
// the single shared role-check helper for all services (Keystone, Glance, …), so the
// admin/role check is not re-implemented per package.
func HasRole(c *gin.Context, role string) bool {
	return slices.Contains(c.GetStringSlice("roles"), role)
}
