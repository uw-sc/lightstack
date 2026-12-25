package neutron

import (
	"errors"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// An administrator reaches every project's Networking API resources, as upstream's admin_or_owner
// policy lets them (SPEC-033 round 2: FR-057, FR-058; research R50). One rule, in three shapes:
//
//   - A listing keeps the rows its rule grants: every project's for a caller whose get_* rule holds
//     without one — an administrator, and a service where the rule names service — with
//     project_id/tenant_id narrowing it to the named projects; anyone else keeps the scope they had —
//     their own project, and for networks, subnets and some others also what is shared or external —
//     narrowed by the same filters (projectScope).
//   - A show, an update, a delete or an action on a resource addressed by id reaches any project's
//     for an administrator or a service: the statement's project condition becomes
//     "(column = $p OR $a)", $a binding globalScope (ownerOrAdmin). A resource other projects read too — shared, external, or on the
//     caller's network — is looked up with its read scope instead (scopeOrAdmin), for its writes as for
//     its show, so its write's rule answers 403 or 404 as upstream's (SPEC-039 contracts §1.3). A
//     resource addressed by name resolves only in the caller's own project, administrators included, as
//     Nova's targetInstance does for servers.
//   - A create may reference another project's resource by id, and the resource it creates belongs
//     to the project the request names, as SPEC-024's rule already had it for networks, or else to
//     the administrator's own (ownerOf).
//
// Upstream's listings have no other way to see what an unfiltered listing leaves out, so the old
// own-project scope for administrators could not be registered as a divergence (Article I, limit 4).
//
// A service's lookups reach every project as an administrator's do (globalScope): upstream's
// model_query_scope_is_project is False for is_service_role, and can_set_project_id admits it
// (neutron-lib db/utils.py, context.py), so the rules that grant service decide what it may do — a
// listing included, which keeps only the rows its rule grants (listsEveryProject). The checks upstream
// makes on context.is_admin alone stay an administrator's (isAdmin).

// isAdmin reports whether the caller holds the administrator role: upstream's context.is_admin.
func isAdmin(c *gin.Context) bool { return common.HasRole(c, common.RoleAdmin) }

// globalScope reports whether the caller's lookups and listings reach every project: an administrator's
// and a service's, as upstream's model_query_scope_is_project has it.
func globalScope(c *gin.Context) bool { return isAdmin(c) || common.HasRole(c, common.RoleService) }

// callerScope is whose request it is: the project it acts in, whether its lookups reach every
// project's resource by id (globalScope, bound to ownerOrAdmin's $a), and whether it is an
// administrator's, for the checks upstream makes on context.is_admin alone (isAdmin).
type callerScope struct {
	project       string
	global, admin bool
	// unread: the caller fails the listing's get_* rule on their own project, so the listing's
	// own-project clauses bind no project (readerProject).
	unread bool
}

// own is what the scope's own-project clauses bind.
func (s callerScope) own() any {
	if s.unread {
		return nil
	}
	return s.project
}

// scopeOf is the request's caller scope.
func scopeOf(c *gin.Context) callerScope {
	return callerScope{project: c.GetString("project_id"), global: globalScope(c), admin: isAdmin(c)}
}

// projectFilters are the listing's project_id and tenant_id values, merged, as upstream merges them.
func projectFilters(c *gin.Context) []string {
	return append(c.QueryArray("project_id"), c.QueryArray("tenant_id")...)
}

// projectScope narrows a listing on f to what the caller may see — every project for a caller whose
// rule holds without one (listsEveryProject), memberScope for anyone else, given the placeholder of
// their project — and then to the projects the query names, on column. A member naming another project
// gets nothing, as upstream.
//
// A list is filtered, never refused (SPEC-039, contracts/network-policy.md §1.3): a caller who fails
// the list's get_* rule on their own project keeps memberScope's shared and external clauses only —
// its own-project clauses bind no project (readerProject).
func projectScope(c *gin.Context, f *common.SQLFilter, column string, rule common.Rule, memberScope func(caller string) string) {
	own := readerProject(c, rule) // consulted for every caller: it is the list's check (common.Filtered)
	if !listsEveryProject(c, rule) {
		f.Cond(memberScope(f.Arg(own)))
	}
	narrowToProjects(c, f, column)
}

// listsEveryProject reports whether a listing under rule keeps every project's rows: the rule holds
// without a project — always for an administrator, for a service only where the rule names service.
// Upstream's model query is unscoped for both (globalScope), but its policy hook drops each listed item
// that fails the show rule (neutron/pecan_wsgi/hooks/policy_enforcement.py, after); a check binding no
// project passes every row, one binding the project only the caller's own (SRC-2).
func listsEveryProject(c *gin.Context, rule common.Rule) bool {
	return networkEnforcer.Allowed(c, rule, common.Target{})
}

// narrowToProjects narrows a listing on f to the projects the query names, on column.
func narrowToProjects(c *gin.Context, f *common.SQLFilter, column string) {
	if projects := projectFilters(c); len(projects) > 0 {
		f.Cond(column + "::text = ANY(" + f.Arg(projects) + ")")
	}
}

// readerProject is what a listing's own-project clauses bind: the caller's project when the caller
// passes the list's get_* rule on it, else NULL, which no row's project equals — so a caller without
// reader keeps a scope's shared and external clauses and nothing of their own project.
func readerProject(c *gin.Context, rule common.Rule) any {
	if mayRead(c, rule) {
		return c.GetString("project_id")
	}
	return nil
}

// ownedBy is the scope of a resource only its own project sees.
func ownedBy(column string) func(caller string) string {
	return func(caller string) string { return column + " = " + caller }
}

// ownedOrShared is the scope of a resource its own project sees, and every project once it is shared.
func ownedOrShared(caller string) string {
	return "(project_id = " + caller + " OR shared = true)"
}

// scopeOrAdmin is ownerOrAdmin for a resource whose member scope is wider than its own project.
func scopeOrAdmin(memberScope, admin string) string {
	return "(" + memberScope + " OR " + admin + ")"
}

// ownerOf decides which project a resource an administrator creates belongs to, writing the refusal
// itself — so the caller only has to return. It is SPEC-024 B11's rule for networks, which mirrors
// upstream's populate_project_info and _validate_privileges, applied to every create (FR-058): one
// spelling populates the other, both present and different is 400; a project other than the caller's
// is 400 unless the caller is an administrator or a service (can_set_project_id); a malformed or unknown
// project is 400.
func (svc *Service) ownerOf(c *gin.Context, projectID, tenantID *string) (string, bool) {
	caller := c.GetString("project_id")
	requested := projectID
	if requested == nil {
		requested = tenantID
	} else if tenantID != nil && *tenantID != *requested {
		common.SendError(c, common.NewBadRequestError("'project_id' and 'tenant_id' do not match"))
		return "", false
	}
	if requested == nil || *requested == "" || *requested == caller {
		return caller, true
	}
	if !globalScope(c) {
		common.SendError(c, common.NewBadRequestError(
			"Specifying 'project_id' other than the authenticated project in request is not allowed for the current user."))
		return "", false
	}
	return svc.namedProject(c, *requested)
}

// namedProject is project, another project an administrator names, in canonical form once it is a
// project that exists; else it writes 400 "invalid project_id": Lightstack's projects are uuids, and an
// id bound as given would be a uuid cast error on PostgreSQL and a row under no project on SQLite —
// the urn and braced forms uuid.Parse takes included.
func (svc *Service) namedProject(c *gin.Context, named string) (string, bool) {
	parsed, err := uuid.Parse(named)
	if err != nil {
		common.SendError(c, common.NewBadRequestError("invalid project_id"))
		return "", false
	}
	project := parsed.String()
	var exists bool
	err = svc.pool.QueryRow(c.Request.Context(), "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1)", project).Scan(&exists)
	if err != nil && !errors.Is(err, database.ErrNoRows) {
		log.Error().Err(err).Str("operation", "resolve_owner").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to resolve the project"))
		return "", false
	}
	if !exists {
		common.SendError(c, common.NewBadRequestError("invalid project_id"))
		return "", false
	}
	return project, true
}
