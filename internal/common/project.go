package common

import (
	"context"
	"errors"

	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// CallerProjectKey holds the project of the authenticated CALLER, as distinct from "project_id",
// which handlers may rebind to the project being acted upon. The auth middleware sets it; the
// logging middleware and the policy check (policy.go) read it.
const CallerProjectKey = "caller_project_id"

// CallerDomainKey holds the domain of the caller's project, which the token validation's liveness
// check produces and the auth middleware sets (SPEC-039 R3). The policy check (policy.go, callerOf)
// reads it for Identity's domain-bound rules; an unscoped token leaves it empty.
const CallerDomainKey = "caller_domain_id"

// ResolveProjectRef resolves a project reference to the id of an existing project.
// It is the single shared implementation for every service that accepts a project in
// a URL path — Nova's and Cinder's `os-quota-sets/{id}`, Neutron's `quotas/{id}` —
// so they cannot disagree about what a valid target is.
//
// Upstream specifies these path segments as project UUIDs; Lightstack additionally accepts a
// project name, a pre-existing Cinder extension. The contract suite's `quota-sets/default`
// never reaches this lookup: QuotaTargetProject resolves `default` to the caller first.
//
// The project must exist. A syntactically valid UUID is not enough: upstream
// validates the target against Keystone and errors when it is unknown, explicitly so
// that quota rows are never stored against a project that does not exist. Returns
// a not-found error for an unknown reference AND for a malformed one, so callers answer 404
// rather than
//
//   - serving default quotas for a phantom project (a well-formed but unknown UUID
//     finds no rows, and the handler would fall back to its code defaults), or
//   - handing a non-UUID straight to a `uuid` column, which Postgres rejects with
//     "invalid input syntax for type uuid" — surfacing as a 500.
//
// Callers pass c.Request.Context() and their own service's pool; this takes a plain
// context so the helper stays testable without a gin request.
// A database failure is an internal error (500), never "not found": answering 404 during an
// outage would tell the client the project does not exist. It is logged at Error; the
// no-rows case is silent, since that one is an ordinary answer.
func ResolveProjectRef(ctx context.Context, pool database.DB, ref string) (string, *OpenStackError) {
	query := "SELECT id FROM projects WHERE name = $1"
	// Ids are stored canonical, and on SQLite they are compared as text, so a dash-free or
	// upper-case id — the form rgw_compat_tenant_ids puts in token payloads, which a client
	// sends back as the target — must be canonicalised here, not handed to the query as the
	// client wrote it. uuid.Parse accepts exactly the forms uuid.Validate did.
	if id, err := uuid.Parse(ref); err == nil {
		query = "SELECT id FROM projects WHERE id = $1"
		ref = id.String()
	}

	var resolved string
	if err := pool.QueryRow(ctx, query, ref).Scan(&resolved); err != nil {
		if errors.Is(err, database.ErrNoRows) {
			return "", NewNotFoundError("project")
		}
		log.Error().Err(err).Str("ref", ref).Msg("failed to resolve project reference")
		return "", NewInternalServerError("failed to resolve project")
	}
	return resolved, nil
}

// QuotaTargetProject resolves which project a quota request acts on — reads and writes
// alike — from the `:id` path parameter the quota routes of all three services use:
// Nova's `os-quota-sets/:id`, Cinder's `os-quota-sets/:id`, Neutron's `quotas/:id`. A write
// that resolved its target any other way would let `default` name one project on GET
// and another on PUT.
//
// This helper refuses no one: who may name which project is decided before it is called, so a
// refusal says nothing about whether the project exists (SPEC-020 FR-002a, Constitution Art. V).
// Nova's and Cinder's quota routes check their rule before the handler on the path's project
// (PathProjectTarget); Neutron's handler checks get_quota itself (neutron's quotaTarget). The
// caller's own project (IsOwnQuotaTarget) resolves without a lookup; any other reference — a
// UUID or a project name — is looked up, a not-found error when no such project exists
// (SC-007a) and an internal error when the lookup itself fails.
//
// An **unscoped** token gets a not-found error. Keystone issues those (a token request
// with no project carries no project and no roles), and its empty project id would reach
// a `uuid`-typed column — "invalid input syntax for type uuid", surfacing as a 500 on what
// is really a malformed request.
func QuotaTargetProject(c *gin.Context, pool database.DB) (string, *OpenStackError) {
	requested := c.Param("id")
	caller := c.GetString("project_id")
	switch {
	case caller == "":
		return "", NewNotFoundError("project")
	case IsOwnQuotaTarget(c):
		return caller, nil
	}
	return ResolveProjectRef(c.Request.Context(), pool, requested)
}

// IsOwnQuotaTarget reports whether a quota request's `:id` names the caller's own project: absent,
// `default` — Lightstack's own alias for the caller's project (upstream has none), which is why
// this is named for quotas rather than presented as a general path-parameter test — or the
// caller's id, dashed or dash-free (the form keystone.rgw_compat_tenant_ids puts in token
// payloads).
func IsOwnQuotaTarget(c *gin.Context) bool {
	requested := c.Param("id")
	return requested == "" || requested == "default" || SameProjectID(requested, c.GetString("project_id"))
}

// TargetProjectAllowGone is QuotaTargetProject for a request about what a project leaves behind
// when it is deleted — its usage, its quotas. An administrator naming a project by UUID is taken at
// the id, without the lookup, so a deleted project's records stay reachable, as upstream's usage and
// quota APIs never look the project up (SPEC-035 FR-027). Names and every other caller resolve as
// QuotaTargetProject does.
func TargetProjectAllowGone(c *gin.Context, pool database.DB) (string, *OpenStackError) {
	if HasRole(c, RoleAdmin) {
		if id, err := uuid.Parse(c.Param("id")); err == nil {
			return id.String(), nil
		}
	}
	return QuotaTargetProject(c, pool)
}

// SameProjectID reports whether a and b name the same project. They are compared as UUIDs,
// so the dashed and dash-free forms of one id match; anything that is not a UUID must be
// equal as given.
func SameProjectID(a, b string) bool {
	ua, errA := uuid.Parse(a)
	ub, errB := uuid.Parse(b)
	if errA != nil || errB != nil {
		return a == b
	}
	return ua == ub
}

// OwnerOrAdmin renders "(column = project OR admin)": the condition under which a request reaches a
// resource it addresses by id — its own project's, or any project's for an administrator, upstream's
// admin_or_owner. project is the placeholder of the caller's project and admin the placeholder bound
// to HasRole(c, RoleAdmin); binding the role rather than leaving the clause out keeps the statement's
// placeholders the same for both. A deleted project's resources stay reachable this way (SPEC-035
// FR-027): no token can be scoped to a project that is gone.
func OwnerOrAdmin(column, project, admin string) string {
	return "(" + column + " = " + project + " OR " + admin + ")"
}
