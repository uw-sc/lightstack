package nova

import (
	"errors"
	"net/http"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// ListServerGroups handles GET /v2.1/os-server-groups: the caller's project's groups, or every
// project's for an administrator asking with all_projects, as upstream's; a non-administrator's
// all_projects is ignored. A deleted project's groups are found this way (SPEC-035 FR-027).
func (svc *Service) ListServerGroups(c *gin.Context) {
	projectID := c.GetString("project_id")
	all := common.QueryFlag(c, "all_projects") && common.HasRole(c, common.RoleAdmin)
	// An unscoped token names no project, so it owns no server group. Bound as ""
	// the empty project would fail the uuid cast and answer 500.
	if projectID == "" && !all {
		c.JSON(http.StatusOK, gin.H{"server_groups": []gin.H{}})
		return
	}

	f := &common.SQLFilter{}
	if !all {
		f.Eq("project_id", projectID)
	}
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT "+serverGroupColumns+" FROM server_groups"+f.Where(), f.Args()...)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_server_groups").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to list server groups"))
		return
	}
	defer rows.Close()

	serverGroups := []gin.H{}
	for rows.Next() {
		// A row that does not scan ends the listing with a 500: the driver closes the rows on a
		// scan error, so skipping it would answer a silently truncated list.
		group, err := scanServerGroup(rows)
		if err != nil {
			log.Error().Err(err).Str("operation", "list_server_groups").Msg("database error")
			common.SendError(c, common.NewInternalServerError("failed to list server groups"))
			return
		}
		serverGroups = append(serverGroups, serverGroupResponse(group))
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to list server groups"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"server_groups": serverGroups})
}

// validServerGroupPolicies — the vocabulary upstream accepts for either the
// legacy `policies` array or the 2.64+ `policy` string.
var validServerGroupPolicies = map[string]bool{
	"affinity":           true,
	"anti-affinity":      true,
	"soft-affinity":      true,
	"soft-anti-affinity": true,
}

// serverGroupPolicyFrom resolves the policy from either request shape:
// pre-2.63 clients send `policies: ["anti-affinity"]`, 2.64+ clients (OSC 7
// among them, whenever the negotiated microversion is ≥2.64 — and the server
// advertises 2.90) send `policy: "anti-affinity"`. Returns ok=false when
// both or neither is present, which upstream answers with 400.
func serverGroupPolicyFrom(policies []string, policy string) (string, bool) {
	if policy != "" && len(policies) > 0 {
		return "", false
	}
	if policy != "" {
		if !validServerGroupPolicies[policy] {
			return "", false
		}
		return policy, true
	}
	if len(policies) == 1 {
		if !validServerGroupPolicies[policies[0]] {
			return "", false
		}
		return policies[0], true
	}
	// An empty policies array or more than one entry: upstream's array form
	// takes exactly one policy.
	return "", false
}

// serverGroupRow keeps the mostly-string response fields named at call sites.
type serverGroupRow struct {
	ID, Name, ProjectID string
	Policies, Members   []string
	Rules               map[string]int
}

// serverGroupResponse renders one server group for the API. It carries both
// the legacy policies array and the 2.64+ policy string, so clients of any
// microversion read the field they negotiated for.
func serverGroupResponse(group serverGroupRow) gin.H {
	if group.Rules == nil {
		group.Rules = map[string]int{}
	}
	policy := ""
	if len(group.Policies) > 0 {
		policy = group.Policies[0]
	}
	return gin.H{
		"id":         group.ID,
		"name":       group.Name,
		"policies":   group.Policies,
		"policy":     policy,
		"members":    group.Members,
		"metadata":   gin.H{},
		"rules":      group.Rules,
		"project_id": group.ProjectID,
	}
}

// CreateServerGroup handles POST /v2.1/os-server-groups
func (svc *Service) CreateServerGroup(c *gin.Context) {
	projectID := c.GetString("project_id")

	// The route has checked the body against upstream's schema (serverGroupCreateSchema): a name of 1
	// to 255 characters, a policy or a one-entry policies list, and rules of a max_server_per_host from
	// 1, an integer or a string of digits.
	var req struct {
		ServerGroup struct {
			Name     string         `json:"name"`
			Policies []string       `json:"policies"`
			Policy   string         `json:"policy"`
			Rules    map[string]any `json:"rules"`
		} `json:"server_group"`
	}
	_ = c.ShouldBindJSON(&req)

	policy, ok := serverGroupPolicyFrom(req.ServerGroup.Policies, req.ServerGroup.Policy)
	if !ok {
		common.SendError(c, common.NewBadRequestError(
			"server group needs exactly one policy (policy string or policies array)"))
		return
	}
	rules := map[string]int{}
	for key, value := range req.ServerGroup.Rules {
		if policy != "anti-affinity" {
			common.SendError(c, common.NewBadRequestError("Only anti-affinity policy supports rules."))
			return
		}
		rules[key], _ = schemaInt(value)
	}

	// An unscoped token has no project to create the group in.
	if projectID == "" {
		common.SendError(c, common.NewForbiddenError(
			"a server group belongs to a project; use a project-scoped token"))
		return
	}

	groupID := uuid.New().String()
	now := time.Now()

	_, err := svc.pool.Exec(c.Request.Context(),
		`INSERT INTO server_groups (id, name, policies, members, project_id, rules, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		groupID, req.ServerGroup.Name, []string{policy}, []string{}, projectID, rules, now, now,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "create_server_group").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to create server group"))
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"server_group": serverGroupResponse(serverGroupRow{ID: groupID, Name: req.ServerGroup.Name, Policies: []string{policy}, Members: []string{}, ProjectID: projectID, Rules: rules}),
	})
}

// GetServerGroup handles GET /v2.1/os-server-groups/:id: the caller's own group, or any project's
// for an administrator, a deleted project's included (SPEC-035 FR-027), so a client can look up the
// group it is about to delete.
func (svc *Service) GetServerGroup(c *gin.Context) {
	group, ok := svc.serverGroupTarget(c, "get_server_group")
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"server_group": serverGroupResponse(group)})
}

// DeleteServerGroup handles DELETE /v2.1/os-server-groups/:id: the caller's own group, or any
// project's for an administrator, a deleted project's included (SPEC-035 FR-027).
func (svc *Service) DeleteServerGroup(c *gin.Context) {
	group, ok := svc.serverGroupTarget(c, "delete_server_group")
	if !ok {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(), "DELETE FROM server_groups WHERE id = $1", group.ID)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_server_group").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to delete server group"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, common.NewNotFoundError("server group"))
		return
	}

	c.Status(http.StatusNoContent)
}

// serverGroupTarget looks up the group the route's :id names — the caller's own, or any project's for
// an administrator — and checks the route's rule on its project, as upstream looks it up first
// (instance_group.py:46): an invisible group is 404 before any refusal. op names the operation in the
// log.
func (svc *Service) serverGroupTarget(c *gin.Context, op string) (serverGroupRow, bool) {
	groupID, ok := serverGroupID(c)
	if !ok {
		return serverGroupRow{}, false
	}
	group, err := scanServerGroup(svc.pool.QueryRow(c.Request.Context(),
		"SELECT "+serverGroupColumns+" FROM server_groups WHERE id = $1 AND "+common.OwnerOrAdmin("project_id", "$2", "$3"),
		groupID, c.GetString("project_id"), common.HasRole(c, common.RoleAdmin)))
	switch {
	case errors.Is(err, database.ErrNoRows):
		common.SendError(c, common.NewNotFoundError("server group"))
	case err != nil:
		log.Error().Err(err).Str("operation", op).Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to look up server group"))
	default:
		return group, svc.authorize(c, projectTarget(group.ProjectID))
	}
	return serverGroupRow{}, false
}

// serverGroupID is the route's :id as the canonical form of the uuid it spells, which is what is bound
// (PostgreSQL's uuid input refuses the urn form google/uuid accepts). An id that is no uuid names no
// group, 404; so does any id for an unscoped token, which owns no server group (see ListServerGroups).
func serverGroupID(c *gin.Context) (string, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil || c.GetString("project_id") == "" {
		common.SendError(c, common.NewNotFoundError("server group"))
		return "", false
	}
	return id.String(), true
}

// serverGroupColumns are the server_groups columns scanServerGroup reads, in its order.
const serverGroupColumns = "id, name, policies, members, project_id, rules"

// scanServerGroup reads one server_groups row (serverGroupColumns).
func scanServerGroup(row database.Row) (serverGroupRow, error) {
	var g serverGroupRow
	err := row.Scan(&g.ID, &g.Name, &g.Policies, &g.Members, &g.ProjectID, &g.Rules)
	return g, err
}
