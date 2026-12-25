package cinder

import (
	"net/http"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// groupRow is a volume group as its views render it.
type groupRow struct {
	ID                   string
	Name, Description    *string
	Status, GroupType    string
	CreatedAt, UpdatedAt time.Time
}

// groupColumns are the columns groupRow.fields scans, in order.
const groupColumns = "id, name, description, status, group_type, created_at, updated_at"

func (g *groupRow) fields() []any {
	return []any{&g.ID, &g.Name, &g.Description, &g.Status, &g.GroupType, &g.CreatedAt, &g.UpdatedAt}
}

// view is the group's body.
func (g groupRow) view() gin.H {
	return gin.H{
		"id":          g.ID,
		"name":        g.Name,
		"description": g.Description,
		"status":      g.Status,
		"group_type":  g.GroupType,
		"created_at":  apiTime(g.CreatedAt),
		"updated_at":  apiTime(g.UpdatedAt),
	}
}

// ListGroups lists all volume groups. Serves both `groups` and `groups/detail` —
// Lightstack's group objects already carry every field it models, so the detailed view has
// nothing extra to add. See the route registration in volumes.go for why
// `groups/detail` needs its own entry.
func (svc *Service) ListGroups(c *gin.Context) {
	f := &common.SQLFilter{}
	listScope(c, f, "project_id")
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT "+groupColumns+" FROM volume_groups"+f.Where()+" ORDER BY created_at DESC", f.Args()...)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_groups").Msg("failed to query volume groups")
		common.SendError(c, common.NewInternalServerError("failed to list groups"))
		return
	}
	defer rows.Close()

	groups := []gin.H{}
	for rows.Next() {
		var g groupRow
		if err := rows.Scan(g.fields()...); err != nil {
			log.Error().Err(err).Str("operation", "scan_group").Msg("failed to scan group row")
			common.SendError(c, common.NewInternalServerError("failed to read group data"))
			return
		}
		groups = append(groups, g.view())
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"groups": groups})
}

// CreateGroup creates a new volume group
func (svc *Service) CreateGroup(c *gin.Context) {
	projectID := c.GetString("project_id")

	var req struct {
		Group struct {
			Name        *string `json:"name"`
			Description *string `json:"description"`
			GroupType   string  `json:"group_type" binding:"required"`
		} `json:"group" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	now := time.Now()
	g := groupRow{
		ID: uuid.New().String(), Name: req.Group.Name, Description: req.Group.Description,
		Status: "available", GroupType: req.Group.GroupType, CreatedAt: now, UpdatedAt: now,
	}
	_, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO volume_groups (id, project_id, name, description, status, group_type, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, g.ID, projectID, g.Name, g.Description, g.Status, g.GroupType, now, now)

	if err != nil {
		log.Error().Err(err).Str("operation", "create_group").Msg("failed to insert volume group")
		common.SendError(c, common.NewInternalServerError("failed to create group"))
		return
	}

	c.JSON(http.StatusAccepted, gin.H{"group": g.view()})
}

// lookupGroup reads the group id the caller reaches: its own project's, or any project's for an
// administrator, a deleted project's included (SPEC-035 FR-027); otherwise it answers 404.
func (svc *Service) lookupGroup(c *gin.Context, id string) (groupRow, bool) {
	var g groupRow
	ok := svc.scanReachable(c, "SELECT "+groupColumns+" FROM volume_groups WHERE id = $1 AND "+ownerOrAdmin,
		id, groupNotFound(id), g.fields()...)
	return g, ok
}

// GetGroup retrieves a group the caller reaches, so a client can look up the group it is about to
// delete.
func (svc *Service) GetGroup(c *gin.Context) {
	g, ok := svc.lookupGroup(c, c.Param("id"))
	if !ok || !svc.authorize(c) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"group": g.view()})
}

// UpdateGroup updates a group the caller reaches, answering it as stored.
func (svc *Service) UpdateGroup(c *gin.Context) {
	groupID := c.Param("id")

	var req struct {
		Group struct {
			Name        *string `json:"name"`
			Description *string `json:"description"`
		} `json:"group" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	if !svc.ownRow(c, "volume_groups", groupID, groupNotFound(groupID)) || !svc.authorize(c, ruleGroupGet) {
		return
	}

	var g groupRow
	err := svc.pool.QueryRow(c.Request.Context(), `
		UPDATE volume_groups
		SET name = COALESCE($1, name),
		    description = COALESCE($2, description),
		    updated_at = $3
		WHERE id = $4
		RETURNING `+groupColumns,
		req.Group.Name, req.Group.Description, time.Now(), groupID,
	).Scan(g.fields()...)
	if err != nil {
		log.Error().Err(err).Str("operation", "update_group").Msg("failed to update volume group")
		common.SendError(c, common.NewInternalServerError("failed to update group"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"group": g.view()})
}

// DeleteGroup deletes a group the caller reaches. The group is looked up before group:get and
// group:delete are checked, so another project's answers 404.
func (svc *Service) DeleteGroup(c *gin.Context) {
	groupID := c.Param("id")
	if !svc.ownRow(c, "volume_groups", groupID, groupNotFound(groupID)) || !svc.authorize(c, ruleGroupGet) {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(), "DELETE FROM volume_groups WHERE id = $1", groupID)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_group").Msg("failed to delete volume group")
		common.SendError(c, common.NewInternalServerError("failed to delete group"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, groupNotFound(groupID))
		return
	}

	c.Status(http.StatusAccepted)
}
