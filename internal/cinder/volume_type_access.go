package cinder

import (
	"net/http"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// VolumeTypeAction handles POST /v3/types/:id/action: addProjectAccess or removeProjectAccess, the
// route's two actions (common.Router.POSTActions refused any other body).
func (svc *Service) VolumeTypeAction(c *gin.Context) {
	typeID := c.Param("id")

	// The access rules are checked before the type is looked up (contract *Volume type actions*).
	if !svc.authorize(c) {
		return
	}

	var req map[string]any
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}
	action := common.SoleKey(req)
	access, ok := req[action].(map[string]any)
	if !ok {
		common.SendError(c, common.NewBadRequestError(action+" must be an object"))
		return
	}
	projectID, ok := access["project"].(string)
	if !ok {
		common.SendError(c, common.NewBadRequestError(action+".project must be a string"))
		return
	}
	if action == "addProjectAccess" {
		svc.addVolumeTypeAccess(c, typeID, projectID)
		return
	}
	svc.removeVolumeTypeAccess(c, typeID, projectID)
}

// addVolumeTypeAccess grants projectID the private type typeID.
func (svc *Service) addVolumeTypeAccess(c *gin.Context, typeID, projectID string) {
	t, ok := svc.lookupVolumeType(c, typeID)
	if !ok {
		return
	}
	if t.IsPublic {
		common.SendError(c, common.NewConflictError("cannot add access to public volume type"))
		return
	}

	if _, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO volume_type_access (volume_type_id, project_id, created_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (volume_type_id, project_id) DO NOTHING
	`, typeID, projectID, time.Now()); err != nil {
		log.Error().Err(err).Str("operation", "add_volume_type_access").Msg("failed to add project access")
		common.SendError(c, common.NewInternalServerError("failed to add project access"))
		return
	}
	c.Status(http.StatusAccepted)
}

// removeVolumeTypeAccess withdraws projectID's access to typeID.
func (svc *Service) removeVolumeTypeAccess(c *gin.Context, typeID, projectID string) {
	if _, ok := svc.lookupVolumeType(c, typeID); !ok {
		return
	}
	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM volume_type_access WHERE volume_type_id = $1 AND project_id = $2",
		typeID, projectID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "remove_volume_type_access").Msg("failed to remove project access")
		common.SendError(c, common.NewInternalServerError("failed to remove project access"))
		return
	}
	if result.RowsAffected() == 0 {
		common.SendError(c, common.NewNotFoundError("project access"))
		return
	}
	c.Status(http.StatusAccepted)
}

// ListVolumeTypeAccess handles GET /v3/types/:id/os-volume-type-access
func (svc *Service) ListVolumeTypeAccess(c *gin.Context) {
	typeID := c.Param("id")

	t, ok := svc.lookupVolumeType(c, typeID)
	if !ok {
		return
	}
	if t.IsPublic {
		// Public types don't have access control
		c.JSON(http.StatusOK, gin.H{"volume_type_access": []any{}})
		return
	}

	// Get access list
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT volume_type_id, project_id
		FROM volume_type_access
		WHERE volume_type_id = $1
	`, typeID)

	if err != nil {
		log.Error().Err(err).Str("operation", "list_volume_type_access").Msg("failed to query access list")
		common.SendError(c, common.NewInternalServerError("failed to list volume type access"))
		return
	}
	defer rows.Close()

	access := []map[string]any{}
	for rows.Next() {
		var volumeTypeID, projectID uuid.UUID
		if err := rows.Scan(&volumeTypeID, &projectID); err != nil {
			log.Warn().Err(err).Str("operation", "ListVolumeTypeAccess").Msg("failed to scan row")
		} else {
			access = append(access, map[string]any{
				"volume_type_id": volumeTypeID.String(),
				"project_id":     projectID.String(),
			})
		}
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"volume_type_access": access})
}
