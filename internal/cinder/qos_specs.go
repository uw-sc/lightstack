package cinder

import (
	"net/http"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// QoS specs belong to the deployment, not to a project: upstream's have no project at all
// (qos_specs_manage, every rule admin_api). Every caller that reaches these handlers is an
// administrator, so the list holds every spec and a lookup by id (ownerOrAdmin, bound true) reaches
// any; the project_id column only records who created it.

// ListQoSSpecs lists all QoS specifications
func (svc *Service) ListQoSSpecs(c *gin.Context) {
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT id, name, consumer, specs, created_at
		FROM qos_specs
		ORDER BY created_at DESC
	`)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_qos_specs").Msg("failed to query QoS specs")
		common.SendError(c, common.NewInternalServerError("failed to list QoS specs"))
		return
	}
	defer rows.Close()

	qosSpecs := []map[string]any{}
	for rows.Next() {
		var (
			id        string
			name      string
			consumer  string
			specs     map[string]string
			createdAt time.Time
		)

		err := rows.Scan(&id, &name, &consumer, &specs, &createdAt)
		if err != nil {
			log.Error().Err(err).Str("operation", "list_qos_specs_scan").Msg("failed to scan QoS spec row")
			common.SendError(c, common.NewInternalServerError("failed to list QoS specs"))
			return
		}

		qosSpec := map[string]any{
			"id":       id,
			"name":     name,
			"consumer": consumer,
			"specs":    specs,
		}
		qosSpecs = append(qosSpecs, qosSpec)
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"qos_specs": qosSpecs})
}

// CreateQoSSpec creates a new QoS specification
func (svc *Service) CreateQoSSpec(c *gin.Context) {
	var req struct {
		QosSpecs struct {
			Name     string            `json:"name" binding:"required"`
			Consumer string            `json:"consumer"`
			Specs    map[string]string `json:"specs"`
		} `json:"qos_specs" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	if req.QosSpecs.Consumer == "" {
		req.QosSpecs.Consumer = "back-end"
	}

	if req.QosSpecs.Specs == nil {
		req.QosSpecs.Specs = make(map[string]string)
	}

	qosID := uuid.New().String()
	projectID := c.GetString("project_id")
	now := time.Now()

	_, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO qos_specs (id, name, consumer, specs, project_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, qosID, req.QosSpecs.Name, req.QosSpecs.Consumer, req.QosSpecs.Specs, projectID, now, now)

	if err != nil {
		log.Error().Err(err).Str("operation", "create_qos_spec").Msg("failed to create QoS spec")
		common.SendError(c, common.NewInternalServerError("failed to create QoS spec"))
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"qos_specs": map[string]any{
			"id":       qosID,
			"name":     req.QosSpecs.Name,
			"consumer": req.QosSpecs.Consumer,
			"specs":    req.QosSpecs.Specs,
		},
	})
}

// GetQoSSpec retrieves a specific QoS specification
func (svc *Service) GetQoSSpec(c *gin.Context) {
	qosID := c.Param("id")
	var (
		name     string
		consumer string
		specs    map[string]string
	)
	if !svc.scanReachable(c, "SELECT name, consumer, specs FROM qos_specs WHERE id = $1 AND "+ownerOrAdmin,
		qosID, qosNotFound(qosID), &name, &consumer, &specs) {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"qos_specs": map[string]any{
			"id":       qosID,
			"name":     name,
			"consumer": consumer,
			"specs":    specs,
		},
	})
}

// UpdateQoSSpec updates a QoS specification
func (svc *Service) UpdateQoSSpec(c *gin.Context) {
	qosID := c.Param("id")

	var req struct {
		QosSpecs map[string]string `json:"qos_specs" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	var currentSpecs map[string]string
	if !svc.scanReachable(c, "SELECT specs FROM qos_specs WHERE id = $1 AND "+ownerOrAdmin,
		qosID, qosNotFound(qosID), &currentSpecs) {
		return
	}

	// Merge specs (update existing keys)
	if currentSpecs == nil {
		currentSpecs = make(map[string]string)
	}
	for k, v := range req.QosSpecs {
		currentSpecs[k] = v
	}

	// Update database
	_, err := svc.pool.Exec(c.Request.Context(), `
		UPDATE qos_specs
		SET specs = $1, updated_at = $2
		WHERE id = $3
	`, currentSpecs, time.Now(), qosID)

	if err != nil {
		log.Error().Err(err).Str("operation", "update_qos_spec").Str("qos_id", qosID).Msg("failed to update QoS spec")
		common.SendError(c, common.NewInternalServerError("failed to update QoS spec"))
		return
	}

	// Fetch updated QoS spec
	var (
		name     string
		consumer string
		specs    map[string]string
	)

	err = svc.pool.QueryRow(c.Request.Context(), `
		SELECT name, consumer, specs
		FROM qos_specs
		WHERE id = $1
	`, qosID).Scan(&name, &consumer, &specs)

	if err != nil {
		log.Error().Err(err).Str("operation", "update_qos_spec_fetch").Str("qos_id", qosID).Msg("failed to fetch updated QoS spec")
		common.SendError(c, common.NewInternalServerError("failed to fetch updated QoS spec"))
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"qos_specs": map[string]any{
			"id":       qosID,
			"name":     name,
			"consumer": consumer,
			"specs":    specs,
		},
	})
}

// DeleteQoSSpec deletes a QoS specification
func (svc *Service) DeleteQoSSpec(c *gin.Context) {
	qosID := c.Param("id")
	if !svc.ownRow(c, "qos_specs", qosID, qosNotFound(qosID)) {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(), "DELETE FROM qos_specs WHERE id = $1", qosID)

	if err != nil {
		log.Error().Err(err).Str("operation", "delete_qos_spec").Str("qos_id", qosID).Msg("failed to delete QoS spec")
		common.SendError(c, common.NewInternalServerError("failed to delete QoS spec"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, qosNotFound(qosID))
		return
	}

	c.Status(http.StatusAccepted)
}
