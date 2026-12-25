package nova

import (
	"fmt"
	"net/http"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// CreateFlavor handles POST /v2.1/flavors. The route has checked the body against upstream's schema
// (flavorCreateSchema): a name, ram and vcpus from 1, disk and ephemeral from 0, each at most
// 2147483647, an integer or a string of digits, and is_public a boolean or its string forms.
func (svc *Service) CreateFlavor(c *gin.Context) {
	var req struct {
		Flavor struct {
			Name      string `json:"name"`
			RAM       any    `json:"ram"`
			VCPUs     any    `json:"vcpus"`
			Disk      any    `json:"disk"`
			Ephemeral any    `json:"OS-FLV-EXT-DATA:ephemeral"`
			IsPublic  any    `json:"os-flavor-access:is_public"`
		} `json:"flavor"`
	}
	_ = c.ShouldBindJSON(&req)
	ram, _ := schemaInt(req.Flavor.RAM)
	vcpus, _ := schemaInt(req.Flavor.VCPUs)
	disk, _ := schemaInt(req.Flavor.Disk)
	ephemeral, _ := schemaInt(req.Flavor.Ephemeral)
	isPublic := true // public unless the request says otherwise
	if req.Flavor.IsPublic != nil {
		isPublic, _ = common.ParseQueryBool(fmt.Sprint(req.Flavor.IsPublic))
	}

	flavorID := uuid.New().String()
	ctx := c.Request.Context()

	_, err := svc.pool.Exec(ctx,
		`INSERT INTO flavors (id, name, vcpus, ram_mb, disk_gb, is_public)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		flavorID, req.Flavor.Name, vcpus, ram, disk, isPublic,
	)
	if err != nil {
		// Check for unique constraint violation (duplicate name)
		if database.IsUniqueViolation(err) {
			common.SendError(c, common.NewConflictError("Flavor with name '"+req.Flavor.Name+"' already exists"))
			return
		}
		log.Error().Err(err).Str("operation", "create_flavor").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to create flavor"))
		return
	}

	// Invalidate flavors list cache
	if svc.cache != nil {
		svc.cache.TryDeletePattern(ctx, "flavors:*")
	}

	c.JSON(http.StatusOK, gin.H{
		"flavor": gin.H{
			"id":                         flavorID,
			"name":                       req.Flavor.Name,
			"vcpus":                      vcpus,
			"ram":                        ram,
			"disk":                       disk,
			"OS-FLV-EXT-DATA:ephemeral":  ephemeral,
			"OS-FLV-DISABLED:disabled":   false,
			"os-flavor-access:is_public": isPublic,
			"rxtx_factor":                1.0,
			"swap":                       "",
		},
	})
}

// DeleteFlavor handles DELETE /v2.1/flavors/:id
func (svc *Service) DeleteFlavor(c *gin.Context) {
	flavorID := c.Param("id")
	ctx := c.Request.Context()

	result, err := svc.pool.Exec(ctx,
		"DELETE FROM flavors WHERE id = $1",
		flavorID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_flavor").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to delete flavor"))
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		common.SendError(c, common.NewNotFoundError("flavor"))
		return
	}

	// Invalidate cache
	if svc.cache != nil {
		svc.cache.TryDelete(ctx, "flavor:"+flavorID)
		svc.cache.TryDeletePattern(ctx, "flavors:*")
	}

	c.Status(http.StatusNoContent)
}

// GetFlavorExtraSpecs handles GET /v2.1/flavors/:id/os-extra_specs
func (svc *Service) GetFlavorExtraSpecs(c *gin.Context) {
	flavorID := c.Param("id")

	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT key, value FROM flavor_extra_specs WHERE flavor_id = $1",
		flavorID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "get_flavor_extra_specs").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to get extra specs"))
		return
	}
	defer rows.Close()

	extraSpecs := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			log.Warn().Err(err).Msg("failed to scan flavor extra spec row")
			continue
		}
		extraSpecs[key] = value
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to get flavor extra specs"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"extra_specs": extraSpecs})
}

// CreateFlavorExtraSpecs handles POST /v2.1/flavors/:id/os-extra_specs
func (svc *Service) CreateFlavorExtraSpecs(c *gin.Context) {
	flavorID := c.Param("id")

	// The route has checked the body against upstream's schema (extraSpecsCreateSchema): extra specs
	// of string or number values, which are stored as strings, as upstream stores them.
	var req struct {
		ExtraSpecs map[string]any `json:"extra_specs"`
	}
	_ = c.ShouldBindJSON(&req)
	specs := extraSpecStrings(req.ExtraSpecs)
	for key, value := range specs {
		_, err := svc.pool.Exec(c.Request.Context(),
			`INSERT INTO flavor_extra_specs (flavor_id, key, value)
			 VALUES ($1, $2, $3)
			 ON CONFLICT (flavor_id, key) DO UPDATE SET value = $3`,
			flavorID, key, value,
		)
		if err != nil {
			log.Error().Err(err).Str("operation", "create_flavor_extra_specs").Msg("database error")
			common.SendError(c, common.NewInternalServerError("failed to create extra spec"))
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{"extra_specs": specs})
}

// extraSpecStrings are extra specs as stored and answered: each value a string, a number as the
// client wrote it.
func extraSpecStrings(specs map[string]any) map[string]string {
	out := make(map[string]string, len(specs))
	for key, value := range specs {
		out[key] = fmt.Sprint(value)
	}
	return out
}

// GetFlavorExtraSpecKey handles GET /v2.1/flavors/:id/os-extra_specs/:key
func (svc *Service) GetFlavorExtraSpecKey(c *gin.Context) {
	flavorID := c.Param("id")
	key := c.Param("key")

	var value string
	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT value FROM flavor_extra_specs WHERE flavor_id = $1 AND key = $2",
		flavorID, key,
	).Scan(&value)

	if err != nil {
		common.SendError(c, common.NewNotFoundError("extra spec key"))
		return
	}

	c.JSON(http.StatusOK, gin.H{key: value})
}

// UpdateFlavorExtraSpecKey handles PUT /v2.1/flavors/:id/os-extra_specs/:key
func (svc *Service) UpdateFlavorExtraSpecKey(c *gin.Context) {
	flavorID := c.Param("id")
	key := c.Param("key")

	// The route has checked the body against upstream's schema (extraSpecUpdateSchema): one extra
	// spec, a string or a number.
	var req map[string]any
	_ = c.ShouldBindJSON(&req)
	value, ok := extraSpecStrings(req)[key]
	if !ok {
		common.SendError(c, common.NewBadRequestError("Key in URL must match key in request body"))
		return
	}

	_, err := svc.pool.Exec(c.Request.Context(),
		`INSERT INTO flavor_extra_specs (flavor_id, key, value)
		 VALUES ($1, $2, $3)
		 ON CONFLICT (flavor_id, key) DO UPDATE SET value = $3`,
		flavorID, key, value,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "update_flavor_extra_spec_key").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to update extra spec"))
		return
	}

	c.JSON(http.StatusOK, gin.H{key: value})
}

// DeleteFlavorExtraSpecKey handles DELETE /v2.1/flavors/:id/os-extra_specs/:key
func (svc *Service) DeleteFlavorExtraSpecKey(c *gin.Context) {
	flavorID := c.Param("id")
	key := c.Param("key")

	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM flavor_extra_specs WHERE flavor_id = $1 AND key = $2",
		flavorID, key,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "delete_flavor_extra_spec_key").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to delete extra spec"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, common.NewNotFoundError("extra spec key"))
		return
	}

	c.Status(http.StatusNoContent)
}

// FlavorAction handles POST /v2.1/flavors/:id/action
//
// The route has answered a body naming no action, several or an unknown one 400, as upstream's
// dispatcher does. The action's value is checked against its schema next, then its rule, on the
// caller's project, before the flavor is touched (flavor_access.py).
func (svc *Service) FlavorAction(c *gin.Context) {
	action, value, ok := checkedAction(c, flavorActionSchemas)
	if !ok || !svc.authorize(c, common.CallerTarget(c)) {
		return
	}
	access, _ := value.(map[string]any)
	tenantID, _ := access["tenant"].(string)
	if action == "addTenantAccess" {
		svc.addTenantAccess(c, c.Param("id"), tenantID)
	} else {
		svc.removeTenantAccess(c, c.Param("id"), tenantID)
	}
}

// addTenantAccess answers addTenantAccess: tenantID may use flavorID.
func (svc *Service) addTenantAccess(c *gin.Context, flavorID, tenantID string) {
	_, err := svc.pool.Exec(c.Request.Context(),
		`INSERT INTO flavor_access (flavor_id, project_id)
		 VALUES ($1, $2)
		 ON CONFLICT (flavor_id, project_id) DO NOTHING`,
		flavorID, tenantID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "add_tenant_access").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to add tenant access"))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"flavor_access": gin.H{
			"flavor_id": flavorID,
			"tenant_id": tenantID,
		},
	})
}

// removeTenantAccess answers removeTenantAccess: tenantID may no longer use flavorID.
func (svc *Service) removeTenantAccess(c *gin.Context, flavorID, tenantID string) {
	_, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM flavor_access WHERE flavor_id = $1 AND project_id = $2",
		flavorID, tenantID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "remove_tenant_access").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to remove tenant access"))
		return
	}
	c.Status(http.StatusOK)
}

// GetFlavorAccess handles GET /v2.1/flavors/:id/os-flavor-access
func (svc *Service) GetFlavorAccess(c *gin.Context) {
	flavorID := c.Param("id")

	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT flavor_id, project_id FROM flavor_access WHERE flavor_id = $1",
		flavorID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "get_flavor_access").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to get flavor access"))
		return
	}
	defer rows.Close()

	flavorAccess := []gin.H{}
	for rows.Next() {
		var fID, pID string
		if err := rows.Scan(&fID, &pID); err != nil {
			log.Warn().Err(err).Msg("failed to scan flavor access row")
			continue
		}
		flavorAccess = append(flavorAccess, gin.H{
			"flavor_id": fID,
			"tenant_id": pID,
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to get flavor access"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"flavor_access": flavorAccess})
}
