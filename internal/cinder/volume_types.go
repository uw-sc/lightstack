package cinder

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// volumeTypeRow is a volume type as stored. Description is NULL for a type created without one, and
// extra_specs is scanned any-valued so a non-string value passes through instead of failing the row
// (SPEC-031).
type volumeTypeRow struct {
	ID, Name    string
	Description sql.NullString
	IsPublic    bool
	ExtraSpecs  map[string]any
}

// volumeTypeColumns are the columns volumeTypeRow.fields scans, in order.
const volumeTypeColumns = "id, name, description, is_public, COALESCE(extra_specs, '{}'::jsonb)"

func (t *volumeTypeRow) fields() []any {
	return []any{&t.ID, &t.Name, &t.Description, &t.IsPublic, &t.ExtraSpecs}
}

// typeVisible is the predicate of the volume types a caller sees, given placeholders for whether it
// is an administrator and for its project: every type for an administrator, else the public ones and
// those its project was granted (db/api.py _volume_type_get_query).
func typeVisible(admin, project string) string {
	return "(" + admin + " OR is_public OR id IN (SELECT volume_type_id FROM volume_type_access WHERE project_id = " + project + "))"
}

// typeListFilter is the type list's predicate for the caller, with its arguments (api/v3/types.py
// _get_volume_types; db/api.py _process_volume_types_filters). A non-administrator gets the types it
// sees (typeVisible), whatever it asks. An administrator's is_public parameter is parsed as
// api_utils._parse_is_public: absent or true, the public types and those granted to its project;
// false, the private types; none, every type; any other value is refused.
func typeListFilter(c *gin.Context) (string, []any, *common.OpenStackError) {
	project := c.GetString("project_id")
	param, given := c.GetQuery("is_public")
	if !common.HasRole(c, common.RoleAdmin) || !given {
		return typeVisible("$1", "$2"), []any{false, project}, nil
	}
	if strings.EqualFold(param, "none") {
		return "TRUE", nil, nil
	}
	isPublic, ok := common.ParseQueryBool(param)
	switch {
	case !ok:
		return "", nil, common.NewBadRequestError("Invalid is_public filter [" + param + "]")
	case isPublic:
		return typeVisible("$1", "$2"), []any{false, project}, nil
	default:
		return "NOT is_public", nil, nil
	}
}

// lookupVolumeType reads the type typeID if the caller may see it, else answers upstream's
// VolumeTypeNotFound (exception.py:366-367). A non-UUID reference names nothing (SPEC-031).
func (svc *Service) lookupVolumeType(c *gin.Context, typeID string) (volumeTypeRow, bool) {
	notFound := volumeTypeNotFound(typeID)
	if !isID(typeID) {
		common.SendError(c, notFound)
		return volumeTypeRow{}, false
	}
	return svc.scanVolumeType(c, false, notFound, "id = $3", typeID)
}

// resolveVolumeType reads the type ref names by id or by name, upstream's
// VolumeType.get_by_name_or_id (volume/volume_types.py): a UUID-like ref is an id first and a name
// second, since a type may be named like one. Unless elevated, only a type the caller sees is found
// (typeVisible). A ref naming nothing answers VolumeTypeNotFound when UUID-like, else
// VolumeTypeNotFoundByName (exception.py:366-372). Upstream's default type is a row; Lightstack's is
// defaultTypeRow, which ref names by its name.
func (svc *Service) resolveVolumeType(c *gin.Context, ref string, elevated bool) (volumeTypeRow, bool) {
	if ref == defaultVolumeType {
		return defaultTypeRow(), true
	}
	if id, err := uuid.Parse(ref); err == nil {
		return svc.scanVolumeType(c, elevated, volumeTypeNotFound(ref), "(id = $3 OR name = $4) ORDER BY (name = $4)", id.String(), ref)
	}
	return svc.scanVolumeType(c, elevated, common.NewNotFoundError("Volume type with name "+ref), "name = $3", ref)
}

// scanVolumeType reads the first type match selects, its placeholders from $3 on bound to args, among
// those the caller sees, or every type when elevated. A type that is not found answers notFound; a
// failed lookup is logged and answers 500.
func (svc *Service) scanVolumeType(c *gin.Context, elevated bool, notFound *common.OpenStackError, match string, args ...any) (volumeTypeRow, bool) {
	var t volumeTypeRow
	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT "+volumeTypeColumns+" FROM volume_types WHERE "+typeVisible("$1", "$2")+" AND "+match+" LIMIT 1",
		append([]any{elevated || common.HasRole(c, common.RoleAdmin), c.GetString("project_id")}, args...)...,
	).Scan(t.fields()...)
	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, notFound)
		return t, false
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "get_volume_type").Str("type", notFound.Message).Msg("failed to query volume type")
		common.SendError(c, common.NewInternalServerError("failed to get volume type"))
		return t, false
	}
	if t.ExtraSpecs == nil {
		t.ExtraSpecs = map[string]any{}
	}
	return t, true
}

// defaultTypeRow is the default type Lightstack presents, upstream's __DEFAULT__: what a volume with
// no type reads back (serializeVolume) and GET /v3/types/default shows. No row holds it.
func defaultTypeRow() volumeTypeRow {
	return volumeTypeRow{
		ID: defaultVolumeType, Name: defaultVolumeType,
		Description: sql.NullString{String: "Default volume type", Valid: true}, IsPublic: true,
	}
}

// volumeTypeNotFound is upstream's VolumeTypeNotFound (exception.py:366-367).
func volumeTypeNotFound(typeID string) *common.OpenStackError {
	return common.NewNotFoundError("Volume type " + typeID)
}

// CreateVolumeType creates a new volume type
func (svc *Service) CreateVolumeType(c *gin.Context) {
	var req struct {
		VolumeType struct {
			Name        string  `json:"name" binding:"required"`
			Description *string `json:"description"`
			IsPublic    *bool   `json:"os-volume-type-access:is_public"`
		} `json:"volume_type" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	typeID := uuid.New().String()
	isPublic := true
	if req.VolumeType.IsPublic != nil {
		isPublic = *req.VolumeType.IsPublic
	}

	_, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO volume_types (id, name, description, is_public)
		VALUES ($1, $2, $3, $4)
	`, typeID, req.VolumeType.Name, req.VolumeType.Description, isPublic)

	if err != nil {
		log.Error().Err(err).Str("operation", "create_volume_type").Msg("failed to insert volume type")
		common.SendError(c, common.NewInternalServerError("failed to create volume type"))
		return
	}

	description := sql.NullString{}
	if req.VolumeType.Description != nil {
		description = sql.NullString{String: *req.VolumeType.Description, Valid: true}
	}
	c.JSON(http.StatusOK, gin.H{"volume_type": svc.typeView(c, volumeTypeRow{
		ID: typeID, Name: req.VolumeType.Name, Description: description, IsPublic: isPublic,
	}, true)})
}

// UpdateVolumeType updates a volume type
func (svc *Service) UpdateVolumeType(c *gin.Context) {
	typeID := c.Param("id")

	var req struct {
		VolumeType struct {
			Name        *string `json:"name"`
			Description *string `json:"description"`
			IsPublic    *bool   `json:"os-volume-type-access:is_public"`
		} `json:"volume_type" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	if _, ok := svc.lookupVolumeType(c, typeID); !ok {
		return
	}

	// Build update query
	u := &common.SQLUpdate{}

	if req.VolumeType.Name != nil {
		u.Set("name", *req.VolumeType.Name)
	}

	if req.VolumeType.Description != nil {
		u.Set("description", *req.VolumeType.Description)
	}

	if req.VolumeType.IsPublic != nil {
		u.Set("is_public", *req.VolumeType.IsPublic)
	}

	if u.Empty() {
		common.SendError(c, common.NewBadRequestError("no fields to update"))
		return
	}

	query := "UPDATE volume_types SET " + u.Assignments() + " WHERE id = " + u.Arg(typeID)

	if _, err := svc.pool.Exec(c.Request.Context(), query, u.Args()...); err != nil {
		log.Error().Err(err).Str("operation", "update_volume_type").Msg("failed to update volume type")
		common.SendError(c, common.NewInternalServerError("failed to update volume type"))
		return
	}

	t, ok := svc.lookupVolumeType(c, typeID)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"volume_type": svc.typeView(c, t, false)})
}

// DeleteVolumeType deletes a volume type
func (svc *Service) DeleteVolumeType(c *gin.Context) {
	typeID := c.Param("id")
	if _, ok := svc.lookupVolumeType(c, typeID); !ok {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM volume_types WHERE id = $1",
		typeID,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "delete_volume_type").Msg("failed to delete volume type")
		common.SendError(c, common.NewInternalServerError("failed to delete volume type"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, volumeTypeNotFound(typeID))
		return
	}

	c.Status(http.StatusAccepted)
}

// ListVolumeTypeExtraSpecs lists the extra specs of a type the caller sees, as far as it may read them.
func (svc *Service) ListVolumeTypeExtraSpecs(c *gin.Context) {
	t, ok := svc.lookupVolumeType(c, c.Param("id"))
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"extra_specs": svc.extraSpecsFor(c, t.ExtraSpecs)})
}

// CreateVolumeTypeExtraSpecs handles POST /v3/types/:id/extra_specs: the body's specs set on the type,
// its others kept (db.volume_type_extra_specs_update_or_create), answering the body's.
func (svc *Service) CreateVolumeTypeExtraSpecs(c *gin.Context) {
	var req struct {
		ExtraSpecs map[string]string `json:"extra_specs" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}
	t, ok := svc.lookupVolumeType(c, c.Param("id"))
	if !ok || !svc.changeExtraSpecs(c, t.ID, "create_extra_specs", func(specs map[string]any) error {
		for key, value := range req.ExtraSpecs {
			specs[key] = value
		}
		return nil
	}) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"extra_specs": req.ExtraSpecs})
}

// GetVolumeTypeExtraSpecKey handles GET /v3/types/:id/extra_specs/:key
func (svc *Service) GetVolumeTypeExtraSpecKey(c *gin.Context) {
	key := c.Param("key")
	t, ok := svc.lookupVolumeType(c, c.Param("id"))
	if !ok {
		return
	}
	// A key the caller may not read is a key it cannot find (read_sensitive).
	value, ok := svc.extraSpecsFor(c, t.ExtraSpecs)[key]
	if !ok {
		common.SendError(c, common.NewNotFoundError("extra spec key"))
		return
	}
	c.JSON(http.StatusOK, gin.H{key: value})
}

// UpdateVolumeTypeExtraSpecKey handles PUT /v3/types/:id/extra_specs/:key
func (svc *Service) UpdateVolumeTypeExtraSpecKey(c *gin.Context) {
	key := c.Param("key")

	var req map[string]string
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}
	value, ok := req[key]
	if !ok {
		common.SendError(c, common.NewBadRequestError("key not found in request body"))
		return
	}
	t, ok := svc.lookupVolumeType(c, c.Param("id"))
	if !ok || !svc.changeExtraSpecs(c, t.ID, "update_extra_spec_key", func(specs map[string]any) error {
		specs[key] = value
		return nil
	}) {
		return
	}
	c.JSON(http.StatusOK, gin.H{key: value})
}

// DeleteVolumeTypeExtraSpecKey handles DELETE /v3/types/:id/extra_specs/:key: the type looked up, then
// the route's rule, then the key.
func (svc *Service) DeleteVolumeTypeExtraSpecKey(c *gin.Context) {
	key := c.Param("key")
	t, ok := svc.lookupVolumeType(c, c.Param("id"))
	if !ok || !svc.authorize(c) || !svc.changeExtraSpecs(c, t.ID, "delete_extra_spec_key", func(specs map[string]any) error {
		if _, held := specs[key]; !held {
			return errExtraSpecKeyNotFound
		}
		delete(specs, key)
		return nil
	}) {
		return
	}
	c.Status(http.StatusAccepted) // upstream's 202 (types_extra_specs.py delete)
}

// errExtraSpecKeyNotFound: the type holds no extra spec under the key a request names.
var errExtraSpecKeyNotFound = errors.New("extra spec key not found")

// changeExtraSpecs applies change to type typeID's extra specs and stores them, the row locked from
// the read to the write, so a concurrent change of another key waits for this one instead of being
// overwritten by a stale copy — upstream upserts each key (db.volume_type_extra_specs_update_or_create).
// A change refused with errExtraSpecKeyNotFound, or a type deleted since its lookup, answers 404, a
// failure a logged 500 named by operation; each leaves the specs as they were.
func (svc *Service) changeExtraSpecs(c *gin.Context, typeID, operation string, change func(map[string]any) error) bool {
	ctx := c.Request.Context()
	err := database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		var specs map[string]any
		if err := tx.QueryRow(ctx,
			"SELECT COALESCE(extra_specs, '{}'::jsonb) FROM volume_types WHERE id = $1 FOR UPDATE", typeID,
		).Scan(&specs); err != nil {
			return err
		}
		if specs == nil {
			specs = map[string]any{}
		}
		if err := change(specs); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE volume_types SET extra_specs = $1 WHERE id = $2", specs, typeID)
		return err
	})
	if err != nil {
		sendExtraSpecsError(c, err, typeID, operation)
	}
	return err == nil
}

// sendExtraSpecsError answers a change of type typeID's extra specs that failed with err, as
// changeExtraSpecs describes.
func sendExtraSpecsError(c *gin.Context, err error, typeID, operation string) {
	switch {
	case errors.Is(err, errExtraSpecKeyNotFound):
		common.SendError(c, common.NewNotFoundError("extra spec key"))
	case errors.Is(err, database.ErrNoRows): // deleted since the lookup
		common.SendError(c, volumeTypeNotFound(typeID))
	default:
		log.Error().Err(err).Str("operation", operation).Str("type_id", typeID).Msg("failed to change extra specs")
		common.SendError(c, common.NewInternalServerError("failed to change extra specs"))
	}
}
