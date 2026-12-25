package glance

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// ListMetadefNamespaces handles GET /v2/metadefs/namespaces: get_metadef_namespaces (checked
// before), then the namespaces the caller passes get_metadef_namespace on, as upstream filters them,
// each with its resource-type associations (metadef_namespaces.py:87-114).
func (svc *Service) ListMetadefNamespaces(c *gin.Context) {
	namespaces, err := svc.readableNamespaces(c)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_metadef_namespaces").Msg("failed to list metadef namespaces")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}
	c.JSON(http.StatusOK, gin.H{"namespaces": namespaces})
}

// readableNamespaces renders every namespace the caller passes get_metadef_namespace on, as show
// does (namespaceDetail). The rule admits no namespace its repository hides (namespaceVisible), so it
// is the whole filter.
func (svc *Service) readableNamespaces(c *gin.Context) ([]map[string]any, error) {
	readable, err := svc.readableNamespaceRows(c)
	if err != nil {
		return nil, err
	}
	assocs, err := svc.resourceTypes(c.Request.Context(), "")
	if err != nil {
		return nil, err
	}
	namespaces := make([]map[string]any, 0, len(readable))
	for _, ns := range readable {
		namespaces = append(namespaces, ns.detail(assocs[ns.namespace]))
	}
	return namespaces, nil
}

// readableNamespaceRows reads the namespaces the caller passes get_metadef_namespace on, by name.
func (svc *Service) readableNamespaceRows(c *gin.Context) ([]metadefNamespace, error) {
	rows, err := svc.pool.Query(c.Request.Context(), `SELECT `+namespaceColumns+` FROM metadef_namespaces ORDER BY namespace ASC`)
	if err != nil {
		return nil, fmt.Errorf("query metadef namespaces: %w", err)
	}
	defer rows.Close()
	var readable []metadefNamespace
	for rows.Next() {
		ns, err := scanNamespace(rows)
		if err != nil {
			return nil, fmt.Errorf("scan a metadef namespace: %w", err)
		}
		if svc.routes.Enforcer().Allowed(c, ruleGetNamespace, ns.target()) {
			readable = append(readable, ns)
		}
	}
	return readable, rows.Err()
}

// metadefNamespace is a metadef namespace's row.
type metadefNamespace struct {
	namespace, visibility           string
	displayName, description, owner *string
	protected                       bool
	createdAt, updatedAt            time.Time
}

// namespaceColumns are the columns scanNamespace reads, in its order.
const namespaceColumns = `namespace, display_name, description, visibility, protected, owner, created_at, updated_at`

// scanNamespace reads one row of namespaceColumns.
func scanNamespace(row interface{ Scan(dest ...any) error }) (metadefNamespace, error) {
	var ns metadefNamespace
	err := row.Scan(&ns.namespace, &ns.displayName, &ns.description, &ns.visibility, &ns.protected,
		&ns.owner, &ns.createdAt, &ns.updatedAt)
	return ns, err
}

// target is the namespace as its rules bind to it.
func (ns metadefNamespace) target() common.Target {
	return namespaceTarget(ns.owner, ns.visibility)
}

// render is the namespace as list and show answer it, the fields it has.
func (ns metadefNamespace) render() map[string]any {
	out := map[string]any{
		"namespace":  ns.namespace,
		"visibility": ns.visibility,
		"protected":  ns.protected,
		"created_at": ns.createdAt.Format(time.RFC3339),
		"updated_at": ns.updatedAt.Format(time.RFC3339),
	}
	for key, v := range map[string]*string{"display_name": ns.displayName, "description": ns.description, "owner": ns.owner} {
		if v != nil {
			out[key] = *v
		}
	}
	return out
}

// namespaceBody is the fields of a namespace create's or update's body Lightstack stores, checked as
// upstream's schema checks them before the controller (metadef_namespaces.py:612-631, get_schema,
// _get_base_properties): namespace a string, the one mandatory attribute (an update's renames the
// namespace); visibility public or private; owner a string of at most 255 characters. visibility and
// owner are "" when absent; ownerSent tells an absent owner from an empty one.
type namespaceBody struct {
	namespace, displayName, description, visibility, owner string
	ownerSent, protected                                   bool
}

// namespaceSchemaError is upstream's refusal of a body its namespace schema fails: InvalidObject's
// text with the first line of jsonschema's message (exception.py InvalidObject, schema.py validate).
func namespaceSchemaError(message string) *common.OpenStackError {
	return common.NewBadRequestError("Provided object does not match schema 'namespace': " + message)
}

// parseNamespaceName reads req's namespace, or the 400 it answers. An empty name, which upstream's
// schema takes, is refused: no namespace route could address it.
func parseNamespaceName(req map[string]any) (string, *common.OpenStackError) {
	raw, sent := req["namespace"]
	name, isString := raw.(string)
	switch {
	case !sent:
		return "", namespaceSchemaError("'namespace' is a required property")
	case !isString:
		value, _ := json.Marshal(raw)
		return "", namespaceSchemaError(common.NotOfType(value, "string"))
	case name == "":
		return "", common.NewBadRequestError("namespace is required")
	}
	return name, nil
}

// parseNamespaceBody reads req's stored fields, or the 400 its namespace, visibility or owner
// answers.
func parseNamespaceBody(req map[string]any) (namespaceBody, *common.OpenStackError) {
	name, perr := parseNamespaceName(req)
	if perr != nil {
		return namespaceBody{}, perr
	}
	if v, sent := req["visibility"]; sent && v != "public" && v != "private" {
		return namespaceBody{}, common.NewInvalidValueError("visibility", fmt.Sprintf("%v", v), "public or private")
	}
	raw, ownerSent := req["owner"]
	owner, isString := raw.(string)
	if ownerSent && (!isString || utf8.RuneCountInString(owner) > 255) {
		return namespaceBody{}, common.NewInvalidValueError("owner", fmt.Sprintf("%v", raw), "a string of at most 255 characters")
	}
	b := namespaceBody{namespace: name, owner: owner, ownerSent: ownerSent}
	b.visibility, _ = req["visibility"].(string)
	b.displayName, _ = req["display_name"].(string)
	b.description, _ = req["description"].(string)
	b.protected, _ = req["protected"].(bool)
	return b, nil
}

// bindNamespaceBody binds a namespace create's or update's body and checks it (parseNamespaceBody).
// ok is false once the answer is written.
func bindNamespaceBody(c *gin.Context) (map[string]any, namespaceBody, bool) {
	var req map[string]any
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return nil, namespaceBody{}, false
	}
	b, perr := parseNamespaceBody(req)
	if perr != nil {
		common.SendError(c, perr)
		return nil, namespaceBody{}, false
	}
	return req, b, true
}

// CreateMetadefNamespace handles POST /v2/metadefs/namespaces: the body, as upstream's deserializer
// checks it, then add_metadef_namespace on the caller's project (metadef_namespaces.py:142-144). A
// namespace created without an owner is the caller's project's (:156-160); without a visibility it
// is public, Lightstack's default.
func (svc *Service) CreateMetadefNamespace(c *gin.Context) {
	req, b, ok := bindNamespaceBody(c)
	if !ok || !svc.authorize(c, common.CallerTarget(c)) {
		return
	}
	svc.createNamespace(c, b, req["resource_type_associations"])
}

// createNamespace stores an authorized namespace, its owner and visibility defaulted, and its
// resource-type associations, and answers it.
func (svc *Service) createNamespace(c *gin.Context, b namespaceBody, assocs any) {
	namespace := b.namespace
	if !b.ownerSent {
		b.owner = c.GetString("project_id")
	}
	b.visibility = cmp.Or(b.visibility, "public")
	now := time.Now()
	if _, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO metadef_namespaces (namespace, display_name, description, visibility, protected, owner, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, namespace, b.displayName, b.description, b.visibility, b.protected, b.owner, now, now); err != nil {
		common.SendError(c, common.NewConflictError("Namespace already exists"))
		return
	}
	svc.addResourceTypes(c.Request.Context(), namespace, assocs)
	c.JSON(http.StatusCreated, b.render(now))
}

// addResourceTypes stores the resource-type associations a create names: each a name and an
// optional prefix.
func (svc *Service) addResourceTypes(ctx context.Context, namespace string, assocs any) {
	list, _ := assocs.([]any)
	for _, assoc := range list {
		m, _ := assoc.(map[string]any)
		name, _ := m["name"].(string)
		var prefix *string
		if p, ok := m["prefix"].(string); ok {
			prefix = &p
		}
		if _, err := svc.pool.Exec(ctx, `
			INSERT INTO metadef_resource_types (namespace, name, prefix, created_at)
			VALUES ($1, $2, $3, $4)
		`, namespace, name, prefix, time.Now()); err != nil {
			log.Warn().Err(err).Str("namespace", namespace).Str("resource_type", name).Msg("failed to insert metadef resource-type association")
		}
	}
}

// render is a namespace as a create or an update answers it, written at now: the fields it has.
func (b namespaceBody) render(now time.Time) map[string]any {
	out := map[string]any{
		"namespace":  b.namespace,
		"visibility": b.visibility,
		"protected":  b.protected,
		"created_at": now.Format(time.RFC3339),
		"updated_at": now.Format(time.RFC3339),
	}
	for key, v := range map[string]string{"display_name": b.displayName, "description": b.description, "owner": b.owner} {
		if v != "" {
			out[key] = v
		}
	}
	return out
}

// namespaceNotFound is upstream's 404 for a namespace update and delete cannot find
// (metadef_namespaces.py:346-350, :393-397).
func namespaceNotFound(namespace string) *common.OpenStackError {
	return common.NewItemNotFoundError(fmt.Sprintf("Namespace %s not found", namespace))
}

// metadefNamespaceNotFound is upstream's MetadefNamespaceNotFound, which show lets through for a
// namespace that does not exist (exception.py:407-409).
func metadefNamespaceNotFound(namespace string) *common.OpenStackError {
	return common.NewItemNotFoundError(fmt.Sprintf("Metadata definition namespace=%s was not found.", namespace))
}

// namespaceVisible is upstream's metadef repository visibility (metadef_api/namespace.py's
// _is_namespace_visible): the administrator sees every namespace, anyone an ownerless or public one,
// a project its own.
func namespaceVisible(c *gin.Context, owner *string, visibility string) bool {
	if common.HasRole(c, common.RoleAdmin) || owner == nil || visibility == "public" {
		return true
	}
	caller := common.CallerProjectID(c.GetString("project_id"))
	return caller != "" && caller == common.CallerProjectID(*owner)
}

// authorizeNamespace looks namespace up as upstream's repository does — one that does not exist
// answers missing, one the caller cannot see invisible — then checks the route's rule on its owner
// and visibility (get_metadef_namespace's target; the writes' 404 when the caller fails it). ok is
// false once the answer is written.
func (svc *Service) authorizeNamespace(c *gin.Context, namespace string, missing, invisible *common.OpenStackError) (metadefNamespace, bool) {
	ns, err := scanNamespace(svc.pool.QueryRow(c.Request.Context(),
		`SELECT `+namespaceColumns+` FROM metadef_namespaces WHERE namespace = $1`, namespace))
	switch {
	case errors.Is(err, database.ErrNoRows):
		common.SendError(c, missing)
	case err != nil:
		log.Error().Err(err).Str("namespace", namespace).Msg("failed to look up metadef namespace")
		common.SendError(c, common.NewInternalServerError("operation failed"))
	case !namespaceVisible(c, ns.owner, ns.visibility):
		common.SendError(c, invisible)
	default:
		return ns, svc.authorize(c, ns.target())
	}
	return ns, false
}

// GetMetadefNamespace handles GET /v2/metadefs/namespaces/:namespace: the lookup, then
// get_metadef_namespace. Show answers a namespace that does not exist with upstream's
// MetadefNamespaceNotFound, and one the caller cannot see as a refused get_metadef_namespace, the
// bare 404 (metadef_namespaces.py:261-278).
func (svc *Service) GetMetadefNamespace(c *gin.Context) {
	name := c.Param("namespace")
	ns, ok := svc.authorizeNamespace(c, name, metadefNamespaceNotFound(name), common.NewItemNotFoundError(resourceNotFound))
	if !ok {
		return
	}
	assocs, err := svc.resourceTypes(c.Request.Context(), name)
	if err != nil {
		log.Error().Err(err).Str("namespace", name).Msg("failed to read metadef resource-type associations")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}
	c.JSON(http.StatusOK, ns.detail(assocs[name]))
}

// detail is a namespace as show and list answer it: the fields it has and its resource-type
// associations, assocs, if any.
func (ns metadefNamespace) detail(assocs []map[string]any) map[string]any {
	result := ns.render()
	if len(assocs) > 0 {
		result["resource_type_associations"] = assocs
	}
	return result
}

// resourceTypes reads resource-type associations, each rendered with the fields it has, by
// namespace: every namespace's, or namespace's alone when it is not "".
func (svc *Service) resourceTypes(ctx context.Context, namespace string) (map[string][]map[string]any, error) {
	rows, err := svc.pool.Query(ctx, `SELECT namespace, name, prefix FROM metadef_resource_types
		WHERE $1 = '' OR namespace = $1 ORDER BY namespace, name`, namespace)
	if err != nil {
		return nil, fmt.Errorf("query metadef resource types: %w", err)
	}
	defer rows.Close()
	assocs := map[string][]map[string]any{}
	for rows.Next() {
		var ns, name string
		var prefix *string
		if err := rows.Scan(&ns, &name, &prefix); err != nil {
			return nil, fmt.Errorf("scan a metadef resource type: %w", err)
		}
		rt := map[string]any{"name": name}
		if prefix != nil {
			rt["prefix"] = *prefix
		}
		assocs[ns] = append(assocs[ns], rt)
	}
	return assocs, rows.Err()
}

// UpdateMetadefNamespace handles PUT /v2/metadefs/namespaces/:namespace: the body, the lookup, then
// modify_metadef_namespace. The body's namespace is the new name; upstream's optional fields fall
// back to their create defaults: a visibility to private, an owner to the caller's project
// (metadef_namespaces.py:342-371).
func (svc *Service) UpdateMetadefNamespace(c *gin.Context) {
	namespace := c.Param("namespace")
	_, b, ok := bindNamespaceBody(c)
	if !ok {
		return
	}
	if _, ok := svc.authorizeNamespace(c, namespace, namespaceNotFound(namespace), namespaceNotFound(namespace)); !ok {
		return
	}
	svc.updateNamespace(c, namespace, b)
}

// updateNamespace writes an authorized update of namespace, its visibility and owner defaulted,
// renamed to the body's namespace, and answers it. A name another namespace has is upstream's 409
// (metadef_api/namespace.py update).
func (svc *Service) updateNamespace(c *gin.Context, namespace string, b namespaceBody) {
	b.visibility = cmp.Or(b.visibility, "private")
	b.owner = cmp.Or(b.owner, c.GetString("project_id"))
	now := time.Now()
	updated, err := svc.storeNamespaceUpdate(c.Request.Context(), namespace, b, now)
	switch {
	case database.IsUniqueViolation(err):
		common.SendError(c, common.NewConflictError("Invalid update. It would result in a duplicate"+
			" metadata definition namespace with the same name of "+b.namespace))
	case err != nil:
		log.Error().Err(err).Str("operation", "update_metadef_namespace").Msg("failed to update metadef namespace")
		common.SendError(c, common.NewInternalServerError("operation failed"))
	case !updated:
		common.SendError(c, namespaceNotFound(namespace))
	default:
		result := b.render(now)
		delete(result, "created_at")
		c.JSON(http.StatusOK, result)
	}
}

// storeNamespaceUpdate writes b over namespace, in one transaction with the rename when b names
// another namespace; updated is false when namespace is gone.
func (svc *Service) storeNamespaceUpdate(ctx context.Context, namespace string, b namespaceBody, now time.Time) (updated bool, err error) {
	err = database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		if b.namespace != namespace {
			if err := renameNamespace(ctx, tx, namespace, b.namespace); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `
			UPDATE metadef_namespaces
			SET display_name = $1, description = $2, visibility = $3, protected = $4, owner = $5, updated_at = $6
			WHERE namespace = $7
		`, b.displayName, b.description, b.visibility, b.protected, b.owner, now, b.namespace)
		updated = err == nil && tag.RowsAffected() > 0
		return err
	})
	return updated, err
}

// renameNamespace gives namespace from the name to, its resource-type associations along. The name
// is the key, and the associations' foreign key does not follow an update of it, so the row is
// copied under the new name, the associations moved to it, and the old row deleted; a name another
// namespace has fails the copy, a unique violation.
func renameNamespace(ctx context.Context, tx database.Tx, from, to string) error {
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO metadef_namespaces (namespace, display_name, description, visibility, protected, owner, created_at, updated_at)
		  SELECT $2, display_name, description, visibility, protected, owner, created_at, updated_at
		  FROM metadef_namespaces WHERE namespace = $1`, []any{from, to}},
		{`UPDATE metadef_resource_types SET namespace = $2 WHERE namespace = $1`, []any{from, to}},
		{`DELETE FROM metadef_namespaces WHERE namespace = $1`, []any{from}},
	} {
		if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			return fmt.Errorf("rename metadef namespace %s to %s: %w", from, to, err)
		}
	}
	return nil
}

// DeleteMetadefNamespace handles DELETE /v2/metadefs/namespaces/:namespace: the lookup, then
// delete_metadef_namespace, then a protected namespace is refused (metadef_namespaces.py:389-410,
// domain/__init__.py:542-545).
func (svc *Service) DeleteMetadefNamespace(c *gin.Context) {
	namespace := c.Param("namespace")
	ns, ok := svc.authorizeNamespace(c, namespace, namespaceNotFound(namespace), namespaceNotFound(namespace))
	if !ok {
		return
	}
	if ns.protected {
		common.SendError(c, common.NewForbiddenError(fmt.Sprintf(
			"Metadata definition namespace %s is protected and cannot be deleted.", namespace)))
		return
	}
	result, err := svc.pool.Exec(c.Request.Context(), "DELETE FROM metadef_namespaces WHERE namespace = $1", namespace)
	switch {
	case err != nil:
		log.Error().Err(err).Str("operation", "delete_metadef_namespace").Msg("failed to delete metadef namespace")
		common.SendError(c, common.NewInternalServerError("operation failed"))
	case result.RowsAffected() == 0:
		common.SendError(c, namespaceNotFound(namespace))
	default:
		c.Status(http.StatusNoContent)
	}
}

// ListMetadefResourceTypes handles GET /v2/metadefs/resource_types
func (svc *Service) ListMetadefResourceTypes(c *gin.Context) {
	// Return predefined resource types
	resourceTypes := []map[string]any{
		{
			"name":       "OS::Glance::Image",
			"created_at": time.Now().Format(time.RFC3339),
			"updated_at": time.Now().Format(time.RFC3339),
		},
		{
			"name":       "OS::Cinder::Volume",
			"created_at": time.Now().Format(time.RFC3339),
			"updated_at": time.Now().Format(time.RFC3339),
		},
		{
			"name":       "OS::Nova::Flavor",
			"created_at": time.Now().Format(time.RFC3339),
			"updated_at": time.Now().Format(time.RFC3339),
		},
		{
			"name":       "OS::Nova::Instance",
			"created_at": time.Now().Format(time.RFC3339),
			"updated_at": time.Now().Format(time.RFC3339),
		},
	}

	c.JSON(http.StatusOK, gin.H{"resource_types": resourceTypes})
}

// --- Metadefs schema documents (GET /v2/schemas/metadefs/*) ---
//
// Upstream Glance serves these static JSON schemas; Horizon's Angular "Create Image"
// modal loads /v2/schemas/metadefs/namespace before it renders. Without the route it
// 404s, the modal's response handler reads `.data` off undefined (TypeError), and the
// create fails with "Unable to retrieve namespace / project / create image". These are
// fixed documents, so they need no database and no auth-specific state. Each plural
// path answers the collection schema wrapping its singular document, as upstream's
// glance/api/v2/schemas.py does.

// GetMetadefNamespaceSchema handles GET /v2/schemas/metadefs/namespace.
func (svc *Service) GetMetadefNamespaceSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefNamespaceSchema())
}

// GetMetadefNamespacesSchema handles GET /v2/schemas/metadefs/namespaces.
func (svc *Service) GetMetadefNamespacesSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefCollectionSchema("namespaces", metadefNamespaceSchema()))
}

// GetMetadefResourceTypeSchema handles GET /v2/schemas/metadefs/resource_type.
func (svc *Service) GetMetadefResourceTypeSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefResourceTypeSchema())
}

// GetMetadefResourceTypesSchema handles GET /v2/schemas/metadefs/resource_types.
func (svc *Service) GetMetadefResourceTypesSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefCollectionSchema("resource_type_associations", metadefResourceTypeSchema()))
}

// GetMetadefObjectSchema handles GET /v2/schemas/metadefs/object.
func (svc *Service) GetMetadefObjectSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefObjectSchema())
}

// GetMetadefObjectsSchema handles GET /v2/schemas/metadefs/objects.
func (svc *Service) GetMetadefObjectsSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefCollectionSchema("objects", metadefObjectSchema()))
}

// GetMetadefPropertySchema handles GET /v2/schemas/metadefs/property.
func (svc *Service) GetMetadefPropertySchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefPropertySchema())
}

// GetMetadefPropertiesSchema handles GET /v2/schemas/metadefs/properties. Upstream
// keys a namespace's properties by name (DictCollectionSchema), so the collection is
// an object of property schemas rather than an array.
func (svc *Service) GetMetadefPropertiesSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefCollectionEnvelope("properties",
		gin.H{"type": "object", "additionalProperties": metadefPropertySchema()}))
}

// GetMetadefTagSchema handles GET /v2/schemas/metadefs/tag.
func (svc *Service) GetMetadefTagSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefTagSchema())
}

// GetMetadefTagsSchema handles GET /v2/schemas/metadefs/tags.
func (svc *Service) GetMetadefTagsSchema(c *gin.Context) {
	c.JSON(http.StatusOK, metadefCollectionSchema("tags", metadefTagSchema()))
}

// metadefCollectionSchema wraps an item schema as upstream's CollectionSchema.raw()
// (glance/schema.py) does: the items as an array under the collection's name.
func metadefCollectionSchema(name string, item gin.H) gin.H {
	return metadefCollectionEnvelope(name, gin.H{"type": "array", "items": item})
}

// metadefCollectionEnvelope is the document both upstream collection kinds share: the
// members under the collection's name, plus the paging fields and their links.
func metadefCollectionEnvelope(name string, members gin.H) gin.H {
	return gin.H{
		"name": name,
		"properties": gin.H{
			name:     members,
			"first":  gin.H{"type": "string"},
			"next":   gin.H{"type": "string"},
			"schema": gin.H{"type": "string"},
		},
		"links": []gin.H{
			{"rel": "first", "href": "{first}"},
			{"rel": "next", "href": "{next}"},
			{"rel": "describedby", "href": "{schema}"},
		},
	}
}

func metadefNamespaceSchema() gin.H {
	return gin.H{
		"name":                 "namespace",
		"additionalProperties": false,
		"properties": gin.H{
			"namespace":                  gin.H{"type": "string", "description": "The unique namespace text."},
			"display_name":               gin.H{"type": "string", "description": "The user friendly name for the namespace."},
			"description":                gin.H{"type": "string", "description": "Provides a user friendly description of the namespace."},
			"visibility":                 gin.H{"type": "string", "enum": []string{"public", "private"}, "description": "Scope of namespace accessibility."},
			"protected":                  gin.H{"type": "boolean", "description": "If true, namespace will not be deletable."},
			"owner":                      gin.H{"type": "string", "description": "Owner of the namespace."},
			"created_at":                 gin.H{"type": "string", "format": "date-time"},
			"updated_at":                 gin.H{"type": "string", "format": "date-time"},
			"self":                       gin.H{"type": "string"},
			"schema":                     gin.H{"type": "string"},
			"resource_type_associations": gin.H{"type": "array"},
			"properties":                 gin.H{"type": "object"},
			"objects":                    gin.H{"type": "array"},
			"tags":                       gin.H{"type": "array"},
		},
	}
}

func metadefResourceTypeSchema() gin.H {
	return gin.H{
		"name": "resource_type_association",
		"properties": gin.H{
			"name":              gin.H{"type": "string"},
			"prefix":            gin.H{"type": "string"},
			"properties_target": gin.H{"type": "string"},
			"created_at":        gin.H{"type": "string", "format": "date-time"},
			"updated_at":        gin.H{"type": "string", "format": "date-time"},
		},
	}
}

func metadefObjectSchema() gin.H {
	return gin.H{
		"name": "object",
		"properties": gin.H{
			"name":        gin.H{"type": "string"},
			"description": gin.H{"type": "string"},
			"required":    gin.H{"type": "array"},
			"properties":  gin.H{"type": "object"},
			"schema":      gin.H{"type": "string"},
			"self":        gin.H{"type": "string"},
			"created_at":  gin.H{"type": "string", "format": "date-time"},
			"updated_at":  gin.H{"type": "string", "format": "date-time"},
		},
	}
}

func metadefPropertySchema() gin.H {
	return gin.H{
		"name": "property",
		"properties": gin.H{
			"name":        gin.H{"type": "string"},
			"title":       gin.H{"type": "string"},
			"type":        gin.H{"type": "string"},
			"description": gin.H{"type": "string"},
			"default":     gin.H{"type": "string"},
			"enum":        gin.H{"type": "array"},
		},
	}
}

func metadefTagSchema() gin.H {
	return gin.H{
		"name": "tag",
		"properties": gin.H{
			"name":       gin.H{"type": "string"},
			"created_at": gin.H{"type": "string", "format": "date-time"},
			"updated_at": gin.H{"type": "string", "format": "date-time"},
		},
	}
}
