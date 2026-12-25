package nova

import (
	"encoding/json"
	"regexp"
	"slices"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
)

// Action body schemas (SPEC-039). Upstream validates an action's value against its schema
// (@validation.schema, for the negotiated microversion) once its dispatcher has read the action's key
// and before the handler looks anything up or checks a rule, so a malformed value is 400 for every
// caller, whether or not the resource is theirs. ServerAction, FlavorAction, AggregateAction and
// ServerMigrationAction do the same with checkActionBody (schema.go has the checker).

// Microversions at which an action's schema changes.
var (
	microversionEvacuateNoSharedStorage = microversion{Major: 2, Minor: 14}
	microversionLiveMigrateAuto         = microversion{Major: 2, Minor: 25}
	microversionEvacuateForce           = microversion{Major: 2, Minor: 29}
	microversionLiveMigrateForce        = microversion{Major: 2, Minor: 30}
	microversionDescription             = microversion{Major: 2, Minor: 19}
	microversionRebuildKeyName          = microversion{Major: 2, Minor: 54}
	microversionUserData                = microversion{Major: 2, Minor: 57}
	microversionTrustedCerts            = microversion{Major: 2, Minor: 63}
	microversionForceRemoved            = microversion{Major: 2, Minor: 68}
	microversionLockReason              = microversion{Major: 2, Minor: 73}
	microversionUnshelveAZ              = microversion{Major: 2, Minor: 77}
	microversionHostname                = microversion{Major: 2, Minor: 90}
)

// actionSchema is an action value's schema at a microversion; false where upstream's schema allows
// any value there.
type actionSchema func(v microversion) (propertySchema, bool)

// objectAction is the action schema of an object schema at each microversion.
func objectAction(schema func(v microversion) (objectSchema, bool)) actionSchema {
	return func(v microversion) (propertySchema, bool) {
		s, checked := schema(v)
		return objectProp("", s), checked
	}
}

// versionedProp is a property a schema has from microversion since (zero: from the first) until
// before until (zero: to the last).
type versionedProp struct {
	since, until microversion
	prop         propertySchema
}

// propsAt are the properties of props a schema has at v, in order.
func propsAt(v microversion, props []versionedProp) []propertySchema {
	var at []propertySchema
	for _, p := range props {
		if v.AtLeast(p.since) && (p.until == microversion{} || !v.AtLeast(p.until)) {
			at = append(at, p.prop)
		}
	}
	return at
}

// diskConfig is parameter_types.disk_config.
var diskConfig = enumProp("OS-DCF:diskConfig", "AUTO", "MANUAL")

// hostProp is migrate_server.py's host, parameter_types.fqdn as a string or null.
var hostProp = propertySchema{name: "host", types: []string{"string", "null"}, pattern: fqdnPattern, minLength: 1, maxLength: 255}

// personalityProp is parameter_types.personality.
var personalityProp = arrayProp("personality", propertySchema{object: &objectSchema{
	properties: []propertySchema{stringProp("path"), stringProp("contents")}}})

// userDataProp is servers.py's user_data: a string or null of at most 65535 characters (its base64
// format is not checked).
var userDataProp = propertySchema{name: "user_data", types: []string{"string", "null"}, maxLength: 65535}

// securityGroupSchema is security_groups.py's add_security_group and remove_security_group.
var securityGroupSchema = objectSchema{
	properties: []propertySchema{{name: "name", types: stringType, minLength: 1}},
	required:   []string{"name"},
}

// serverActionSchemas are the schemas of the server actions Lightstack serves, by key; absent where
// upstream's schema allows any value (`{'<key>': {}}`: suspend, resume, pause, unpause, shelve,
// shelveOffload, confirmResize, revertResize, restore, forceDelete, os-start, os-stop, unlock,
// os-getRDPConsole).
var serverActionSchemas = map[string]actionSchema{
	// schemas/servers.py
	"reboot": fixedSchema(objectSchema{
		properties: []propertySchema{enumProp("type", "HARD", "Hard", "hard", "SOFT", "Soft", "soft")},
		required:   []string{"type"},
	}),
	"resize": fixedSchema(objectSchema{
		properties: []propertySchema{{name: "flavorRef", types: []string{"string", "integer"}, minLength: 1}, diskConfig},
		required:   []string{"flavorRef"},
	}),
	"rebuild": objectAction(rebuildSchema),
	"createImage": fixedSchema(objectSchema{
		properties: []propertySchema{nameProp("name"), metadataProp("metadata", false)},
		required:   []string{"name"},
	}),
	// schemas/admin_password.py
	"changePassword": fixedSchema(objectSchema{
		properties: []propertySchema{stringProp("adminPass")},
		required:   []string{"adminPass"},
	}),
	// schemas/create_backup.py
	"createBackup": fixedSchema(objectSchema{
		properties: []propertySchema{nameProp("name"), stringProp("backup_type"), integerProp("rotation", 0),
			metadataProp("metadata", false)},
		required: []string{"name", "backup_type", "rotation"},
	}),
	// schemas/admin_actions.py
	"os-resetState": fixedSchema(objectSchema{
		properties: []propertySchema{enumProp("state", "active", "error")},
		required:   []string{"state"},
	}),
	// schemas/security_groups.py
	"addSecurityGroup":    fixedSchema(securityGroupSchema),
	"removeSecurityGroup": fixedSchema(securityGroupSchema),
	// schemas/evacuate.py, schemas/migrate_server.py
	"evacuate":       objectAction(evacuateSchema),
	"migrate":        objectAction(migrateSchema),
	"os-migrateLive": objectAction(migrateLiveSchema),
	// schemas/rescue.py
	"rescue": fixedSchema(objectSchema{
		nullable:   true,
		properties: []propertySchema{stringProp("adminPass"), stringProp("rescue_image_ref")},
	}),
	// schemas/shelve.py, schemas/lock_server.py
	"unshelve": sinceSchema(microversionUnshelveAZ, objectSchema{
		nullable:   true,
		properties: []propertySchema{nameProp("availability_zone")},
		required:   []string{"availability_zone"},
	}),
	"lock": sinceSchema(microversionLockReason, objectSchema{
		nullable:   true,
		properties: []propertySchema{nameProp("locked_reason")},
	}),
	// schemas/console_output.py
	"os-getConsoleOutput": fixedSchema(objectSchema{
		properties: []propertySchema{{name: "length", types: []string{"integer", "string", "null"},
			pattern: regexp.MustCompile(`^-?[0-9]+$`), minimum: boundOf(-1)}},
	}),
	// schemas/remote_consoles.py
	"os-getVNCConsole":    consoleTypeSchema("novnc", "xvpvnc"),
	"os-getSPICEConsole":  consoleTypeSchema("spice-html5"),
	"os-getSerialConsole": consoleTypeSchema("serial"),
}

// consoleTypeSchema is a legacy console action's schema: a type of types.
func consoleTypeSchema(types ...string) actionSchema {
	return fixedSchema(objectSchema{properties: []propertySchema{enumProp("type", types...)}, required: []string{"type"}})
}

// fixedSchema is an object schema the same at every microversion.
func fixedSchema(s objectSchema) actionSchema {
	return objectAction(func(microversion) (objectSchema, bool) { return s, true })
}

// sinceSchema is an object schema from microversion since, any value below.
func sinceSchema(since microversion, s objectSchema) actionSchema {
	return objectAction(func(v microversion) (objectSchema, bool) { return s, v.AtLeast(since) })
}

// rebuildProps are servers.py's rebuild properties and the microversions that add and remove them:
// rebuild, _v219, _v254, _v257, _v263 and _v290 (_v294 lies above the highest microversion Lightstack
// serves).
var rebuildProps = []versionedProp{
	{prop: nameProp("name")},
	{prop: stringProp("imageRef")},
	{prop: stringProp("adminPass")},
	{prop: metadataProp("metadata", false)},
	{prop: booleanProp("preserve_ephemeral")},
	{prop: diskConfig},
	{prop: stringProp("accessIPv4")},
	{prop: stringProp("accessIPv6")},
	{until: microversionUserData, prop: personalityProp},
	{since: microversionDescription, prop: descriptionProp("description", 255)},
	{since: microversionRebuildKeyName, prop: nameOrNoneProp("key_name")},
	{since: microversionUserData, prop: userDataProp},
	{since: microversionTrustedCerts, prop: trustedCertsProp("trusted_image_certificates")},
	{since: microversionHostname, prop: hostnameProp("hostname")},
}

// rebuildSchema is servers.py's rebuild at v.
func rebuildSchema(v microversion) (objectSchema, bool) {
	return objectSchema{properties: propsAt(v, rebuildProps), required: []string{"imageRef"}}, true
}

// evacuateSchema is evacuate.py's evacuate (onSharedStorage required), _v214 (dropped), _v229
// (force) and _v268 (force dropped).
func evacuateSchema(v microversion) (objectSchema, bool) {
	s := objectSchema{properties: propsAt(v, []versionedProp{
		{prop: fqdnProp("host")},
		{until: microversionEvacuateNoSharedStorage, prop: booleanProp("onSharedStorage")},
		{prop: stringProp("adminPass")},
		{since: microversionEvacuateForce, until: microversionForceRemoved, prop: booleanProp("force")},
	})}
	if !v.AtLeast(microversionEvacuateNoSharedStorage) {
		s.required = []string{"onSharedStorage"}
	}
	return s, true
}

// migrateSchema is migrate_server.py's migrate, from 2.56; any value below.
func migrateSchema(v microversion) (objectSchema, bool) {
	return objectSchema{nullable: true, properties: []propertySchema{hostProp}},
		v.AtLeast(microversionMigrateHost)
}

// migrateLiveSchema is migrate_server.py's migrate_live, _v2_25 (block_migration may be "auto",
// disk_over_commit gone), _v2_30 (force) and _v2_68 (force gone).
func migrateLiveSchema(v microversion) (objectSchema, bool) {
	if !v.AtLeast(microversionLiveMigrateAuto) {
		return objectSchema{
			properties: []propertySchema{booleanProp("block_migration"), booleanProp("disk_over_commit"), hostProp},
			required:   []string{"block_migration", "disk_over_commit", "host"},
		}, true
	}
	blockMigration := booleanProp("block_migration")
	blockMigration.enum = append(slices.Clone(booleanValues), "auto")
	return objectSchema{properties: propsAt(v, []versionedProp{
		{prop: blockMigration},
		{prop: hostProp},
		{since: microversionLiveMigrateForce, until: microversionForceRemoved, prop: booleanProp("force")},
	}), required: []string{"block_migration", "host"}}, true
}

// flavorActionSchemas are flavor_access.py's add_tenant_access and remove_tenant_access.
var flavorActionSchemas = map[string]actionSchema{
	"addTenantAccess":    fixedSchema(tenantAccessSchema),
	"removeTenantAccess": fixedSchema(tenantAccessSchema),
}

// tenantAccessSchema is a flavor access action's value: the tenant, 1 to 255 characters.
var tenantAccessSchema = objectSchema{
	properties: []propertySchema{{name: "tenant", types: stringType, minLength: 1, maxLength: 255}},
	required:   []string{"tenant"},
}

// aggregateActionSchemas are aggregates.py's add_host, remove_host and set_metadata.
var aggregateActionSchemas = map[string]actionSchema{
	"add_host":    fixedSchema(aggregateHostSchema),
	"remove_host": fixedSchema(aggregateHostSchema),
	"set_metadata": fixedSchema(objectSchema{
		properties: []propertySchema{metadataProp("metadata", true)},
		required:   []string{"metadata"},
	}),
}

// aggregateHostSchema is an aggregate host action's value: the host, parameter_types.fqdn.
var aggregateHostSchema = objectSchema{properties: []propertySchema{fqdnProp("host")}, required: []string{"host"}}

// migrationActionSchemas are server_migrations.py's force_complete: null.
var migrationActionSchemas = map[string]actionSchema{
	"force_complete": func(microversion) (propertySchema, bool) { return typedProp("", "null"), true },
}

// checkActionBody validates raw, the value of action's body, against its schema in schemas at v.
func checkActionBody(schemas map[string]actionSchema, action string, raw json.RawMessage, v microversion) *common.OpenStackError {
	schema, ok := schemas[action]
	if !ok {
		return nil
	}
	s, checked := schema(v)
	if !checked {
		return nil
	}
	return s.check(action, raw)
}

// actionBody reads an action route's body, whose one key its dispatcher has read
// (common.Router.POSTActions): the action, its value decoded as gin decodes a body (numbers as
// json.Number) and its value as the client sent it, for checkActionBody. It reports whether it could,
// having answered when not.
func actionBody(c *gin.Context) (action string, value any, raw json.RawMessage, ok bool) {
	var decoded map[string]any
	var sent map[string]json.RawMessage
	err := c.ShouldBindBodyWith(&decoded, binding.JSON)
	if err == nil {
		err = c.ShouldBindBodyWith(&sent, binding.JSON)
	}
	if err != nil {
		common.SendError(c, common.NewBadRequestError("Malformed request body"))
		return "", nil, nil, false
	}
	action = common.SoleKey(decoded)
	return action, decoded[action], sent[action], true
}

// checkedAction reads an action route's body (actionBody) and checks the action's value against its
// schema in schemas, before the handler looks anything up or checks a rule. It returns the action and
// its value, having answered when not ok.
func checkedAction(c *gin.Context, schemas map[string]actionSchema) (action string, value any, ok bool) {
	action, value, raw, ok := actionBody(c)
	if !ok {
		return "", nil, false
	}
	if apiErr := checkActionBody(schemas, action, raw, requestedMicroversion(c)); apiErr != nil {
		common.SendError(c, apiErr)
		return "", nil, false
	}
	return action, value, true
}
