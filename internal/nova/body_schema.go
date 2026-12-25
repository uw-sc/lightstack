package nova

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"slices"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// Route body schemas (SPEC-039). Upstream validates a route's body against its schema for the
// negotiated microversion (@validation.schema) before the handler runs, so before the handler's lookup
// and its context.can: a malformed body is 400 for every caller, whatever the rule says of them.
// RegisterRoutes puts checkBody ahead of each body route's rule; a route's schema is the request body
// as a whole, so an error at the top is jsonschema's message alone (fieldSchemaError).

// bodySchema is a route body's schema at a microversion; false where upstream checks none there.
type bodySchema func(v microversion) (objectSchema, bool)

// checkBody checks a request's body against schema at the request's microversion, ahead of the route's
// rule and handler, answering 400 for a body it refuses. The body is restored for the handler.
func checkBody(schema bodySchema) gin.HandlerFunc {
	return func(c *gin.Context) {
		s, checked := schema(requestedMicroversion(c))
		if !checked {
			return
		}
		raw, apiErr := readBody(c)
		if apiErr == nil {
			apiErr = s.check("", raw)
		}
		if apiErr != nil {
			common.SendError(c, apiErr)
			c.Abort()
		}
	}
}

// readBody reads a request's body and restores it for the handler: "Malformed request body" when it is
// no JSON, as upstream's deserializer answers, and Python's None, which upstream validates for a
// request without one, as no object.
func readBody(c *gin.Context) (json.RawMessage, *common.OpenStackError) {
	var raw []byte
	if c.Request.Body != nil {
		var err error
		raw, err = io.ReadAll(c.Request.Body)
		c.Request.Body = io.NopCloser(bytes.NewReader(raw))
		if err != nil {
			return nil, common.NewBadRequestError("Malformed request body")
		}
	}
	switch {
	case len(bytes.TrimSpace(raw)) == 0:
		return nil, common.NewBadRequestError("None is not of type 'object'")
	case !json.Valid(raw):
		return nil, common.NewBadRequestError("Malformed request body")
	}
	return raw, nil
}

// wrapped is the body schema whose one required property, key, is the object s: upstream's
// `{'type': 'object', 'properties': {key: s}, 'required': [key], 'additionalProperties': False}`.
func wrapped(key string, s objectSchema) objectSchema {
	return objectSchema{properties: []propertySchema{objectProp(key, s)}, required: []string{key}}
}

// fixedBody is a body schema the same at every microversion.
func fixedBody(s objectSchema) bodySchema {
	return func(microversion) (objectSchema, bool) { return s, true }
}

// Microversions at which a route body's schema changes.
var (
	microversionKeypairType         = microversion{Major: 2, Minor: 2}
	microversionKeypairUser         = microversion{Major: 2, Minor: 10}
	microversionSoftAffinity        = microversion{Major: 2, Minor: 15}
	microversionNetworkTag          = microversion{Major: 2, Minor: 32}
	microversionBDMTagGone          = microversion{Major: 2, Minor: 33}
	microversionQuotaNetworkGone    = microversion{Major: 2, Minor: 36}
	microversionNetworksOneOf       = microversion{Major: 2, Minor: 37}
	microversionTagsRestored        = microversion{Major: 2, Minor: 42}
	microversionAttachTag           = microversion{Major: 2, Minor: 49}
	microversionServerTags          = microversion{Major: 2, Minor: 52}
	microversionFlavorDescription   = microversion{Major: 2, Minor: 55}
	microversionQuotaFilesGone      = microversion{Major: 2, Minor: 57}
	microversionServerGroupPolicy   = microversion{Major: 2, Minor: 64}
	microversionBDMVolumeType       = microversion{Major: 2, Minor: 67}
	microversionCreateHost          = microversion{Major: 2, Minor: 74}
	microversionDeleteOnTermination = microversion{Major: 2, Minor: 79}
)

// maxInt32 is the maximum of parameter_types' integers stored in a database integer (db/constants.py
// MAX_INT).
var maxInt32 = boundOf(0x7FFFFFFF)

// volumeSizeProp is parameter_types.volume_size (minimum 1), whose copies flavor_param_positive
// (minimum 1) and flavor_param_non_negative (minimum 0) are: an integer, or a string of digits.
func volumeSizeProp(name string, minimum int64) propertySchema {
	return propertySchema{name: name, types: []string{"integer", "string"}, pattern: regexp.MustCompile(`^[0-9]+$`), minimum: boundOf(minimum), maximum: maxInt32}
}

// serverCreateSchema is servers.py's create at v: create, _v219, _v232, _v233, _v237, _v242, _v252,
// _v257, _v263, _v267, _v274 and _v290 (_v294 lies above the highest microversion Lightstack serves).
// Formats are not checked (schema.go), so imageRef's oneOf of a uuid or "" is a string.
//
// One divergence: networks is not required from 2.37. A request with no version header negotiates
// the maximum here and 2.1 upstream (microversionMiddleware, A-006), so upstream's requirement would
// refuse every such client that names no network — which upstream accepts, and the handler serves.
func serverCreateSchema(v microversion) (objectSchema, bool) {
	hints := objectProp("", schedulerHints)
	return objectSchema{
		properties: []propertySchema{
			objectProp("server", objectSchema{properties: propsAt(v, serverCreateProps), required: []string{"name", "flavorRef"}}),
			named(hints, "os:scheduler_hints"), named(hints, "OS-SCH-HNT:scheduler_hints")},
		required: []string{"server"},
	}, true
}

// named is p under name.
func named(p propertySchema, name string) propertySchema {
	p.name = name
	return p
}

// serverCreateProps are the server object's properties and the microversions that add and remove them.
var serverCreateProps = []versionedProp{
	{prop: nameProp("name")},
	{prop: stringProp("imageRef")},
	{prop: propertySchema{name: "flavorRef", types: []string{"string", "integer"}, minLength: 1}},
	{prop: stringProp("adminPass")},
	{prop: metadataProp("metadata", false)},
	{until: microversionNetworkTag, prop: arrayProp("networks", networkItem(false))},
	{since: microversionNetworkTag, until: microversionNetworksOneOf, prop: arrayProp("networks", networkItem(true))},
	{since: microversionNetworksOneOf, until: microversionTagsRestored, prop: networksProp(false)},
	{since: microversionTagsRestored, prop: networksProp(true)},
	{prop: diskConfig},
	{prop: stringProp("accessIPv4")},
	{prop: stringProp("accessIPv6")},
	{until: microversionUserData, prop: personalityProp},
	{prop: nameProp("availability_zone")},
	{prop: arrayProp("block_device_mapping", propertySchema{object: &objectSchema{properties: legacyBDMProps}})},
	{until: microversionNetworkTag, prop: bdmV2Prop(v2BDM{})},
	{since: microversionNetworkTag, until: microversionBDMTagGone, prop: bdmV2Prop(v2BDM{tag: true})},
	{since: microversionBDMTagGone, until: microversionTagsRestored, prop: bdmV2Prop(v2BDM{})},
	{since: microversionTagsRestored, until: microversionBDMVolumeType, prop: bdmV2Prop(v2BDM{tag: true})},
	{since: microversionBDMVolumeType, prop: bdmV2Prop(v2BDM{tag: true, volumeType: true})},
	{prop: booleanProp("config_drive")},
	{prop: nameProp("key_name")},
	{prop: integerProp("min_count", 1)},
	{prop: integerProp("max_count", 1)},
	{prop: booleanProp("return_reservation_id")},
	{prop: arrayProp("security_groups", propertySchema{object: &objectSchema{properties: []propertySchema{nameProp("name")}}})},
	{prop: propertySchema{name: "user_data", types: stringType, maxLength: 65535}},
	{since: microversionDescription, prop: descriptionProp("description", 255)},
	{since: microversionServerTags, prop: tagsProp("tags")},
	{since: microversionTrustedCerts, prop: trustedCertsProp("trusted_image_certificates")},
	{since: microversionCreateHost, prop: fqdnProp("host")},
	{since: microversionCreateHost, prop: fqdnProp("hypervisor_hostname")},
	{since: microversionHostname, prop: hostnameProp("hostname")},
}

// networkItem is one requested network: a fixed_ip, a port or null, a network uuid, and a tag.
func networkItem(tag bool) propertySchema {
	props := []propertySchema{stringProp("fixed_ip"), typedProp("port", "string", "null"), stringProp("uuid")}
	if tag {
		props = append(props, tagProp("tag"))
	}
	return propertySchema{object: &objectSchema{properties: props}}
}

// networksProp is create_v237's networks: oneOf a list of requested networks or 'none' or 'auto'.
func networksProp(tag bool) propertySchema {
	return propertySchema{name: "networks", oneOf: []propertySchema{arrayProp("", networkItem(tag)), enumProp("", "none", "auto")}}
}

// legacyBDMProps are _legacy_block_device_mapping's properties.
var legacyBDMProps = []propertySchema{
	{name: "virtual_name", types: stringType, maxLength: 255},
	stringProp("volume_id"),
	stringProp("snapshot_id"),
	volumeSizeProp("volume_size", 1),
	{name: "device_name", types: stringType, minLength: 1, maxLength: 255, pattern: regexp.MustCompile(`^[a-zA-Z0-9._/-]*$`)},
	booleanProp("delete_on_termination"),
	{name: "no_device"},
	{name: "connection_info", types: stringType, maxLength: 16777215},
}

// v2BDM says which of a block_device_mapping_v2 item's versioned properties it has.
type v2BDM struct{ tag, volumeType bool }

// bdmV2Prop is block_device_mapping_v2: a list of _block_device_mapping_v2 items, with a tag and a
// volume_type as has says.
func bdmV2Prop(has v2BDM) propertySchema {
	props := append(append([]propertySchema{}, legacyBDMProps...),
		enumProp("source_type", "volume", "image", "snapshot", "blank"),
		propertySchema{name: "uuid", types: stringType, minLength: 1, maxLength: 255, pattern: regexp.MustCompile(`^[a-zA-Z0-9._-]*$`)},
		stringProp("image_id"),
		enumProp("destination_type", "local", "volume"),
		propertySchema{name: "guest_format", types: stringType, maxLength: 255},
		propertySchema{name: "device_type", types: stringType, maxLength: 255},
		propertySchema{name: "disk_bus", types: stringType, maxLength: 255},
		propertySchema{name: "boot_index", types: []string{"integer", "string", "null"}, pattern: regexp.MustCompile(`^-?[0-9]+$`)})
	if has.tag {
		props = append(props, tagProp("tag"))
	}
	if has.volumeType {
		props = append(props, propertySchema{name: "volume_type", types: []string{"string", "null"}, maxLength: 255})
	}
	return arrayProp("block_device_mapping_v2", propertySchema{object: &objectSchema{properties: props}})
}

// schedulerHints is servers.py's _hints: open, its known hints typed.
var schedulerHints = objectSchema{open: true, properties: []propertySchema{
	{name: "group", oneOf: []propertySchema{arrayProp("", stringProp("")), stringProp("")}},
	{name: "different_host", oneOf: []propertySchema{stringProp(""), arrayProp("", stringProp(""))}},
	{name: "same_host", types: []string{"string", "array"}, items: &propertySchema{types: stringType}},
	typedProp("query", "string", "object"),
	nameProp("target_cell"),
	{name: "different_cell", types: []string{"string", "array"}, items: &propertySchema{types: stringType}},
	stringProp("build_near_host_ip"),
	{name: "cidr", types: stringType, pattern: regexp.MustCompile(`^/[0-9a-f.:]+$`)},
}}

// serverUpdateSchema is servers.py's update, _v219 and _v290 (_v294 and _v2104 lie above the highest
// microversion Lightstack serves).
func serverUpdateSchema(v microversion) (objectSchema, bool) {
	return wrapped("server", objectSchema{properties: propsAt(v, []versionedProp{
		{prop: nameProp("name")},
		{prop: diskConfig},
		{prop: stringProp("accessIPv4")},
		{prop: stringProp("accessIPv6")},
		{since: microversionDescription, prop: descriptionProp("description", 255)},
		{since: microversionHostname, prop: hostnameProp("hostname")},
	})}), true
}

// serverMetadataSchema is server_metadata.py's create and update_all: metadata.
var serverMetadataSchema = fixedBody(objectSchema{
	properties: []propertySchema{metadataProp("metadata", false)}, required: []string{"metadata"}})

// serverTagsSchema is server_tags.py's update_all: tags.
var serverTagsSchema = fixedBody(objectSchema{properties: []propertySchema{tagsProp("tags")}, required: []string{"tags"}})

// flavorCreateSchema is flavors.py's create and _v255 (_v2102 lies above the highest microversion
// Lightstack serves).
func flavorCreateSchema(v microversion) (objectSchema, bool) {
	return wrapped("flavor", objectSchema{properties: propsAt(v, []versionedProp{
		{prop: nameProp("name")},
		{prop: propertySchema{name: "id", types: []string{"string", "number", "null"}, minLength: 1, maxLength: 255,
			pattern:     regexp.MustCompile(`^[a-zA-Z0-9._-]([a-zA-Z0-9. _-]*[a-zA-Z0-9._-])?$`),
			patternText: `^(?! )[a-zA-Z0-9. _-]+(?<! )$`}},
		{prop: volumeSizeProp("ram", 1)},
		{prop: volumeSizeProp("vcpus", 1)},
		{prop: volumeSizeProp("disk", 0)},
		{prop: volumeSizeProp("OS-FLV-EXT-DATA:ephemeral", 0)},
		{prop: volumeSizeProp("swap", 0)},
		{prop: propertySchema{name: "rxtx_factor", types: []string{"number", "string"},
			pattern: regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`), minimum: boundOf(0), exclusiveMinimum: true}},
		{prop: booleanProp("os-flavor-access:is_public")},
		{since: microversionFlavorDescription, prop: descriptionProp("description", 65535)},
	}), required: []string{"name", "ram", "vcpus", "disk"}}), true
}

// extraSpecs is flavors_extraspecs.py's _metadata: metadata whose values may be numbers too.
var extraSpecs = objectSchema{keys: metadataKeys, values: &propertySchema{types: []string{"string", "number"}, maxLength: 255}}

// extraSpecsCreateSchema is flavors_extraspecs.py's create: extra_specs.
var extraSpecsCreateSchema = fixedBody(objectSchema{
	properties: []propertySchema{objectProp("extra_specs", extraSpecs)}, required: []string{"extra_specs"}})

// extraSpecUpdateSchema is flavors_extraspecs.py's update: one extra spec, the body itself.
var extraSpecUpdateSchema = fixedBody(func() objectSchema {
	s := extraSpecs
	s.minProperties, s.maxProperties = 1, 1
	return s
}())

// keypairCreateSchema is keypairs.py's create, _v22 and _v210 (_v292 lies above the highest
// microversion Lightstack serves).
func keypairCreateSchema(v microversion) (objectSchema, bool) {
	return wrapped("keypair", objectSchema{properties: propsAt(v, []versionedProp{
		{prop: propertySchema{name: "name", allOf: []propertySchema{nameProp(""),
			{types: stringType, pattern: regexp.MustCompile(`^[_\- a-zA-Z0-9]+$`), minLength: 1, maxLength: 255}}}},
		{since: microversionKeypairType, prop: enumProp("type", "ssh", "x509")},
		{prop: stringProp("public_key")},
		{since: microversionKeypairUser, prop: stringProp("user_id")},
	}), required: []string{"name"}}), true
}

// serverGroupCreateSchema is server_groups.py's create, _v215 and _v264.
//
// One divergence: from 2.64 the pre-2.64 policies list is accepted in place of policy, one of the two
// required. A request with no version header negotiates the maximum here and 2.1 upstream
// (microversionMiddleware, A-006), so _v264 alone would refuse every such client's policies — which
// upstream accepts, and the handler serves (serverGroupPolicyFrom).
func serverGroupCreateSchema(v microversion) (objectSchema, bool) {
	enum := []string{"anti-affinity", "affinity"}
	if v.AtLeast(microversionSoftAffinity) {
		enum = append(enum, "soft-anti-affinity", "soft-affinity")
	}
	policies := propertySchema{name: "policies", types: []string{"array"}, items: new(enumProp("", enum...)),
		prefixItems: true, uniqueItems: true, minItems: 1, maxItems: 1}
	if !v.AtLeast(microversionServerGroupPolicy) {
		return wrapped("server_group", objectSchema{properties: []propertySchema{nameProp("name"), policies},
			required: []string{"name", "policies"}}), true
	}
	return wrapped("server_group", objectSchema{
		properties: []propertySchema{nameProp("name"), enumProp("policy", enum...), policies,
			objectProp("rules", objectSchema{properties: []propertySchema{integerProp("max_server_per_host", 1)}})},
		required:    []string{"name"},
		anyRequired: [][]string{{"policy"}, {"policies"}},
	}), true
}

// volumeAttachmentCreateSchema is volume_attachments.py's create, _v249 and _v279.
func volumeAttachmentCreateSchema(v microversion) (objectSchema, bool) {
	return wrapped("volumeAttachment", objectSchema{properties: propsAt(v, []versionedProp{
		{prop: stringProp("volumeId")},
		{prop: propertySchema{name: "device", types: []string{"string", "null"},
			pattern: regexp.MustCompile(`(^/dev/x{0,1}[a-z]{0,1}d{0,1})([a-z]+)[0-9]*$`)}},
		{since: microversionAttachTag, prop: tagProp("tag")},
		{since: microversionDeleteOnTermination, prop: booleanProp("delete_on_termination")},
	}), required: []string{"volumeId"}}), true
}

// interfaceAttachmentCreateSchema is attach_interfaces.py's create and _v249: interfaceAttachment,
// which upstream does not require.
func interfaceAttachmentCreateSchema(v microversion) (objectSchema, bool) {
	fixedIP := propertySchema{object: &objectSchema{properties: []propertySchema{stringProp("ip_address")}, required: []string{"ip_address"}}}
	fixedIPs := arrayProp("fixed_ips", fixedIP)
	fixedIPs.minItems, fixedIPs.maxItems = 1, 1
	return objectSchema{properties: []propertySchema{objectProp("interfaceAttachment", objectSchema{properties: propsAt(v, []versionedProp{
		{prop: stringProp("net_id")},
		{prop: stringProp("port_id")},
		{prop: fixedIPs},
		{since: microversionAttachTag, prop: tagProp("tag")},
	})})}}, true
}

// quotaUpdateSchema is quota_sets.py's update, _v236 and _v257, over the resources this quota set
// has: upstream's at v and, beside them, those Lightstack's quota set reports and stores
// (quotaDefaults, limitsOnlyDefaults), each a _common_quota.
func quotaUpdateSchema(v microversion) (objectSchema, bool) {
	var props []propertySchema
	for _, name := range quotaResourcesAt(v) {
		props = append(props, propertySchema{name: name, types: []string{"integer", "string"},
			pattern: regexp.MustCompile(`^-?[0-9]+$`), minimum: boundOf(-1), maximum: maxInt32})
	}
	return wrapped("quota_set", objectSchema{properties: append(props, booleanProp("force"))}), true
}

// computeQuotas are quota_sets.py's _quota_resources and the microversions that remove them (zero:
// never).
var computeQuotas = []struct {
	name  string
	until microversion
}{
	{"instances", microversion{}}, {"cores", microversion{}}, {"ram", microversion{}},
	{"floating_ips", microversionQuotaNetworkGone}, {"fixed_ips", microversionQuotaNetworkGone},
	{"metadata_items", microversion{}}, {"key_pairs", microversion{}},
	{"security_groups", microversionQuotaNetworkGone}, {"security_group_rules", microversionQuotaNetworkGone},
	{"injected_files", microversionQuotaFilesGone}, {"injected_file_content_bytes", microversionQuotaFilesGone},
	{"injected_file_path_bytes", microversionQuotaFilesGone},
	{"server_groups", microversion{}}, {"server_group_members", microversion{}},
}

// quotaResourcesAt are the quota set's resources at v (quotaUpdateSchema), sorted.
func quotaResourcesAt(v microversion) []string {
	names := map[string]bool{}
	for _, q := range computeQuotas {
		if q.until == (microversion{}) || !v.AtLeast(q.until) {
			names[q.name] = true
		}
	}
	for _, own := range []map[string]int{quotaDefaults, limitsOnlyDefaults} {
		for name := range own {
			names[name] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// aggregateAZProp is aggregates.py's _availability_zone: oneOf an az_name or null.
var aggregateAZProp = propertySchema{name: "availability_zone", oneOf: []propertySchema{nameProp(""), typedProp("", "null")}}

// aggregateCreateSchema is aggregates.py's create.
var aggregateCreateSchema = fixedBody(wrapped("aggregate", objectSchema{
	properties: []propertySchema{nameProp("name"), aggregateAZProp}, required: []string{"name"}}))

// aggregateUpdateSchema is aggregates.py's update: a name or an availability_zone, anyOf.
var aggregateUpdateSchema = fixedBody(wrapped("aggregate", objectSchema{
	properties:  []propertySchema{nameProp("name"), aggregateAZProp},
	anyRequired: [][]string{{"name"}, {"availability_zone"}}}))

// remoteConsoleCreateSchema is remote_consoles.py's create_v26 and, from 2.8, create_v28's mks and
// webmks (create_v299's spice-direct lies above the highest microversion Lightstack serves). Below 2.6
// the route does not exist, which GetRemoteConsole answers.
func remoteConsoleCreateSchema(v microversion) (objectSchema, bool) {
	protocols := []string{"vnc", "spice", "serial", "rdp"}
	types := []string{"novnc", "xvpvnc", "spice-html5", "serial", "rdp-html5"}
	if v.AtLeast(microversionConsoleMKS) {
		protocols = append(protocols, "mks")
		types = append(types, "webmks")
	}
	return wrapped("remote_console", objectSchema{
		properties: []propertySchema{enumProp("protocol", protocols...), enumProp("type", types...)},
		required:   []string{"protocol", "type"},
	}), v.AtLeast(microversionRemoteConsoles)
}
