package cinder

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"unicode/utf8"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// metadataSchema is one of upstream's metadata schemas: the pattern every key matches, and the types
// the member's value may take (parameter_types.extra_specs, metadata_allows_null). Each key holds a
// string of at most 255 characters.
//
// Python's "$" also matches before a final newline, so upstream accepts a key ending in "\n"; Go's
// does not, and Lightstack refuses such a key. The "-" after the range 0-9 is a literal in Python's re
// and in Go's alike.
type metadataSchema struct {
	pattern string
	key     *regexp.Regexp
	types   []string
}

func newMetadataSchema(pattern string, types ...string) metadataSchema {
	return metadataSchema{pattern: pattern, key: regexp.MustCompile(pattern), types: types}
}

var (
	// snapshotMetadata is Gazpacho's snapshot metadata schema (api/schemas/snapshot_metadata.py:16-23):
	// unlike volume metadata, its keys refuse "/".
	snapshotMetadata = newMetadataSchema(`^[a-zA-Z0-9-_:. ]{1,255}$`, "object")
	// volumeMetadata is the volume metadata routes' schema, parameter_types.extra_specs
	// (api/schemas/volume_metadata.py).
	volumeMetadata = newMetadataSchema(`^[a-zA-Z0-9-_:. /]{1,255}$`, "object")
	// volumeCreateMetadata is a volume create's metadata, parameter_types.metadata_allows_null
	// (api/schemas/volumes.py create): volumeMetadata, or null for none.
	volumeCreateMetadata = newMetadataSchema(volumeMetadata.pattern, "object", "null")
)

// readMetadataBody reads a metadata body's member — metadata for create and replace-all, meta for the
// key update — refused as schema's routes refuse it (api/schemas/snapshot_metadata.py,
// volume_metadata.py create, update, update_all). Cinder's validator raises jsonschema 4.26.0's first
// error (api/validation/validators.py:471-488), keywords in the schema's order: the body an object;
// the member as readMetadataMembers reads it; then the member required. Other top-level keys are
// allowed and ignored — "type" among them, which upstream's schemas list as a property whose schema is
// the string 'object', so jsonschema answers such a body with a 500. The check runs before the lookup
// and the policy, as upstream's schema decorator runs before the controller method.
func readMetadataBody(c *gin.Context, member string, schema metadataSchema) (map[string]string, *common.OpenStackError) {
	raw, err := c.GetRawData()
	if err != nil || !json.Valid(raw) {
		return nil, common.NewBadRequestError("Malformed request body")
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(raw, &body) != nil || body == nil {
		return nil, common.NewBadRequestError(common.NotOfType(raw, "object"))
	}
	metaRaw, ok := body[member]
	if !ok {
		return nil, common.NewBadRequestError(common.PythonRepr(member) + " is a required property")
	}
	return readMetadataMembers(member, metaRaw, schema)
}

// readMetadataMembers reads the value metaRaw of the body's member against schema, first error first:
// one of the schema's types (type) — null, where allowed, being no metadata; each key that matches the
// pattern holding a string of at most 255 characters, in the body's order (patternProperties); no key
// that matches none (additionalProperties); for meta exactly one key (minProperties, maxProperties).
func readMetadataMembers(member string, metaRaw json.RawMessage, schema metadataSchema) (map[string]string, *common.OpenStackError) {
	if isNull(metaRaw) && slices.Contains(schema.types, "null") {
		return nil, nil
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(metaRaw, &members) != nil || members == nil {
		return nil, fieldRefusal(member, metaRaw, common.NotOfType(metaRaw, schema.types...))
	}
	metadata := make(map[string]string, len(members))
	var unmatched []string
	for _, key := range objectKeys(metaRaw) {
		if !schema.key.MatchString(key) {
			unmatched = append(unmatched, key)
			continue
		}
		value, refusal := readMetadataValue(key, members[key])
		if refusal != nil {
			return nil, refusal
		}
		metadata[key] = value
	}
	if len(unmatched) > 0 {
		return nil, fieldRefusal(member, metaRaw, common.PatternMismatch(unmatched, schema.pattern))
	}
	if member == "meta" && len(metadata) != 1 {
		return nil, fieldRefusal(member, metaRaw, common.OneLineJSON(metaRaw)+metaCountMessage(len(metadata)))
	}
	return metadata, nil
}

// metaCountMessage is jsonschema's message for a meta holding n keys, not one: minProperties' for none,
// maxProperties' for several.
func metaCountMessage(n int) string {
	if n == 0 {
		return " should be non-empty"
	}
	return " has too many properties"
}

// readMetadataValue reads the value raw of the metadata key: a string of at most 255 characters.
func readMetadataValue(key string, raw json.RawMessage) (string, *common.OpenStackError) {
	var value string
	if isNull(raw) || json.Unmarshal(raw, &value) != nil {
		return "", fieldRefusal(key, raw, common.NotOfType(raw, "string"))
	}
	if utf8.RuneCountInString(value) > 255 {
		return "", fieldRefusal(key, raw, common.OneLineJSON(raw)+" is too long")
	}
	return value, nil
}

// objectKeys are the keys of raw, a JSON object, in the order Python's dict holds them: where each
// first appears.
func objectKeys(raw json.RawMessage) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil { // the object's opening brace
		return nil
	}
	var keys []string
	seen := map[string]bool{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return keys
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return keys
		}
		if key, _ := token.(string); !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	return keys
}
