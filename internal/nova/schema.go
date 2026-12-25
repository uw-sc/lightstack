package nova

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cobaltcore-dev/lightstack/internal/common"
)

// Request schemas (SPEC-039). Upstream validates a request's body against its schema for the
// negotiated microversion (@validation.schema) before the handler looks anything up or checks a rule,
// so a malformed body is 400 for every caller. Lightstack checks the same schemas at the same point:
// a route's body by checkBody, ahead of its rule (body_schema.go); an action's value by
// checkActionBody, ahead of the action's lookup and rule (action_schema.go).
//
// What is checked of each schema is what decides a request's fate: each property's type, pattern,
// minimum and maximum, length and enum, a nested object's or an array's own schema, the required
// properties and the properties allowed, in jsonschema's order, worded as Nova's validator words it
// (fieldSchemaError). Formats are not checked: the handlers refuse the values they cannot act on.

// objectSchema is the part of an upstream object schema Lightstack checks, in jsonschema's order:
// type, properties, patternProperties, required, additionalProperties, minProperties and
// maxProperties, anyOf over required sets.
type objectSchema struct {
	nullable   bool             // 'type': ['object', 'null']
	properties []propertySchema // in the schema's order
	keys       *regexp.Regexp   // patternProperties' one pattern: the keys values are checked against
	values     *propertySchema  // patternProperties' schema of the values whose keys match keys
	required   []string
	open       bool // additionalProperties is not False
	// minProperties and maxProperties (0: unbounded)
	minProperties, maxProperties int
	anyRequired                  [][]string // anyOf: [{'required': [...]}, ...]
}

// propertySchema is one property's schema: its JSON types (nil: any), allOf's and oneOf's subschemas,
// a nested object's schema, the pattern a string matches, a number's (or a numeric string's) bounds, a
// string's length, an array's items and size, and the enum, checked in that order.
type propertySchema struct {
	name             string
	types            []string
	allOf            []propertySchema // the value must be valid under each of them, the first error reported
	oneOf            []propertySchema // the value must be valid under one of them
	object           *objectSchema    // the value is this object (its types are the object's)
	pattern          *regexp.Regexp
	patternText      string // upstream's pattern as a message shows it, where Go's spelling differs ("": pattern's)
	minimum, maximum *int64
	exclusiveMinimum bool // minimum is exclusiveMinimum
	// minLength and maxLength (0: unbounded) of a string
	minLength, maxLength int
	items                *propertySchema // every element of an array, or its first only with prefixItems
	prefixItems          bool
	// minItems and maxItems (0: unbounded) of an array
	minItems, maxItems int
	uniqueItems        bool
	enum               []any
}

// The property schemas upstream's parameter_types define (nova/api/validation/parameter_types.py).
var (
	booleanValues = []any{true, "True", "TRUE", "true", "1", "ON", "On", "on", "YES", "Yes", "yes",
		false, "False", "FALSE", "false", "0", "OFF", "Off", "off", "NO", "No", "no"}
	booleanTypes = []string{"boolean", "string"}
	stringType   = []string{"string"}

	// metadataKeys is parameter_types.metadata's key pattern.
	metadataKeys = regexp.MustCompile(`^[a-zA-Z0-9-_:. ]{1,255}$`)
	// fqdnPattern is parameter_types.fqdn's pattern.
	fqdnPattern = regexp.MustCompile(`^[a-zA-Z0-9-._]*$`)
	// hostnamePattern is parameter_types.hostname's pattern.
	hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9]+[a-zA-Z0-9-]*[a-zA-Z0-9]+$`)
	// digitsPattern is the pattern of parameter_types' integers given as a string.
	digitsPattern = regexp.MustCompile(`^[0-9]*$`)
	// printablePattern is parameter_types.valid_description_regex: characters of no Unicode "other"
	// category nor a non-horizontal space, from the Basic Multilingual Plane (_build_regex_range).
	printablePattern = regexp.MustCompile(`^[^\p{C}\p{Zl}\p{Zp}\x{10000}-\x{10FFFF}]*$`)
)

func stringProp(name string) propertySchema { return propertySchema{name: name, types: stringType} }

// nameProp is parameter_types.name: a string of 1 to 255 characters (its format is not checked).
func nameProp(name string) propertySchema {
	return propertySchema{name: name, types: stringType, minLength: 1, maxLength: 255}
}

// nameOrNoneProp is parameter_types.name_or_none: oneOf a name or null.
func nameOrNoneProp(name string) propertySchema {
	return propertySchema{name: name, oneOf: []propertySchema{
		{types: stringType, minLength: 1, maxLength: 255}, {types: []string{"null"}}}}
}

func booleanProp(name string) propertySchema {
	return propertySchema{name: name, types: booleanTypes, enum: booleanValues}
}

func enumProp(name string, values ...string) propertySchema {
	enum := make([]any, len(values))
	for i, v := range values {
		enum[i] = v
	}
	return propertySchema{name: name, types: stringType, enum: enum}
}

func typedProp(name string, types ...string) propertySchema {
	return propertySchema{name: name, types: types}
}

// objectProp is a property whose value is the object s.
func objectProp(name string, s objectSchema) propertySchema {
	return propertySchema{name: name, object: &s}
}

// arrayProp is an array property whose elements are item.
func arrayProp(name string, item propertySchema) propertySchema {
	return propertySchema{name: name, types: []string{"array"}, items: &item}
}

// integerProp is parameter_types' positive_integer (minimum 1) and non_negative_integer (minimum 0):
// an integer, or a string of digits.
func integerProp(name string, minimum int64) propertySchema {
	return propertySchema{name: name, types: []string{"integer", "string"}, pattern: digitsPattern,
		minimum: boundOf(minimum), minLength: 1}
}

// metadataProp is parameter_types.metadata: an object of keys matching metadataKeys, each a string of
// at most 255 characters — or null as well, metadata_with_null (nullValues).
func metadataProp(name string, nullValues bool) propertySchema {
	value := propertySchema{types: stringType, maxLength: 255}
	if nullValues {
		value.types = []string{"string", "null"}
	}
	return objectProp(name, objectSchema{keys: metadataKeys, values: &value})
}

// descriptionProp is parameter_types.description: a printable string or null, of at most maxLength
// characters.
func descriptionProp(name string, maxLength int) propertySchema {
	return propertySchema{name: name, types: []string{"string", "null"}, pattern: printablePattern, maxLength: maxLength}
}

// hostnameProp is parameter_types.hostname.
func hostnameProp(name string) propertySchema {
	return propertySchema{name: name, types: stringType, pattern: hostnamePattern, minLength: 2, maxLength: 63}
}

// fqdnProp is parameter_types.fqdn.
func fqdnProp(name string) propertySchema {
	return propertySchema{name: name, types: stringType, pattern: fqdnPattern, minLength: 1, maxLength: 255}
}

// tagProp is parameter_types.tag: no comma or slash, 1 to 60 characters (objects/tag.py MAX_TAG_LENGTH).
func tagProp(name string) propertySchema {
	return propertySchema{name: name, types: stringType, pattern: regexp.MustCompile(`^[^,/]*$`), minLength: 1, maxLength: 60}
}

// tagsProp is an array of at most 50 tags (objects/instance.py MAX_TAG_COUNT).
func tagsProp(name string) propertySchema {
	p := arrayProp(name, tagProp(""))
	p.maxItems = 50
	return p
}

// trustedCertsProp is parameter_types.trusted_certs.
func trustedCertsProp(name string) propertySchema {
	return propertySchema{name: name, types: []string{"array", "null"}, minItems: 1, maxItems: 50, uniqueItems: true,
		items: &propertySchema{types: stringType, minLength: 1}}
}

// boundOf is a property's minimum or maximum.
func boundOf(n int64) *int64 { return &n }

// types are the object's JSON types: object, and null when it is nullable.
func (s objectSchema) types() []string {
	if s.nullable {
		return []string{"object", "null"}
	}
	return []string{"object"}
}

// names are the properties' names, in order.
func (s objectSchema) names() []string {
	names := make([]string, len(s.properties))
	for i, p := range s.properties {
		names[i] = p.name
	}
	return names
}

// check validates raw, the value of field ("" for a request's whole body), against s, reporting the
// first error jsonschema raises.
func (s objectSchema) check(field string, raw json.RawMessage) *common.OpenStackError {
	if s.nullable && jsonType(raw) == "null" {
		return nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return fieldSchemaError(field, raw, common.NotOfType(raw, s.types()...))
	}
	if apiErr := s.checkValues(obj, raw); apiErr != nil {
		return apiErr
	}
	if message := s.keysError(obj, raw); message != "" {
		return fieldSchemaError(field, raw, message)
	}
	return nil
}

// checkValues checks the values of obj, decoded from raw: properties in the schema's order, then the
// values whose keys match the pattern, in the order the client sent them.
func (s objectSchema) checkValues(obj map[string]json.RawMessage, raw json.RawMessage) *common.OpenStackError {
	for _, p := range s.properties {
		if value, present := obj[p.name]; present {
			if apiErr := p.check(p.name, value); apiErr != nil {
				return apiErr
			}
		}
	}
	if s.keys == nil {
		return nil
	}
	for _, key := range objectKeys(raw) {
		if s.keys.MatchString(key) {
			if apiErr := s.values.check(key, obj[key]); apiErr != nil {
				return apiErr
			}
		}
	}
	return nil
}

// keysError is jsonschema's message for the keys of obj, decoded from raw — a required one missing,
// one not allowed, too few or too many, none of anyOf's required sets present — "" when they are
// allowed.
func (s objectSchema) keysError(obj map[string]json.RawMessage, raw json.RawMessage) string {
	for _, name := range s.required {
		if _, present := obj[name]; !present {
			return common.PythonRepr(name) + " is a required property"
		}
	}
	if message := s.extraKeysError(obj); message != "" {
		return message
	}
	if message := s.countError(len(obj), raw); message != "" {
		return message
	}
	if len(s.anyRequired) > 0 && !slices.ContainsFunc(s.anyRequired, func(names []string) bool {
		return !slices.ContainsFunc(names, func(name string) bool { _, present := obj[name]; return !present })
	}) {
		return common.OneLineJSON(raw) + " is not valid under any of the given schemas"
	}
	return ""
}

// countError is minProperties' or maxProperties' message for raw, an object of n properties, "" when
// they allow it.
func (s objectSchema) countError(n int, raw json.RawMessage) string {
	switch {
	case n < s.minProperties && s.minProperties == 1:
		return common.OneLineJSON(raw) + " should be non-empty"
	case n < s.minProperties:
		return common.OneLineJSON(raw) + " does not have enough properties"
	case s.maxProperties > 0 && n > s.maxProperties:
		return common.OneLineJSON(raw) + " has too many properties"
	}
	return ""
}

// extraKeysError is additionalProperties' message for keys neither a property nor matching the
// pattern, "" when there are none or the object is open.
func (s objectSchema) extraKeysError(obj map[string]json.RawMessage) string {
	if s.open {
		return ""
	}
	extra := slices.DeleteFunc(common.UnexpectedKeys(obj, s.names()...), func(key string) bool {
		return s.keys != nil && s.keys.MatchString(key)
	})
	switch {
	case len(extra) == 0:
		return ""
	case s.keys != nil:
		return common.PatternMismatch(extra, s.keys.String())
	default:
		return common.AdditionalProperties(extra)
	}
}

// objectKeys are the keys of the JSON object raw, in the order they were sent.
func objectKeys(raw json.RawMessage) []string {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var keys []string
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return keys
		}
		keys = append(keys, t.(string))
		var skip json.RawMessage
		if d.Decode(&skip) != nil {
			return keys
		}
	}
	return keys
}

// check validates raw, the value of field, against the property's schema.
func (p propertySchema) check(field string, raw json.RawMessage) *common.OpenStackError {
	if p.types != nil && !typeAllowed(p.types, jsonType(raw)) {
		return fieldSchemaError(field, raw, common.NotOfType(raw, p.types...))
	}
	if apiErr := p.checkSubschemas(field, raw); apiErr != nil {
		return apiErr
	}
	if p.object != nil {
		return p.object.check(field, raw)
	}
	if message := p.valueError(raw); message != "" {
		return fieldSchemaError(field, raw, message)
	}
	if apiErr := p.checkArray(field, raw); apiErr != nil {
		return apiErr
	}
	return p.checkEnum(field, raw)
}

// checkSubschemas checks raw, the value of field, against allOf's subschemas, the first error reported,
// and then oneOf's, of which it must meet one.
func (p propertySchema) checkSubschemas(field string, raw json.RawMessage) *common.OpenStackError {
	for _, sub := range p.allOf {
		if apiErr := sub.check(field, raw); apiErr != nil {
			return apiErr
		}
	}
	if len(p.oneOf) > 0 && !slices.ContainsFunc(p.oneOf, func(alt propertySchema) bool { return alt.check(field, raw) == nil }) {
		return fieldSchemaError(field, raw, instanceRepr(raw)+" is not valid under any of the given schemas")
	}
	return nil
}

// typeAllowed reports whether types allow a value of the jsonschema type t: "number" allows an
// integer too.
func typeAllowed(types []string, t string) bool {
	return slices.Contains(types, t) || (t == "integer" && slices.Contains(types, "number"))
}

// checkEnum checks raw, the value of field, against the property's enum.
func (p propertySchema) checkEnum(field string, raw json.RawMessage) *common.OpenStackError {
	if p.enum == nil {
		return nil
	}
	var value any
	_ = json.Unmarshal(raw, &value) // raw is valid JSON: it passed the type check
	if !slices.Contains(p.enum, value) {
		return fieldSchemaError(field, raw, pythonValue(value)+" is not one of "+pythonList(p.enum))
	}
	return nil
}

// checkArray checks raw, an array, against the property's items, uniqueItems, minItems and maxItems;
// anything else passes.
func (p propertySchema) checkArray(field string, raw json.RawMessage) *common.OpenStackError {
	var elems []json.RawMessage
	if jsonType(raw) != "array" || json.Unmarshal(raw, &elems) != nil {
		return nil
	}
	if apiErr := p.checkItems(elems); apiErr != nil {
		return apiErr
	}
	value := common.OneLineJSON(raw)
	switch {
	case p.uniqueItems && !unique(elems):
		return fieldSchemaError(field, raw, value+" has non-unique elements")
	case len(elems) < p.minItems && p.minItems == 1:
		return fieldSchemaError(field, raw, value+" should be non-empty")
	case len(elems) < p.minItems:
		return fieldSchemaError(field, raw, value+" is too short")
	case p.maxItems > 0 && len(elems) > p.maxItems:
		return fieldSchemaError(field, raw, value+" is too long")
	}
	return nil
}

// checkItems checks an array's elements against items — its first only with prefixItems — each
// reported at its index, as the validator reports the last element of the error's path.
func (p propertySchema) checkItems(elems []json.RawMessage) *common.OpenStackError {
	for i, elem := range elems {
		if p.items == nil || (p.prefixItems && i > 0) {
			break
		}
		if apiErr := p.items.check(strconv.Itoa(i), elem); apiErr != nil {
			return apiErr
		}
	}
	return nil
}

// unique reports whether no two of elems are the same JSON value.
func unique(elems []json.RawMessage) bool {
	seen := map[string]bool{}
	for _, elem := range elems {
		var value any
		_ = json.Unmarshal(elem, &value)
		key, _ := json.Marshal(value) // canonical: map keys sorted
		if seen[string(key)] {
			return false
		}
		seen[string(key)] = true
	}
	return true
}

// valueError is jsonschema's message for a value its type allows and the property's pattern, bounds
// or length does not (jsonschema/_keywords.py), "" for a value they allow.
func (p propertySchema) valueError(raw json.RawMessage) string {
	var value string
	isString := jsonType(raw) == "string"
	if isString {
		_ = json.Unmarshal(raw, &value) // a JSON string
		if p.pattern != nil && !p.pattern.MatchString(value) {
			return common.PythonRepr(value) + " does not match " + common.PythonRepr(cmp.Or(p.patternText, p.pattern.String()))
		}
	}
	if message := p.boundsError(raw); message != "" {
		return message
	}
	if isString {
		return p.lengthError(value)
	}
	return ""
}

// boundsError is the minimum's or maximum's message for raw, "" when it is within them or no number.
// Nova's validator reads a string as the number it spells (validators.py _number_from_str,
// _validate_minimum, _validate_maximum), so "-2" is below a minimum of -1 as -2 is.
func (p propertySchema) boundsError(raw json.RawMessage) string {
	if p.minimum == nil && p.maximum == nil {
		return ""
	}
	n, repr, ok := numberOf(raw)
	if !ok {
		return ""
	}
	switch {
	case p.minimum != nil && p.exclusiveMinimum && n <= float64(*p.minimum):
		return repr + " is less than or equal to the minimum of " + strconv.FormatInt(*p.minimum, 10)
	case p.minimum != nil && n < float64(*p.minimum):
		return repr + " is less than the minimum of " + strconv.FormatInt(*p.minimum, 10)
	case p.maximum != nil && n > float64(*p.maximum):
		return repr + " is greater than the maximum of " + strconv.FormatInt(*p.maximum, 10)
	}
	return ""
}

// numberOf is the number raw holds or, as a string, spells (Python's int(), then float()), with its
// repr in a message; ok false for anything else.
func numberOf(raw json.RawMessage) (n float64, repr string, ok bool) {
	switch jsonType(raw) {
	case "integer", "number":
		err := json.Unmarshal(raw, &n)
		return n, common.OneLineJSON(raw), err == nil
	case "string":
		var s string
		_ = json.Unmarshal(raw, &s)
		s = strings.TrimSpace(s)
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return float64(i), strconv.FormatInt(i, 10), true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f, pythonFloat(f), true
		}
	}
	return 0, "", false
}

// pythonFloat is Python's repr of the float f.
func pythonFloat(f float64) string {
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".eIN") {
		s += ".0"
	}
	return s
}

// lengthError is jsonschema's minLength or maxLength message for a string value ("should be
// non-empty" for a minimum length of 1), "" for one they allow.
func (p propertySchema) lengthError(value string) string {
	switch n := utf8.RuneCountInString(value); {
	case n < p.minLength && p.minLength == 1:
		return common.PythonRepr(value) + " should be non-empty"
	case n < p.minLength:
		return common.PythonRepr(value) + " is too short"
	case p.maxLength > 0 && n > p.maxLength:
		return common.PythonRepr(value) + " is too long"
	}
	return ""
}

// schemaInt is the integer v holds, a value whose schema allows an integer or a string of digits there
// (Python's int()): a number without a fraction, 2.0 included, or a numeric string. ok is false for
// anything else.
func schemaInt(v any) (n int, ok bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprint(v)), 64)
	if err != nil || math.IsNaN(f) || math.Abs(f) > 1<<53 {
		return 0, false
	}
	return int(f), true
}

// jsonType is the jsonschema type of the JSON value raw: "integer" for a number without a fraction,
// 10.0 included, as draft 2020-12 has it.
func jsonType(raw json.RawMessage) string {
	var value any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&value) != nil {
		return ""
	}
	return typeOf(value)
}

// typeOf is the jsonschema type of value, decoded with json.Number for numbers.
func typeOf(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		return numberType(v)
	case []any:
		return "array"
	default:
		return "object"
	}
}

// numberType is "integer" for a number with no fractional part, "number" for any other.
func numberType(n json.Number) string {
	if _, err := n.Int64(); err == nil {
		return "integer"
	}
	if f, err := n.Float64(); err == nil && !math.IsInf(f, 0) && f == math.Trunc(f) {
		return "integer"
	}
	return "number"
}

// instanceRepr is jsonschema's rendering of the value raw in a message: a string as Python's repr, any
// other value as the client sent it (common.OneLineJSON).
func instanceRepr(raw json.RawMessage) string {
	var s string
	if jsonType(raw) == "string" && json.Unmarshal(raw, &s) == nil {
		return common.PythonRepr(s)
	}
	return common.OneLineJSON(raw)
}

// pythonValue is Python's repr of an enum value: a string quoted, a boolean True or False.
func pythonValue(v any) string {
	switch v := v.(type) {
	case string:
		return common.PythonRepr(v)
	case bool:
		if v {
			return "True"
		}
		return "False"
	}
	raw, _ := json.Marshal(v)
	return common.OneLineJSON(raw)
}

// pythonList is Python's repr of a list of enum values.
func pythonList(values []any) string {
	reprs := make([]string, len(values))
	for i, v := range values {
		reprs[i] = pythonValue(v)
	}
	return "[" + strings.Join(reprs, ", ") + "]"
}

// fieldSchemaError is Nova's 400 for a schema error at a body field (common.FieldSchemaMessage), or
// at the body itself (field ""), which the validator reports with jsonschema's message alone.
func fieldSchemaError(field string, raw json.RawMessage, message string) *common.OpenStackError {
	if field == "" {
		return common.NewBadRequestError(message)
	}
	return common.NewBadRequestError(common.FieldSchemaMessage(field, raw, message))
}
