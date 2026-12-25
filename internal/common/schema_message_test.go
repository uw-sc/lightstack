package common

import (
	"encoding/json"
	"testing"
)

// PythonRepr must write what Python's repr writes for a str: the key names of jsonschema's messages
// (SPEC-037 R8). The expectations below were produced by CPython 3.13: repr(s).
func TestPythonRepr(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"x", `'x'`},
		{"it's", `"it's"`},
		{"a'b\"c", `'a\'b"c'`},
		{"back\\slash", `'back\\slash'`},
		{"tab\tnl\n", `'tab\tnl\n'`},
		{"\r", `'\r'`},
		{"\u0001", `'\x01'`},
		{"\u00a0", `'\xa0'`},
		{"é", `'é'`},
		{"\u2028", `'\u2028'`},
		{"\U000e0001", `'\U000e0001'`},
		{"\u007f", `'\x7f'`},
	} {
		if got := PythonRepr(tc.in); got != tc.want {
			t.Errorf("PythonRepr(%q) = %s; want %s", tc.in, got, tc.want)
		}
	}
}

// The messages jsonschema 4.26.0 writes, with a value as the client sent it, in JSON, where Python
// writes its repr. The key-name expectations were produced by jsonschema 4.26.0 (Draft4Validator).
func TestSchemaMessages(t *testing.T) {
	keys := []string{"b", "it's", "a"}
	for _, tc := range []struct{ got, want string }{
		{AdditionalProperties([]string{"z"}), "Additional properties are not allowed ('z' was unexpected)"},
		{AdditionalProperties(keys), `Additional properties are not allowed ('a', 'b', "it's" were unexpected)`},
		{NotOfType(json.RawMessage(`1`), "object", "null"), "1 is not of type 'object', 'null'"},
		{NotOfType(json.RawMessage("{\"b\": 1,\n \"a\": [2, \"x\"]}"), "string"), `{"b": 1, "a": [2, "x"]} is not of type 'string'`},
		{NotOfType(json.RawMessage(`1e6`), "string"), "1e6 is not of type 'string'"},
		{OneLineJSON(json.RawMessage(`{"a":`)), `{"a":`},
		{OneLineJSON(json.RawMessage(`["a,b:\"c\\", {"k":[1,2]}]`)), `["a,b:\"c\\", {"k": [1, 2]}]`},
	} {
		if tc.got != tc.want {
			t.Errorf("got %s; want %s", tc.got, tc.want)
		}
	}
	if keys[0] != "b" {
		t.Errorf("AdditionalProperties sorted its argument in place: %v", keys)
	}
}

// FieldSchemaMessage is the validators' envelope Compute, Block Storage and Identity share, the value as
// Python's str() prints it: a string bare, anything else as the client sent it, in JSON.
func TestFieldSchemaMessage(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{`"abc"`, "Invalid input for field/attribute f. Value: abc. m"},
		{`"a\"b"`, `Invalid input for field/attribute f. Value: a"b. m`},
		{`""`, "Invalid input for field/attribute f. Value: . m"},
		{`5`, "Invalid input for field/attribute f. Value: 5. m"},
		{`null`, "Invalid input for field/attribute f. Value: null. m"},
		{`{"a":1}`, `Invalid input for field/attribute f. Value: {"a": 1}. m`},
		{` "x"`, "Invalid input for field/attribute f. Value: x. m"},
	} {
		if got := FieldSchemaMessage("f", json.RawMessage(tc.raw), "m"); got != tc.want {
			t.Errorf("FieldSchemaMessage(%s): %s; want %s", tc.raw, got, tc.want)
		}
	}
}
