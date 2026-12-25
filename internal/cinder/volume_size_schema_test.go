package cinder

import (
	"net/http"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// A volume create's size and os-extend's body are checked as upstream's schemas check them
// (api/schemas/volumes.py create, volume_actions.py extend; parameter_types.volume_size: type
// integer or string — create adds null —, pattern ^[0-9]+$, minimum 1, maximum 2147483647; a string
// converted before the bounds, validators.py _SchemaValidator), first error first, before the lookup
// and the policy. A create with no size and no source to take one from is refused by the volume API
// (create_volume.py _extract_size validate_int). The "Value:" is a string bare, anything else as sent,
// as Python's str() prints it; jsonschema's message quotes a value as sent (FR-014).
func TestCinderVolumeSizeSchema(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	field := func(name, value, message string) string {
		return "Invalid input for field/attribute " + name + ". Value: " + value + ". " + message
	}
	action := "/v3/volumes/" + polVol + "/action"
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, tt := range []struct{ path, body, message string }{
			{"/v3/volumes", `{"volume": {"size": 1.5}}`, field("size", "1.5", "1.5 is not of type 'integer', 'string', 'null'")},
			{"/v3/volumes", `{"volume": {"size": true}}`, field("size", "true", "true is not of type 'integer', 'string', 'null'")},
			{"/v3/volumes", `{"volume": {"size": "abc"}}`, field("size", "abc", `"abc" does not match '^[0-9]+$'`)},
			{"/v3/volumes", `{"volume": {"size": 0}}`, field("size", "0", "0 is less than the minimum of 1")},
			{"/v3/volumes", `{"volume": {"size": "00"}}`, field("size", "00", "0 is less than the minimum of 1")},
			{"/v3/volumes", `{"volume": {"size": -5}}`, field("size", "-5", "-5 is less than the minimum of 1")},
			{"/v3/volumes", `{"volume": {}}`, "Invalid input received: Volume size 'None' must be an integer and greater than 0"},
			{"/v3/volumes", `{"volume": {"size": null}}`, "Invalid input received: Volume size 'None' must be an integer and greater than 0"},
			{action, `{"os-extend": {"new_size": 1.5}}`, field("new_size", "1.5", "1.5 is not of type 'integer', 'string'")},
			{action, `{"os-extend": {"new_size": null}}`, field("new_size", "null", "null is not of type 'integer', 'string'")},
			{action, `{"os-extend": {"new_size": "2x"}}`, field("new_size", "2x", `"2x" does not match '^[0-9]+$'`)},
			{action, `{"os-extend": {"new_size": 0}}`, field("new_size", "0", "0 is less than the minimum of 1")},
			{action, `{"os-extend": {}}`, field("os-extend", "{}", "'new_size' is a required property")},
			{action, `{"os-extend": {"new_size": 2, "x": 1}}`,
				field("os-extend", `{"new_size": 2, "x": 1}`, "Additional properties are not allowed ('x' was unexpected)")},
			{action, `{"os-extend": {"new_size": "x", "y": 1}}`, field("new_size", "x", `"x" does not match '^[0-9]+$'`)},
			{action, `{"os-extend": 1}`, field("os-extend", "1", "1 is not of type 'object'")},
		} {
			seedPolicyFixtures(t)
			code, raw := doReq(engine, http.MethodPost, tt.path, tt.body, polHeaders("member"))
			assertCinderFault(t, entry+" "+tt.body, code, raw, http.StatusBadRequest, "badRequest", tt.message)
		}
		// The schema answers before the policy: a reader, refused by both rules, gets the 400.
		seedPolicyFixtures(t)
		code, raw := doReq(engine, http.MethodPost, action, `{"os-extend": {"new_size": "2x"}}`, polHeaders("reader"))
		assertCinderFault(t, entry+" os-extend as a reader", code, raw, http.StatusBadRequest, "badRequest",
			field("new_size", "2x", `"2x" does not match '^[0-9]+$'`))
		// A string of digits is a size.
		seedPolicyFixtures(t)
		if code, raw := doReq(engine, http.MethodPost, action, `{"os-extend": {"new_size": "002"}}`, polHeaders("member")); code != http.StatusAccepted {
			t.Errorf("%s os-extend to \"002\": %d %s; want 202", entry, code, raw)
		}
	}
}

// An extend to a size that is not larger is refused by the volume API before the volume's status is
// looked at (volume/api.py _extend: InvalidInput, 400).
func TestCinderExtendNotLarger(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, size := range []string{"1", `"1"`} {
			seedPolicyFixtures(t)
			code, raw := doReq(engine, http.MethodPost, "/v3/volumes/"+polVol+"/action",
				`{"os-extend": {"new_size": `+size+`}}`, polHeaders("member"))
			assertCinderFault(t, entry+" extend to "+size, code, raw, http.StatusBadRequest, "badRequest",
				"Invalid input received: New size for extend must be greater than current size. (current: 1, extended: 1).")
		}
	}
}
