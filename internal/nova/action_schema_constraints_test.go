package nova

import (
	"net/http"
	"strings"
	"testing"
)

// TestActionSchemaConstraints: the constraints of upstream's action schemas Lightstack checks beyond a
// property's type — parameter_types.metadata's key pattern and value type and length (createImage,
// createBackup, rebuild), rebuild's description, key_name, user_data, trusted_image_certificates and
// hostname — and Nova's validator's reading of them: a numeric string meets minimum as the number it
// spells (validators.py _number_from_str, _validate_minimum), and a number without a fraction, 10.0,
// is an integer (draft 2020-12). Each is 400 for a reader of the server's project, before any rule.
func TestActionSchemaConstraints(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	const f = "Invalid input for field/attribute "
	long := strings.Repeat("x", 256)
	for _, tc := range []struct {
		version, body, message string // message "" for a body the schema allows
	}{
		{"2.90", `{"os-getConsoleOutput": {"length": "-2"}}`, f + "length. Value: -2. -2 is less than the minimum of -1"},
		{"2.90", `{"os-getConsoleOutput": {"length": 10.0}}`, ""},
		{"2.90", `{"createBackup": {"name": "b", "backup_type": "daily", "rotation": 2.0}}`, ""},
		{"2.90", `{"resize": {"flavorRef": 1.0}}`, ""},
		{"2.90", `{"createImage": {"name": "x", "metadata": {"k": 1}}}`, f + "k. Value: 1. 1 is not of type 'string'"},
		{"2.90", `{"createImage": {"name": "x", "metadata": {"a/b": "x"}}}`,
			f + `metadata. Value: {"a/b": "x"}. 'a/b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`},
		{"2.90", `{"createBackup": {"name": "b", "backup_type": "d", "rotation": 1, "metadata": {"k": "` + long + `"}}}`,
			f + "k. Value: " + long + ". '" + long + "' is too long"},
		{"2.90", `{"rebuild": {"imageRef": "x", "metadata": []}}`, f + "metadata. Value: []. [] is not of type 'object'"},
		{"2.19", `{"rebuild": {"imageRef": "x", "description": "` + long + `"}}`,
			f + "description. Value: " + long + ". '" + long + "' is too long"},
		{"2.54", `{"rebuild": {"imageRef": "x", "key_name": ""}}`, f + `key_name. Value: . '' is not valid under any of the given schemas`},
		{"2.54", `{"rebuild": {"imageRef": "x", "key_name": null}}`, ""},
		{"2.63", `{"rebuild": {"imageRef": "x", "trusted_image_certificates": []}}`,
			f + "trusted_image_certificates. Value: []. [] should be non-empty"},
		{"2.90", `{"rebuild": {"imageRef": "x", "hostname": "a"}}`,
			f + "hostname. Value: a. 'a' does not match '^[a-zA-Z0-9]+[a-zA-Z0-9-]*[a-zA-Z0-9]+$'"},
		{"2.56", `{"rebuild": {"imageRef": "x", "personality": [{"path": 5}]}}`, f + "path. Value: 5. 5 is not of type 'string'"},
	} {
		h := novaHeaders(polP, "reader")
		h["X-OpenStack-Nova-API-Version"] = tc.version
		what := "at " + tc.version + ": " + tc.body
		code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", tc.body, h)
		if tc.message != "" {
			assertNovaFault(t, what, code, body, http.StatusBadRequest, "badRequest", tc.message)
		} else if code == http.StatusBadRequest {
			t.Errorf("%s: %d %s; the schema allows this body", what, code, body)
		}
	}
	// user_data's maximum length: 65535 characters (servers.py rebuild_v257).
	h := novaHeaders(polP, "reader")
	h["X-OpenStack-Nova-API-Version"] = "2.57"
	userData := strings.Repeat("A", 65536)
	code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action",
		`{"rebuild": {"imageRef": "x", "user_data": "`+userData+`"}}`, h)
	assertNovaFault(t, "rebuild with 65536 characters of user_data", code, body, http.StatusBadRequest, "badRequest",
		f+"user_data. Value: "+userData+". '"+userData+"' is too long")
}
