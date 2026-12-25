package nova

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// booleanEnum is jsonschema's rendering of parameter_types.boolean's enum
// (nova/api/validation/parameter_types.py).
const booleanEnum = "[True, 'True', 'TRUE', 'true', '1', 'ON', 'On', 'on', 'YES', 'Yes', 'yes', " +
	"False, 'False', 'FALSE', 'false', '0', 'OFF', 'Off', 'off', 'NO', 'No', 'no']"

// TestServerActionSchemaBeforeLookupAndPolicy: every server action's body is checked against upstream's
// schema for the negotiated microversion before the server is looked up and before any rule is checked,
// as upstream's @validation.schema runs ahead of common.get_instance and context.can: another project's
// server and a reader both get the 400, with Nova's validator message
// (nova/api/validation/validators.py: "Invalid input for field/attribute <last path element>. Value:
// <instance>. <message>"). A body the schema allows goes on to the lookup (another project's server:
// 404).
func TestServerActionSchemaBeforeLookupAndPolicy(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	const f = "Invalid input for field/attribute "
	for _, tc := range []struct {
		version, body, message string // message "" for a body the schema allows
	}{
		{"2.90", `{"resize": {}}`, f + "resize. Value: {}. 'flavorRef' is a required property"},
		{"2.90", `{"resize": {"flavorRef": "x", "y": 1}}`,
			f + `resize. Value: {"flavorRef": "x", "y": 1}. Additional properties are not allowed ('y' was unexpected)`},
		{"2.90", `{"resize": {"flavorRef": true}}`, f + "flavorRef. Value: true. true is not of type 'string', 'integer'"},
		{"2.90", `{"resize": {"flavorRef": "x", "OS-DCF:diskConfig": "FAST"}}`,
			f + "OS-DCF:diskConfig. Value: FAST. 'FAST' is not one of ['AUTO', 'MANUAL']"},
		{"2.90", `{"resize": "x"}`, f + `resize. Value: x. "x" is not of type 'object'`},
		{"2.90", `{"resize": {"flavorRef": 1}}`, ""},
		{"2.90", `{"rebuild": {}}`, f + "rebuild. Value: {}. 'imageRef' is a required property"},
		{"2.90", `{"rebuild": {"imageRef": "x", "personality": []}}`,
			f + `rebuild. Value: {"imageRef": "x", "personality": []}. Additional properties are not allowed ('personality' was unexpected)`},
		{"2.56", `{"rebuild": {"imageRef": "x", "personality": []}}`, ""},
		{"2.90", `{"rebuild": {"imageRef": "x", "preserve_ephemeral": "maybe"}}`,
			f + "preserve_ephemeral. Value: maybe. 'maybe' is not one of " + booleanEnum},
		{"2.90", `{"createImage": {}}`, f + "createImage. Value: {}. 'name' is a required property"},
		{"2.90", `{"createImage": {"name": ""}}`, f + "name. Value: . '' should be non-empty"},
		{"2.90", `{"addSecurityGroup": {"name": ""}}`, f + "name. Value: . '' should be non-empty"},
		{"2.73", `{"lock": {"locked_reason": "` + strings.Repeat("x", 256) + `"}}`,
			f + "locked_reason. Value: " + strings.Repeat("x", 256) + ". '" + strings.Repeat("x", 256) + "' is too long"},
		{"2.90", `{"changePassword": {}}`, f + "changePassword. Value: {}. 'adminPass' is a required property"},
		{"2.90", `{"createBackup": {"rotation": 1}}`, f + `createBackup. Value: {"rotation": 1}. 'name' is a required property`},
		{"2.90", `{"createBackup": {"name": "b", "backup_type": "daily", "rotation": "x"}}`,
			f + "rotation. Value: x. 'x' does not match '^[0-9]*$'"},
		{"2.90", `{"createBackup": {"name": "b", "backup_type": "daily", "rotation": -1}}`,
			f + "rotation. Value: -1. -1 is less than the minimum of 0"},
		{"2.90", `{"evacuate": {"host": "bad host"}}`, f + "host. Value: bad host. 'bad host' does not match '^[a-zA-Z0-9-._]*$'"},
		{"2.90", `{"os-resetState": {"state": "x"}}`, f + "state. Value: x. 'x' is not one of ['active', 'error']"},
		{"2.90", `{"os-resetState": {}}`, f + "os-resetState. Value: {}. 'state' is a required property"},
		{"2.90", `{"addSecurityGroup": {}}`, f + "addSecurityGroup. Value: {}. 'name' is a required property"},
		{"2.90", `{"removeSecurityGroup": {"name": 5}}`, f + "name. Value: 5. 5 is not of type 'string'"},
		{"2.90", `{"os-migrateLive": {"host": null}}`,
			f + `os-migrateLive. Value: {"host": null}. 'block_migration' is a required property`},
		{"2.24", `{"os-migrateLive": {"block_migration": false, "host": null}}`,
			f + `os-migrateLive. Value: {"block_migration": false, "host": null}. 'disk_over_commit' is a required property`},
		{"2.30", `{"os-migrateLive": {"block_migration": "maybe", "host": null}}`,
			f + "block_migration. Value: maybe. 'maybe' is not one of " + booleanEnum[:len(booleanEnum)-1] + ", 'auto']"},
		{"2.30", `{"os-migrateLive": {"block_migration": "auto", "host": null, "force": true}}`, ""},
		{"2.13", `{"evacuate": {}}`, f + "evacuate. Value: {}. 'onSharedStorage' is a required property"},
		{"2.90", `{"evacuate": {"force": true}}`,
			f + `evacuate. Value: {"force": true}. Additional properties are not allowed ('force' was unexpected)`},
		{"2.29", `{"evacuate": {"force": true}}`, ""},
		{"2.56", `{"migrate": {"x": 1}}`, f + `migrate. Value: {"x": 1}. Additional properties are not allowed ('x' was unexpected)`},
		{"2.55", `{"migrate": {"x": 1}}`, ""},
		{"2.90", `{"rescue": {"x": 1}}`, f + `rescue. Value: {"x": 1}. Additional properties are not allowed ('x' was unexpected)`},
		{"2.77", `{"unshelve": {}}`, f + "unshelve. Value: {}. 'availability_zone' is a required property"},
		{"2.77", `{"unshelve": null}`, ""},
		{"2.76", `{"unshelve": {}}`, ""},
		{"2.73", `{"lock": {"locked_reason": 5}}`, f + "locked_reason. Value: 5. 5 is not of type 'string'"},
		{"2.72", `{"lock": {"x": 1}}`, ""},
		{"2.90", `{"os-getConsoleOutput": {"x": 1}}`,
			f + `os-getConsoleOutput. Value: {"x": 1}. Additional properties are not allowed ('x' was unexpected)`},
		{"2.90", `{"os-getConsoleOutput": null}`, f + "os-getConsoleOutput. Value: null. null is not of type 'object'"},
		{"2.90", `{"reboot": {}}`, f + "reboot. Value: {}. 'type' is a required property"},
		{"2.90", `{"reboot": {"type": "FAST"}}`,
			f + "type. Value: FAST. 'FAST' is not one of ['HARD', 'Hard', 'hard', 'SOFT', 'Soft', 'soft']"},
		{"2.90", `{"suspend": {"anything": 1}}`, ""},
		// The legacy console actions (remote_consoles.py, schemas/remote_consoles.py).
		{"2.5", `{"os-getVNCConsole": {}}`, f + "os-getVNCConsole. Value: {}. 'type' is a required property"},
		{"2.5", `{"os-getVNCConsole": {"type": "spice-html5"}}`,
			f + "type. Value: spice-html5. 'spice-html5' is not one of ['novnc', 'xvpvnc']"},
		{"2.5", `{"os-getSPICEConsole": {"type": "novnc"}}`, f + "type. Value: novnc. 'novnc' is not one of ['spice-html5']"},
		{"2.5", `{"os-getSPICEConsole": {}}`, f + "os-getSPICEConsole. Value: {}. 'type' is a required property"},
		{"2.5", `{"os-getSerialConsole": {"type": "serial", "x": 1}}`,
			f + `os-getSerialConsole. Value: {"type": "serial", "x": 1}. Additional properties are not allowed ('x' was unexpected)`},
		{"2.5", `{"os-getVNCConsole": {"type": "xvpvnc"}}`, ""},
	} {
		for _, caller := range []struct{ project, roles string }{{polQ, "member"}, {polP, "reader"}} {
			h := novaHeaders(caller.project, caller.roles)
			h["X-OpenStack-Nova-API-Version"] = tc.version
			what := "at " + tc.version + " as a " + caller.roles + " of " + caller.project + ": " + tc.body
			code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", tc.body, h)
			switch {
			case tc.message != "":
				assertNovaFault(t, what, code, body, http.StatusBadRequest, "badRequest", tc.message)
			case caller.project == polQ && code != http.StatusNotFound:
				t.Errorf("%s: %d %s; want the lookup's 404", what, code, body)
			case code == http.StatusBadRequest:
				t.Errorf("%s: %d %s; the schema allows this body", what, code, body)
			}
		}
	}
}

// TestServerListQueryBeforeAllTenantsRule: a listing's query filters are checked before its
// get_all_tenants rule, as upstream's query_schema runs before context.can (servers.py index/detail,
// schemas/servers.py index_query): a malformed changes-since is the 400 even for a caller the rule
// refuses.
func TestServerListQueryBeforeAllTenantsRule(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	for _, path := range []string{"/v2.1/servers", "/v2.1/servers/detail"} {
		code, body := doReq(engine, http.MethodGet, path+"?all_tenants=1&changes-since=garbage", "", novaHeaders(polP, "member"))
		if code != http.StatusBadRequest {
			t.Errorf("GET %s?all_tenants=1&changes-since=garbage as a member: %d %s; want 400", path, code, body)
		}
	}
}

// TestRemoteConsoleBelowItsMicroversion: POST /servers/{id}/remote-consoles exists from 2.6
// (remote_consoles.py create, @wsgi.api_version("2.6")); below, upstream answers 404 before anything
// else, as it answers the legacy actions above 2.5.
func TestRemoteConsoleBelowItsMicroversion(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	for _, version := range []string{"2.1", "2.5"} {
		h := novaHeaders(polP, "member")
		h["X-OpenStack-Nova-API-Version"] = version
		code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/remote-consoles",
			`{"remote_console": {"protocol": "vnc", "type": "novnc"}}`, h)
		assertNovaFault(t, "remote-consoles at "+version, code, body, http.StatusNotFound, "itemNotFound",
			"The resource could not be found.")
	}
}

// TestServerGroupMalformedIDIs404: a server group id that is no uuid names no group, 404 on show and
// delete alike, as upstream's (instance_group.py get_by_uuid → InstanceGroupNotFound). Bound as given it
// is a uuid cast error on PostgreSQL, a 500; SQLite compares it as text and cannot show that.
func TestServerGroupMalformedIDIs404(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		code, body := doReq(engine, method, "/v2.1/os-server-groups/not-a-uuid", "", novaHeaders(polP, "member"))
		if code != http.StatusNotFound {
			t.Errorf("%s /v2.1/os-server-groups/not-a-uuid: %d %s; want 404", method, code, body)
		}
	}
}

// TestUUIDFormsNameTheirResource: a server group, a server migration and a deleted server's history
// named by another form of their uuid — the urn form, upper case — are the resource the canonical form
// names: the id is bound as google/uuid parses it, never as given, which PostgreSQL's uuid input refuses
// for the urn form (a 500).
func TestUUIDFormsNameTheirResource(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	for _, form := range []func(string) string{
		func(id string) string { return "urn:uuid:" + id },
		strings.ToUpper,
	} {
		for _, path := range []string{
			"/v2.1/os-server-groups/" + form(polGroup),
			"/v2.1/servers/" + polServer + "/migrations/" + form(polMig),
		} {
			code, body := doReq(engine, http.MethodGet, path, "", novaHeaders(polP, "admin"))
			if code != http.StatusOK {
				t.Errorf("GET %s: %d %s; want 200", path, code, body)
			}
		}
	}
	// A deleted server's history, read by its id from 2.21 (diagnostics.go).
	if _, err := testPool.Exec(t.Context(), `INSERT INTO instance_actions (instance_id, action, request_id, user_id, project_id, message)
		VALUES ($1, 'delete', 'req-spec039-gone', $2, $3, 'seeded')`, polGone, polU, polP); err != nil {
		t.Fatalf("seeding the deleted server's history: %v", err)
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(context.Background(), "DELETE FROM instance_actions WHERE instance_id = $1", polGone)
	})
	h := novaHeaders(polP, "member")
	h["X-OpenStack-Nova-API-Version"] = "2.21"
	path := "/v2.1/servers/urn:uuid:" + polGone + "/os-instance-actions"
	if code, body := doReq(engine, http.MethodGet, path, "", h); code != http.StatusOK {
		t.Errorf("GET %s at 2.21: %d %s; want 200", path, code, body)
	}
}

// TestEveryServedActionHasItsSchema: every key the action route serves either has its schema in
// serverActionSchemas or is one whose upstream schema allows any value (`{'<key>': {}}`), so a newly served
// action cannot skip the check unnoticed.
func TestEveryServedActionHasItsSchema(t *testing.T) {
	anyValue := map[string]bool{ // upstream's schema for these is {'<key>': {}}
		"suspend": true, "resume": true, "pause": true, "unpause": true, "shelve": true, "shelveOffload": true,
		"confirmResize": true, "revertResize": true, "restore": true, "forceDelete": true, "os-start": true,
		"os-stop": true, "unlock": true, "os-getRDPConsole": true,
	}
	for action := range serverActionRules {
		if _, ok := serverActionSchemas[action]; ok == anyValue[action] {
			t.Errorf("%s: schema in serverActionSchemas %v, any value %v; want exactly one", action, ok, anyValue[action])
		}
	}
	for action := range serverActionSchemas {
		if _, served := serverActionRules[action]; !served {
			t.Errorf("%s has a schema but is not served", action)
		}
	}
}

// TestResizeTakesAnIntegerFlavorRef: upstream's resize schema allows flavorRef as a string or an integer
// (parameter_types.flavor_ref); an integer names the flavor as its string form does.
func TestResizeTakesAnIntegerFlavorRef(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	const numbered = "03900000-0000-4000-8000-000000000224"
	if _, err := testPool.Exec(t.Context(),
		"INSERT INTO flavors (id, name, vcpus, ram_mb, disk_gb, is_public) VALUES ($1, '39042', 2, 1024, 2, true)", numbered); err != nil {
		t.Fatalf("seeding the numbered flavor: %v", err)
	}
	t.Cleanup(func() { _, _ = testPool.Exec(context.Background(), "DELETE FROM flavors WHERE id = $1", numbered) })

	code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action",
		`{"resize": {"flavorRef": 39042}}`, novaHeaders(polP, "member"))
	if code != http.StatusAccepted {
		t.Fatalf("resize with an integer flavorRef: %d %s; want 202", code, body)
	}
	var flavor string
	if err := testPool.QueryRow(t.Context(), "SELECT flavor_id::text FROM instances WHERE id = $1", polServer).Scan(&flavor); err != nil || flavor != numbered {
		t.Errorf("flavor after the resize: %s (%v); want %s", flavor, err, numbered)
	}
}

// TestResizeToAnUnknownFlavor: a resize naming no flavor is the request's fault, 400 with
// FlavorNotFound's text (servers.py:1200-1210 maps it to HTTPBadRequest; exception.py:1207), and the
// server keeps its flavor.
func TestResizeToAnUnknownFlavor(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	for _, ref := range []string{"spec039-no-such-flavor", polGone} {
		seedNovaPolicyFixtures(t)
		code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action",
			`{"resize": {"flavorRef": "`+ref+`"}}`, novaHeaders(polP, "member"))
		assertNovaFault(t, "resize to "+ref, code, body, http.StatusBadRequest, "badRequest", "Flavor "+ref+" could not be found.")
	}
}
