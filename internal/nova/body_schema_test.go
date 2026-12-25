package nova

import (
	"net/http"
	"testing"
)

// TestBodySchemaBeforePolicy: every Compute body route checks its body against upstream's schema for
// the negotiated microversion before its rule and before any lookup, as upstream's @validation.schema
// runs ahead of the handler's common.get_instance and context.can: a caller the rule refuses gets the
// 400, with Nova's validator message ("Invalid input for field/attribute <last path element>. Value:
// <instance>. <message>", the message alone for an error at the body itself). A server listing's query
// is checked ahead of its servers:index/detail rule the same way (schemas/servers.py index_query), and
// an unreadable all_tenants is upstream's 400 (common.py is_all_tenants), before its get_all_tenants
// rule.
func TestBodySchemaBeforePolicy(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	const f = "Invalid input for field/attribute "
	server := "/v2.1/servers/" + polServer
	for _, tc := range []struct {
		roles, version, method, path, body, message string
	}{
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", `{"server": 5}`, f + "server. Value: 5. 5 is not of type 'object'"},
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", `{}`, "'server' is a required property"},
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", ``, "None is not of type 'object'"},
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", `{"server":`, "Malformed request body"},
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", `{"server": {"name": "x"}}`,
			f + `server. Value: {"name": "x"}. 'flavorRef' is a required property`},
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", `{"server": {"name": "x", "flavorRef": "1", "networks": 5}}`,
			f + "networks. Value: 5. 5 is not valid under any of the given schemas"},
		{"reader", "2.36", http.MethodPost, "/v2.1/servers", `{"server": {"name": "x", "flavorRef": "1", "networks": [{"uuid": 5}]}}`,
			f + "uuid. Value: 5. 5 is not of type 'string'"},
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", `{"server": {"name": "x", "flavorRef": "1", "networks": "auto"}, "x": 1}`,
			"Additional properties are not allowed ('x' was unexpected)"},
		{"reader", "2.90", http.MethodPut, server, `{"server": {"bogus": 1}}`,
			f + `server. Value: {"bogus": 1}. Additional properties are not allowed ('bogus' was unexpected)`},
		{"reader", "2.90", http.MethodPost, server + "/metadata", `{"metadata": {"a/b": "x"}}`,
			f + `metadata. Value: {"a/b": "x"}. 'a/b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`},
		{"reader", "2.90", http.MethodPut, server + "/metadata", `{"meta": {}}`, "'metadata' is a required property"},
		{"reader", "2.90", http.MethodPut, server + "/tags", `{"tags": ["a,b"]}`, f + "0. Value: a,b. 'a,b' does not match '^[^,/]*$'"},
		{"member", "2.90", http.MethodPost, "/v2.1/flavors", `{"flavor": {"name": "f", "ram": 0, "vcpus": 1, "disk": 0}}`,
			f + "ram. Value: 0. 0 is less than the minimum of 1"},
		{"member", "2.90", http.MethodPost, "/v2.1/flavors/" + polFlavor + "/os-extra_specs", `{"extra_specs": {"k": []}}`,
			f + "k. Value: []. [] is not of type 'string', 'number'"},
		{"member", "2.90", http.MethodPut, "/v2.1/flavors/" + polFlavor + "/os-extra_specs/k", `{"k": "v", "j": "w"}`,
			`{"k": "v", "j": "w"} has too many properties`},
		{"member", "2.90", http.MethodPost, "/v2.1/flavors/" + polFlavor + "/action", `{"addTenantAccess": {}}`,
			f + "addTenantAccess. Value: {}. 'tenant' is a required property"},
		{"member", "2.90", http.MethodPost, "/v2.1/os-keypairs", `{"keypair": {"name": ""}}`, f + "name. Value: . '' should be non-empty"},
		{"member", "2.90", http.MethodPost, "/v2.1/os-keypairs", `{"keypair": {"name": "a!"}}`,
			f + `name. Value: a!. 'a!' does not match '^[_\\- a-zA-Z0-9]+$'`},
		{"reader", "2.90", http.MethodPost, "/v2.1/os-server-groups", `{"server_group": 5}`,
			f + "server_group. Value: 5. 5 is not of type 'object'"},
		{"reader", "2.63", http.MethodPost, "/v2.1/os-server-groups", `{"server_group": {"name": "g", "policies": ["x"]}}`,
			f + "0. Value: x. 'x' is not one of ['anti-affinity', 'affinity', 'soft-anti-affinity', 'soft-affinity']"},
		{"member", "2.90", http.MethodPost, server + "/migrations/" + polMig + "/action", `{"force_complete": {}}`,
			f + "force_complete. Value: {}. {} is not of type 'null'"},
		{"reader", "2.90", http.MethodPost, server + "/os-volume_attachments", `{"volumeAttachment": {}}`,
			f + "volumeAttachment. Value: {}. 'volumeId' is a required property"},
		{"reader", "2.90", http.MethodPost, server + "/os-interface", `{"interfaceAttachment": {"fixed_ips": []}}`,
			f + "fixed_ips. Value: []. [] should be non-empty"},
		{"member", "2.90", http.MethodPut, "/v2.1/os-quota-sets/" + polP, `{"quota_set": {"cores": "-2"}}`,
			f + "cores. Value: -2. -2 is less than the minimum of -1"},
		{"member", "2.90", http.MethodPost, "/v2.1/os-aggregates", `{"aggregate": {}}`,
			f + "aggregate. Value: {}. 'name' is a required property"},
		{"member", "2.90", http.MethodPut, "/v2.1/os-aggregates/" + polAgg, `{"aggregate": {}}`,
			f + "aggregate. Value: {}. {} is not valid under any of the given schemas"},
		{"member", "2.90", http.MethodPost, "/v2.1/os-aggregates/" + polAgg + "/action", `{"add_host": 5}`,
			f + "add_host. Value: 5. 5 is not of type 'object'"},
		{"nobody", "2.90", http.MethodGet, "/v2.1/servers?changes-since=garbage", ``,
			"Invalid input for query parameters changes-since. Value: garbage. 'garbage' is not a 'date-time'"},
		{"nobody", "2.90", http.MethodGet, "/v2.1/servers/detail?name=(", ``,
			"Invalid input for query parameters name. Value: (. '(' is not a 'regex'"},
		{"member", "2.90", http.MethodGet, "/v2.1/servers?all_tenants=maybe", ``,
			"Invalid input received: Unrecognized value 'maybe', acceptable values are: " +
				"'0', '1', 'f', 'false', 'n', 'no', 'off', 'on', 't', 'true', 'y', 'yes'"},
	} {
		h := novaHeaders(polP, tc.roles)
		h["X-OpenStack-Nova-API-Version"] = tc.version
		what := tc.method + " " + tc.path + " at " + tc.version + " as " + tc.roles + ": " + tc.body
		code, body := doReq(engine, tc.method, tc.path, tc.body, h)
		assertNovaFault(t, what, code, body, http.StatusBadRequest, "badRequest", tc.message)
	}
}

// TestBodySchemaAllowsWhatUpstreamAllows: a body upstream's schema allows goes on to the rule, so the
// caller the rule refuses gets its 403, not a 400: the schemas are no stricter than upstream's.
func TestBodySchemaAllowsWhatUpstreamAllows(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	server := "/v2.1/servers/" + polServer
	for _, tc := range []struct {
		roles, version, method, path, body string
	}{
		{"reader", "2.90", http.MethodPost, "/v2.1/servers",
			`{"server": {"name": "x", "flavorRef": 1, "networks": "auto", "min_count": "2", "metadata": {"k": "v"},
			  "block_device_mapping_v2": [{"boot_index": "0", "uuid": "abc", "source_type": "image", "volume_size": 1, "tag": "t"}]},
			  "os:scheduler_hints": {"group": "g", "anything": 1}}`},
		{"reader", "2.90", http.MethodPost, "/v2.1/servers", `{"server": {"name": "x", "flavorRef": "1"}}`},
		{"reader", "2.90", http.MethodPost, "/v2.1/os-server-groups", `{"server_group": {"name": "g", "policies": ["affinity"]}}`},
		{"reader", "2.90", http.MethodPut, server, `{"server": {"name": "y", "description": null, "hostname": "web-1"}}`},
		{"member", "2.90", http.MethodPost, "/v2.1/flavors", `{"flavor": {"name": "f", "ram": "512", "vcpus": 1, "disk": 0, "rxtx_factor": 1.5}}`},
		{"member", "2.90", http.MethodPost, "/v2.1/flavors/" + polFlavor + "/os-extra_specs", `{"extra_specs": {"hw:cpu": 2}}`},
		{"reader", "2.64", http.MethodPost, "/v2.1/os-server-groups", `{"server_group": {"name": "g", "policy": "affinity", "rules": {"max_server_per_host": 2}}}`},
		{"member", "2.90", http.MethodPut, "/v2.1/os-aggregates/" + polAgg, `{"aggregate": {"availability_zone": null}}`},
		{"member", "2.90", http.MethodPost, "/v2.1/os-aggregates/" + polAgg + "/action", `{"set_metadata": {"metadata": {"k": null}}}`},
	} {
		h := novaHeaders(polP, tc.roles)
		h["X-OpenStack-Nova-API-Version"] = tc.version
		if code, body := doReq(engine, tc.method, tc.path, tc.body, h); code != http.StatusForbidden {
			t.Errorf("%s %s at %s as %s: %d %s; want the rule's 403", tc.method, tc.path, tc.version, tc.roles, code, body)
		}
	}
}
