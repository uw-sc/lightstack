package neutron

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// SPEC-039 FR-005, contracts/network-policy.md §1.3: a write — update or delete — looks its resource up
// as upstream's plugin query does, with the resource's read scope, and the policy hook then answers 403
// when the caller passes the resource's get_* rule and 404 when not (pecan_wsgi/hooks/
// policy_enforcement.py:126-146). A resource the read scope does not return is the plugin's 404. The
// persona matrix (policy_routes_test.go) keeps every resource in the callers' project; these are the
// cases across projects: shared and external resources, and the network_owner (X(net)) rules.
func TestNeutronCrossProjectWrites(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	p, q := createTestProject(t, "spec039-cross-p"), createTestProject(t, "spec039-cross-q")
	octet := rand.IntN(250)
	cidr := func(third int) string { return fmt.Sprintf("10.%d.%d.0/24", third, octet) }

	sharedNet := seedExternalNetwork(t, "spec039-cross-shared-"+uuid.NewString()[:6], p, true, false)
	externalNet := seedExternalNetwork(t, "spec039-cross-ext-"+uuid.NewString()[:6], p, false, true)
	privateNet := seedExternalNetwork(t, "spec039-cross-private-"+uuid.NewString()[:6], p, false, false)
	for _, n := range []string{sharedNet, externalNet, privateNet} {
		t.Cleanup(func() { mustExec(t, "DELETE FROM ports WHERE network_id = $1", n) })
	}
	sharedSubnet := seedSubnetOf(t, sharedNet, p, cidr(41))
	externalSubnet := seedSubnetOf(t, externalNet, p, cidr(42))
	privateSubnet := seedSubnetOf(t, privateNet, p, cidr(43))
	foreignSubnet := seedSubnetOf(t, privateNet, q, cidr(44)) // q's subnet on p's network

	foreignPort := seedPortOf(t, privateNet, q, fmt.Sprintf("fa:16:3e:41:%02x:01", octet)) // q's port on p's network
	sharedPort := seedPortOf(t, sharedNet, p, fmt.Sprintf("fa:16:3e:41:%02x:02", octet))   // p's port on p's shared network

	sharedQoS, privateQoS := uuid.NewString(), uuid.NewString()
	sharedRule, privateRule := uuid.NewString(), uuid.NewString()
	sharedScope, sharedPool := uuid.NewString(), uuid.NewString()
	mustExec(t, `INSERT INTO qos_policies (id, project_id, name, shared) VALUES ($1, $3, 'spec039-cross-shared', true),
		($2, $3, 'spec039-cross-private', false)`, sharedQoS, privateQoS, p)
	mustExec(t, `INSERT INTO qos_bandwidth_limit_rules (id, qos_policy_id, max_kbps, direction)
		VALUES ($1, $2, 500, 'egress'), ($3, $4, 500, 'egress')`, sharedRule, sharedQoS, privateRule, privateQoS)
	mustExec(t, `INSERT INTO address_scopes (id, project_id, name, ip_version, shared) VALUES ($1, $2, 'spec039-cross', 4, true)`,
		sharedScope, p)
	mustExec(t, `INSERT INTO subnet_pools (id, project_id, name, prefixes, shared) VALUES ($1, $2, 'spec039-cross', $3, true)`,
		sharedPool, p, []string{fmt.Sprintf("10.%d.0.0/16", 200+octet%50)})
	t.Cleanup(func() {
		mustExec(t, "DELETE FROM qos_bandwidth_limit_rules WHERE qos_policy_id IN ($1, $2)", sharedQoS, privateQoS)
		mustExec(t, "DELETE FROM qos_policies WHERE id IN ($1, $2)", sharedQoS, privateQoS)
		mustExec(t, "DELETE FROM address_scopes WHERE id = $1", sharedScope)
		mustExec(t, "DELETE FROM subnet_pools WHERE id = $1", sharedPool)
	})

	member := func(project string) map[string]string {
		return map[string]string{"X-Test-Project": project, "X-Test-Roles": "member"}
	}
	manager := map[string]string{"X-Test-Project": q, "X-Test-Roles": "manager"}
	forbidden := func(rule string) map[string]any {
		return npWrapped("PolicyNotAuthorized", "rule:"+rule+" is disallowed by policy")
	}
	hidden := npWrapped("HTTPNotFound", npHidden)
	missing := func(kind string) map[string]any { return map[string]any{"type": kind} }

	cases := []struct {
		name         string
		method, path string
		body         string
		caller       map[string]string
		status       int
		want         map[string]any // the whole body; only "type" for the plugin's own 404
	}{
		{"another project's shared network, update", http.MethodPut, "/v2.0/networks/" + sharedNet,
			`{"network":{"name":"x"}}`, member(q), http.StatusForbidden, forbidden("update_network")},
		{"another project's shared network, delete", http.MethodDelete, "/v2.0/networks/" + sharedNet,
			"", member(q), http.StatusForbidden, forbidden("delete_network")},
		{"another project's external network, update", http.MethodPut, "/v2.0/networks/" + externalNet,
			`{"network":{"name":"x"}}`, member(q), http.StatusForbidden, forbidden("update_network")},
		{"another project's external network, delete", http.MethodDelete, "/v2.0/networks/" + externalNet,
			"", member(q), http.StatusForbidden, forbidden("delete_network")},
		{"another project's private network, update", http.MethodPut, "/v2.0/networks/" + privateNet,
			`{"network":{"name":"x"}}`, member(q), http.StatusNotFound, missing("NetworkNotFound")},
		{"another project's private network, delete", http.MethodDelete, "/v2.0/networks/" + privateNet,
			"", member(q), http.StatusNotFound, missing("NetworkNotFound")},

		{"a subnet on another project's shared network, update", http.MethodPut, "/v2.0/subnets/" + sharedSubnet,
			`{"subnet":{"name":"x"}}`, member(q), http.StatusForbidden, forbidden("update_subnet")},
		{"a subnet on another project's shared network, delete", http.MethodDelete, "/v2.0/subnets/" + sharedSubnet,
			"", member(q), http.StatusForbidden, forbidden("delete_subnet")},
		{"a subnet on another project's external network, update", http.MethodPut, "/v2.0/subnets/" + externalSubnet,
			`{"subnet":{"name":"x"}}`, member(q), http.StatusForbidden, forbidden("update_subnet")},
		{"a subnet on another project's private network, delete", http.MethodDelete, "/v2.0/subnets/" + privateSubnet,
			"", member(q), http.StatusNotFound, missing("SubnetNotFound")},
		{"the network owner updates another project's subnet on it (member(net))", http.MethodPut, "/v2.0/subnets/" + foreignSubnet,
			`{"subnet":{"name":"spec039-cross-renamed"}}`, member(p), http.StatusOK, nil},
		{"a subnet on another project's shared network, create", http.MethodPost, "/v2.0/subnets",
			`{"subnet":{"network_id":"` + sharedNet + `","cidr":"` + cidr(45) + `","ip_version":4}}`, member(q),
			http.StatusForbidden, forbidden("create_subnet")},
		{"a subnet on another project's external network, create", http.MethodPost, "/v2.0/subnets",
			`{"subnet":{"network_id":"` + externalNet + `","cidr":"` + cidr(46) + `","ip_version":4}}`, member(q),
			http.StatusForbidden, forbidden("create_subnet")},

		{"the network owner updates another project's port on it", http.MethodPut, "/v2.0/ports/" + foreignPort,
			`{"port":{"name":"x"}}`, member(p), http.StatusForbidden, forbidden("update_port")},
		{"a port on another project's shared network, update", http.MethodPut, "/v2.0/ports/" + sharedPort,
			`{"port":{"name":"x"}}`, member(q), http.StatusNotFound, missing("PortNotFound")},
		{"a port on another project's shared network, delete", http.MethodDelete, "/v2.0/ports/" + sharedPort,
			"", member(q), http.StatusNotFound, missing("PortNotFound")},
		{"the network owner deletes another project's port on it (2026.1's delete_port)", http.MethodDelete, "/v2.0/ports/" + foreignPort,
			"", member(p), http.StatusNoContent, nil},

		{"another project's shared QoS policy, update", http.MethodPut, "/v2.0/qos/policies/" + sharedQoS,
			`{"policy":{"description":"x"}}`, manager, http.StatusForbidden, forbidden("update_policy")},
		{"another project's shared QoS policy, delete", http.MethodDelete, "/v2.0/qos/policies/" + sharedQoS,
			"", manager, http.StatusForbidden, forbidden("delete_policy")},
		{"another project's private QoS policy, delete", http.MethodDelete, "/v2.0/qos/policies/" + privateQoS,
			"", manager, http.StatusNotFound, missing("QosPolicyNotFound")},
		{"a rule of another project's shared QoS policy, update", http.MethodPut,
			"/v2.0/qos/policies/" + sharedQoS + "/bandwidth_limit_rules/" + sharedRule,
			`{"bandwidth_limit_rule":{"max_kbps":1000}}`, manager, http.StatusNotFound, hidden},
		{"a rule of another project's shared QoS policy, delete", http.MethodDelete,
			"/v2.0/qos/policies/" + sharedQoS + "/bandwidth_limit_rules/" + sharedRule,
			"", manager, http.StatusNotFound, hidden},
		{"a rule of another project's private QoS policy, delete", http.MethodDelete,
			"/v2.0/qos/policies/" + privateQoS + "/bandwidth_limit_rules/" + privateRule,
			"", manager, http.StatusNotFound, missing("QosPolicyNotFound")},

		{"another project's shared address scope, update", http.MethodPut, "/v2.0/address-scopes/" + sharedScope,
			`{"address_scope":{"name":"x"}}`, member(q), http.StatusForbidden, forbidden("update_address_scope")},
		{"another project's shared address scope, delete", http.MethodDelete, "/v2.0/address-scopes/" + sharedScope,
			"", member(q), http.StatusForbidden, forbidden("delete_address_scope")},
		{"another project's shared subnet pool, update", http.MethodPut, "/v2.0/subnetpools/" + sharedPool,
			`{"subnetpool":{"name":"x"}}`, member(q), http.StatusForbidden, forbidden("update_subnetpool")},
		{"another project's shared subnet pool, delete", http.MethodDelete, "/v2.0/subnetpools/" + sharedPool,
			"", member(q), http.StatusForbidden, forbidden("delete_subnetpool")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := doJSONReq(r, tc.method, tc.path, tc.body, tc.caller)
			if code != tc.status {
				t.Fatalf("%s %s: %d %s; want %d", tc.method, tc.path, code, body, tc.status)
			}
			kind, pluginNotFound := tc.want["type"].(string)
			switch {
			case tc.want == nil:
			case pluginNotFound:
				assertNeutronShape(t, neutronError(t, body), kind)
			default:
				var got map[string]any
				if err := json.Unmarshal([]byte(body), &got); err != nil || !reflect.DeepEqual(got, tc.want) {
					t.Errorf("body %s; want %v", body, tc.want)
				}
			}
		})
	}
}

// TestNeutronSharedAddressScopeReadable: get_address_scope is ADMIN or PROJECT_READER or
// rule:shared_address_scopes (conf/policies/address_scope.py): another project's shared scope is listed
// and shown to every caller, its private one to none.
func TestNeutronSharedAddressScopeReadable(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	p, q := createTestProject(t, "spec039-scope-p"), createTestProject(t, "spec039-scope-q")
	shared, private := uuid.NewString(), uuid.NewString()
	mustExec(t, `INSERT INTO address_scopes (id, project_id, name, ip_version, shared)
		VALUES ($1, $3, 'spec039-scope-shared', 4, true), ($2, $3, 'spec039-scope-private', 4, false)`, shared, private, p)
	t.Cleanup(func() { mustExec(t, "DELETE FROM address_scopes WHERE id IN ($1, $2)", shared, private) })
	hdr := map[string]string{"X-Test-Project": q, "X-Test-Roles": "reader"}

	code, body := doReq(r, http.MethodGet, "/v2.0/address-scopes", hdr)
	var list struct {
		Scopes []struct {
			ID string `json:"id"`
		} `json:"address_scopes"`
	}
	if err := json.Unmarshal([]byte(body), &list); code != http.StatusOK || err != nil {
		t.Fatalf("list: %d %s", code, body)
	}
	listed := func(id string) bool {
		return slices.ContainsFunc(list.Scopes, func(s struct {
			ID string `json:"id"`
		}) bool {
			return s.ID == id
		})
	}
	if !listed(shared) || listed(private) {
		t.Errorf("listed shared %v, private %v; want true, false", listed(shared), listed(private))
	}
	if code, body := doReq(r, http.MethodGet, "/v2.0/address-scopes/"+shared, hdr); code != http.StatusOK {
		t.Errorf("show the shared scope: %d %s; want 200", code, body)
	}
	if code, body := doReq(r, http.MethodGet, "/v2.0/address-scopes/"+private, hdr); code != http.StatusNotFound {
		t.Errorf("show the private scope: %d %s; want 404", code, body)
	}
}

// seedSubnetOf seeds a subnet of project on network, without pools or DHCP.
func seedSubnetOf(t *testing.T, network, project, cidr string) string {
	t.Helper()
	id := uuid.NewString()
	mustExec(t, `INSERT INTO subnets (id, name, network_id, project_id, cidr, ip_version, enable_dhcp)
		VALUES ($1, 'spec039-cross', $2, $3, $4, 4, false)`, id, network, project, cidr)
	t.Cleanup(func() { mustExec(t, "DELETE FROM subnets WHERE id = $1", id) })
	return id
}

// seedPortOf seeds an unbound port of project on network, without addresses.
func seedPortOf(t *testing.T, network, project, mac string) string {
	t.Helper()
	id := uuid.NewString()
	mustExec(t, `INSERT INTO ports (id, name, network_id, project_id, mac_address, status, fixed_ips)
		VALUES ($1, 'spec039-cross', $2, $3, $4, 'DOWN', '[]'::jsonb)`, id, network, project, mac)
	return id
}

// TestNeutronMeteringLabelRulesOfSharedLabelHidden: get_metering_label_rule is ADMIN_OR_PROJECT_READER,
// no shared clause (conf/policies/metering.py): the rules of another project's shared label are not
// listed, as the label itself is not; and the label is the plugin's MeteringLabelNotFound to show, its
// query being the project's (metering_db.py _get_metering_label).
func TestNeutronMeteringLabelRulesOfSharedLabelHidden(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	p, q := createTestProject(t, "spec039-mlr-p"), createTestProject(t, "spec039-mlr-q")
	label, rule := uuid.NewString(), uuid.NewString()
	mustExec(t, `INSERT INTO metering_labels (id, name, project_id, shared) VALUES ($1, 'spec039-mlr', $2, true)`, label, p)
	mustExec(t, `INSERT INTO metering_label_rules (id, metering_label_id, remote_ip_prefix) VALUES ($1, $2, '10.39.0.0/16')`, rule, label)
	t.Cleanup(func() {
		mustExec(t, "DELETE FROM metering_label_rules WHERE id = $1", rule)
		mustExec(t, "DELETE FROM metering_labels WHERE id = $1", label)
	})
	for _, who := range []struct {
		project string
		listed  bool
	}{{q, false}, {p, true}} {
		code, body := doReq(r, http.MethodGet, "/v2.0/metering/metering-label-rules",
			map[string]string{"X-Test-Project": who.project, "X-Test-Roles": "reader"})
		var got struct {
			Rules []map[string]any `json:"metering_label_rules"`
		}
		if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil {
			t.Fatalf("list as %s: %d %s", who.project, code, body)
		}
		listed := slices.ContainsFunc(got.Rules, func(m map[string]any) bool { return m["id"] == rule })
		if listed != who.listed {
			t.Errorf("rule listed to project %s: %v; want %v", who.project, listed, who.listed)
		}
	}
	code, body := doReq(r, http.MethodGet, "/v2.0/metering/metering-labels/"+label,
		map[string]string{"X-Test-Project": q, "X-Test-Roles": "reader"})
	if code != http.StatusNotFound {
		t.Fatalf("show another project's shared label: %d %s; want 404", code, body)
	}
	assertNeutronShape(t, neutronError(t, body), "MeteringLabelNotFound")
}

// TestNeutronAutoAllocatedTopologyNoneProject: upstream reads the project "None", which clients send
// when they name none, as the caller's own (services/auto_allocate/db.py _validate), for every caller.
func TestNeutronAutoAllocatedTopologyNoneProject(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	p := createTestProject(t, "spec039-none-p")
	for _, roles := range []string{"member", "admin"} {
		code, body := doReq(r, http.MethodGet, "/v2.0/auto-allocated-topology/None",
			map[string]string{"X-Test-Project": p, "X-Test-Roles": roles})
		if code != http.StatusNotFound {
			t.Fatalf("GET the topology of project None as %s: %d %s; want the caller's own: 404, none allocated", roles, code, body)
		}
		assertNeutronShape(t, neutronError(t, body), "AutoAllocationFailure")
	}
}
