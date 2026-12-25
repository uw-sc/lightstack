package neutron

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// SPEC-039 US4a (T062), FR-017, FR-017a: Network's field-level rules (contracts/network-policy.md §3)
// and the §5 rows that change behaviour beyond a route's persona, as member, manager and
// administrator of the fixtures' project (and a service caller where a rule names it), under both
// releases. A refused request answers 403 PolicyNotAuthorized naming the whole left-nested match rule,
// built as §1.4 says from the attributes the body sets, in §3.2's order; an allowed one succeeds.
//
// Covered elsewhere and not repeated here: the route personas of §5 — agent-scheduler reads (403
// before any lookup), QoS policy and bandwidth-limit rule writes (manager), metering writes (manager),
// agents and IP availability of the own project, another project's quotas (§2.8) and auto-allocated
// topology — are policy_routes_test.go's (TestNeutronRoutePersonas, TestNeutronListsFilterNeverRefuse,
// TestNeutronQuotaOtherProject, TestNeutronAutoAllocatedTopologyOtherProject,
// TestNeutronAgentReadsRefuseUnknownIDs).

// frFix is policy_routes_test.go's fixtures plus what the field rules need of another project q: a
// shared network with a subnet, a port of the callers' project p on it, and a shared metering label.
type frFix struct {
	*npFix
	qShared, qSubnet, qPort, qLabel string
}

func newFRFix(t *testing.T) *frFix {
	t.Helper()
	f := newNPFix(t)
	x := &frFix{npFix: f, qPort: uuid.NewString(), qLabel: uuid.NewString()}
	x.qShared = seedExternalNetwork(t, "spec039-fr-shared-"+x.qPort[:6], f.q, true, false)
	gateway := f.ip(36, 1)
	x.qSubnet = seedSubnet(t, x.qShared, "spec039-fr-shared", f.ip(36, 0)+"/24", &gateway, 4, false)
	storeTestPools(t, x.qSubnet, [2]string{f.ip(36, 10), f.ip(36, 50)})
	mustExec(t, `INSERT INTO metering_labels (id, name, project_id, shared) VALUES ($1, 'spec039-fr-shared-label', $2, true)`,
		x.qLabel, f.q)
	t.Cleanup(func() { mustExec(t, "DELETE FROM metering_labels WHERE id = $1", x.qLabel) })
	// p's ports on q's shared network go before the network does.
	t.Cleanup(func() { f.exec(t, f.wipe()) })
	return x
}

// restore is npFix.restore, then p's port on q's shared network, which the wipe removes with p's ports.
func (x *frFix) restore(t *testing.T) {
	t.Helper()
	if !x.dirty {
		return
	}
	x.npFix.restore(t)
	x.exec(t, []npStmt{{`INSERT INTO ports (id, name, network_id, project_id, mac_address, status, fixed_ips)
		VALUES ($1, 'spec039-fr-on-shared', $2, $3, $4, 'ACTIVE', $5::jsonb)`,
		[]any{x.qPort, x.qShared, x.p, fmt.Sprintf("fa:16:3e:36:%02x:01", x.octet),
			`[{"subnet_id":"` + x.qSubnet + `","ip_address":"` + x.ip(36, 8) + `"}]`}}})
}

// send restores the fixtures and sends a request as a caller of p.
func (x *frFix) send(t *testing.T, engine *gin.Engine, method, path, body string, c policytest.Caller) (int, string) {
	t.Helper()
	x.restore(t)
	return x.do(engine, method, path, body, c)
}

// do sends a request as a caller of p to the fixtures as they are.
func (x *frFix) do(engine *gin.Engine, method, path, body string, c policytest.Caller) (int, string) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	x.authenticate(req, c)
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// frCaller is a caller of the shared harness by name; frService holds the service role alone, the
// persona `service` (rule:service_api), which Lightstack issues to no token but its rules name.
func frCaller(name string) policytest.Caller {
	i := slices.IndexFunc(policytest.Callers, func(c policytest.Caller) bool { return c.Name == name })
	return policytest.Callers[i]
}

var frService = policytest.Caller{Name: "service", Roles: []string{common.RoleService}}

// frEngines runs fn under both releases.
func frEngines(t *testing.T, fn func(entry string, engine *gin.Engine)) {
	t.Helper()
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := neutronPolicyEngine(t, rel)
		fn(entry, engine)
	}
}

// frCase is one request of §3.1: the callers it is sent as pass when named in allowed; the others are
// refused with match, the whole match rule.
type frCase struct {
	name, method, path, body string
	allowed                  []string
	match                    string
	service                  bool // also sent as frService
}

// frCases are §3.1's attributes and §1.4's examples. Every request is valid, so an allowed caller
// meets success and a refused one the policy alone. An update also renames, so it changes something
// besides the attribute under test.
func (x *frFix) frCases() []frCase {
	all := []string{"member", "manager", "admin"}
	admin := []string{"admin"}
	mac := `"fa:16:3e:62:00:01"`
	shared := `"network_id": "` + x.qShared + `"`
	own := `"network_id": "` + x.net + `"`
	sharedAddress := `"fixed_ips": [{"subnet_id": "` + x.qSubnet + `", "ip_address": "` + x.ip(36, 20) + `"}]`
	fixedIPsMatch := "(rule:create_port and (rule:create_port:fixed_ips and " +
		"(rule:create_port:fixed_ips:subnet_id and rule:create_port:fixed_ips:ip_address)))"
	rbac := "((((rule:create_rbac_policy and rule:create_rbac_policy:object_type) and rule:create_rbac_policy:object_id)" +
		" and rule:create_rbac_policy:target_tenant) and rule:create_rbac_policy:action)"
	gateway := func(keys string) string {
		return `{"router": {"name": "spec039-fr", "external_gateway_info": {"network_id": "` + x.external + `"` + keys + `}}}`
	}
	pool := func(attrs string) string {
		return `{"subnetpool": {"name": "spec039-fr", "prefixes": ["` + fmt.Sprintf("10.%d.0.0/16", 150+x.octet%50) + `"]` + attrs + `}}`
	}
	post, put := http.MethodPost, http.MethodPut
	return []frCase{
		// Ports. create_port:mac_address is member of the network's project; update_port:mac_address
		// manager of it.
		{"port create, mac_address on the own network", post, "/v2.0/ports",
			`{"port": {` + own + `, "mac_address": ` + mac + `}}`, all, "", false},
		{"port create, mac_address on another project's shared network", post, "/v2.0/ports",
			`{"port": {` + shared + `, "mac_address": ` + mac + `}}`, admin,
			"(rule:create_port and rule:create_port:mac_address)", false},
		{"port update, mac_address", put, "/v2.0/ports/" + x.port,
			`{"port": {"name": "spec039-fr", "mac_address": ` + mac + `}}`, []string{"manager", "admin"},
			"(rule:update_port and rule:update_port:mac_address)", false},
		// fixed_ips and its subnet_id are granted by a shared network; an ip_address is not.
		{"port create, fixed_ips subnet on another project's shared network", post, "/v2.0/ports",
			`{"port": {` + shared + `, "fixed_ips": [{"subnet_id": "` + x.qSubnet + `"}]}}`, all, "", false},
		{"port create, fixed_ips address on another project's shared network", post, "/v2.0/ports",
			`{"port": {` + shared + `, ` + sharedAddress + `}}`, admin, fixedIPsMatch, false},
		{"port create, §1.4 example 4", post, "/v2.0/ports",
			`{"port": {` + shared + `, ` + sharedAddress + `, "device_owner": "compute:nova"}}`, admin,
			"(" + fixedIPsMatch + " and rule:create_port:device_owner)", false},
		{"port create, fixed_ips address on the own network", post, "/v2.0/ports",
			`{"port": {` + own + `, "fixed_ips": [{"subnet_id": "` + x.subnet + `", "ip_address": "` + x.ip(39, 30) + `"}]}}`,
			all, "", false},
		// A network: device owner: member of the network's project.
		{"port create, network: device owner on another project's shared network", post, "/v2.0/ports",
			`{"port": {` + shared + `, "device_owner": "network:spec039"}}`, admin,
			"(rule:create_port and rule:create_port:device_owner)", false},
		{"port update, network: device owner on another project's shared network", put, "/v2.0/ports/" + x.qPort,
			`{"port": {"device_owner": "network:spec039"}}`, admin,
			"(rule:update_port and rule:update_port:device_owner)", false},
		// binding:host_id: administrator or service.
		{"port create, binding:host_id", post, "/v2.0/ports",
			`{"port": {` + own + `, "binding:host_id": "spec039-node"}}`, []string{"admin", "service"},
			"(rule:create_port and rule:create_port:binding:host_id)", true},
		{"port update, binding:host_id", put, "/v2.0/ports/" + x.port,
			`{"port": {"name": "spec039-fr", "binding:host_id": "spec039-node"}}`, []string{"admin", "service"},
			"(rule:update_port and rule:update_port:binding:host_id)", true},

		// Networks: shared and router:external enter a create when true, an update whatever the value.
		{"network create, shared", post, "/v2.0/networks",
			`{"network": {"name": "spec039-fr", "shared": true}}`, admin,
			"(rule:create_network and rule:create_network:shared)", false},
		{"network create, router:external", post, "/v2.0/networks",
			`{"network": {"name": "spec039-fr", "router:external": true}}`, admin,
			"(rule:create_network and rule:create_network:router:external)", false},
		{"network create, §1.4 example 2", post, "/v2.0/networks",
			`{"network": {"name": "n", "shared": true, "router:external": true}}`, admin,
			"((rule:create_network and rule:create_network:shared) and rule:create_network:router:external)", false},
		{"network create, shared and router:external false", post, "/v2.0/networks",
			`{"network": {"name": "spec039-fr", "shared": false, "router:external": false}}`, all, "", false},
		{"network update, router:external false", put, "/v2.0/networks/" + x.net,
			`{"network": {"router:external": false}}`, admin,
			"(rule:update_network and rule:update_network:router:external)", false},

		// Routers: ha and distributed whatever the value, ha first (§3.2); the gateway's sub-keys in
		// the validator's order.
		{"router create, distributed false", post, "/v2.0/routers",
			`{"router": {"name": "spec039-fr", "distributed": false}}`, admin,
			"(rule:create_router and rule:create_router:distributed)", false},
		{"router create, ha", post, "/v2.0/routers",
			`{"router": {"name": "spec039-fr", "ha": true}}`, admin,
			"(rule:create_router and rule:create_router:ha)", false},
		{"router create, distributed and ha", post, "/v2.0/routers",
			`{"router": {"name": "spec039-fr", "distributed": false, "ha": false}}`, admin,
			"((rule:create_router and rule:create_router:ha) and rule:create_router:distributed)", false},
		{"router create, §1.4 example 3", post, "/v2.0/routers", gateway(`, "enable_snat": false`), admin,
			"(rule:create_router and (rule:create_router:external_gateway_info and " +
				"(rule:create_router:external_gateway_info:network_id and rule:create_router:external_gateway_info:enable_snat)))", false},
		{"router create, gateway external_fixed_ips", post, "/v2.0/routers",
			gateway(`, "external_fixed_ips": [{"ip_address": "` + x.externalPrefix + `.25"}]`), admin,
			"(rule:create_router and (rule:create_router:external_gateway_info and " +
				"(rule:create_router:external_gateway_info:network_id and rule:create_router:external_gateway_info:external_fixed_ips)))", false},
		{"router create, gateway and ha", post, "/v2.0/routers",
			`{"router": {"name": "spec039-fr", "ha": true, "external_gateway_info": {"network_id": "` + x.external + `"}}}`, admin,
			"((rule:create_router and (rule:create_router:external_gateway_info and " +
				"(rule:create_router:external_gateway_info:network_id))) and rule:create_router:ha)", false},
		{"router update, gateway enable_snat", put, "/v2.0/routers/" + x.router,
			`{"router": {"external_gateway_info": {"network_id": "` + x.external + `", "enable_snat": true}}}`, admin,
			"(rule:update_router and (rule:update_router:external_gateway_info and " +
				"(rule:update_router:external_gateway_info:network_id and rule:update_router:external_gateway_info:enable_snat)))", false},

		// Floating IPs: the address is the project manager's or an administrator's.
		{"floating IP create, floating_ip_address", post, "/v2.0/floatingips",
			`{"floatingip": {"floating_network_id": "` + x.external + `", "floating_ip_address": "` + x.externalPrefix + `.30"}}`,
			[]string{"manager", "admin"}, "(rule:create_floatingip and rule:create_floatingip:floating_ip_address)", false},

		// Subnet pools: is_default before shared (core order), each when true.
		{"subnet pool create, shared", post, "/v2.0/subnetpools", pool(`, "shared": true`), admin,
			"(rule:create_subnetpool and rule:create_subnetpool:shared)", false},
		{"subnet pool create, is_default", post, "/v2.0/subnetpools", pool(`, "is_default": true`), admin,
			"(rule:create_subnetpool and rule:create_subnetpool:is_default)", false},
		{"subnet pool create, shared and is_default", post, "/v2.0/subnetpools", pool(`, "shared": true, "is_default": true`), admin,
			"((rule:create_subnetpool and rule:create_subnetpool:is_default) and rule:create_subnetpool:shared)", false},
		{"subnet pool create, shared and is_default false", post, "/v2.0/subnetpools",
			pool(`, "shared": false, "is_default": false`), all, "", false},

		// Address scopes: shared on create when true, on update whatever the value.
		{"address scope create, shared", post, "/v2.0/address-scopes",
			`{"address_scope": {"name": "spec039-fr", "ip_version": 4, "shared": true}}`, admin,
			"(rule:create_address_scope and rule:create_address_scope:shared)", false},
		{"address scope update, shared false", put, "/v2.0/address-scopes/" + x.scope,
			`{"address_scope": {"shared": false}}`, admin,
			"(rule:update_address_scope and rule:update_address_scope:shared)", false},

		// RBAC policies: all four attributes always enter a create; a wildcard target or
		// access_as_external is an administrator's.
		{"RBAC create, wildcard target", post, "/v2.0/rbac-policies",
			`{"rbac_policy": {"object_type": "network", "object_id": "` + x.net + `", "target_tenant": "*", "action": "access_as_shared"}}`,
			admin, rbac, false},
		{"RBAC create, access_as_external", post, "/v2.0/rbac-policies",
			`{"rbac_policy": {"object_type": "network", "object_id": "` + x.net + `", "target_tenant": "` + x.q + `", "action": "access_as_external"}}`,
			admin, rbac, false},
		{"RBAC update, wildcard target", put, "/v2.0/rbac-policies/" + x.rbac,
			`{"rbac_policy": {"target_tenant": "*"}}`, admin,
			"(rule:update_rbac_policy and rule:update_rbac_policy:target_tenant)", false},

		// §5: create_subnet binds to the network's project; a shared network lets others attach to
		// it, never define its subnets.
		{"subnet create on another project's shared network", post, "/v2.0/subnets",
			`{"subnet": {` + shared + `, "name": "spec039-fr", "cidr": "` + x.ip(35, 0) + `/24", "ip_version": 4, "enable_dhcp": false}}`,
			admin, "rule:create_subnet", false},
	}
}

// frUnrecognized are requests carrying allowed_address_pairs, an attribute of the allowed-address-pairs
// extension Lightstack does not load: upstream refuses it as unrecognized, 400, before any policy, so
// every caller meets the same answer on the own network and another project's shared one alike.
func (x *frFix) frUnrecognized() []frCase {
	pair := `"allowed_address_pairs": [{"ip_address": "192.0.2.10"}]`
	return []frCase{
		{name: "port create, allowed_address_pairs on the own network", method: http.MethodPost, path: "/v2.0/ports",
			body: `{"port": {"network_id": "` + x.net + `", ` + pair + `}}`},
		{name: "port create, allowed_address_pairs on another project's shared network", method: http.MethodPost, path: "/v2.0/ports",
			body: `{"port": {"network_id": "` + x.qShared + `", ` + pair + `}}`},
		{name: "port update, allowed_address_pairs on another project's shared network", method: http.MethodPut, path: "/v2.0/ports/" + x.qPort,
			body: `{"port": {"name": "spec039-fr", ` + pair + `}}`},
	}
}

// TestNeutronFieldRules: every §3.1 attribute and §1.4 example, refused with the whole match rule
// unless the caller passes every rule in it (FR-017a); an attribute of an extension Lightstack does not
// load refused as unrecognized, whoever sends it.
func TestNeutronFieldRules(t *testing.T) {
	requireDB(t)
	x := newFRFix(t)
	cases := x.frCases()
	unrecognized := npWrapped("HTTPBadRequest", "Unrecognized attribute(s) 'allowed_address_pairs'")
	frEngines(t, func(entry string, engine *gin.Engine) {
		for _, c := range x.frUnrecognized() {
			for _, caller := range []policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin"), frService} {
				code, body := x.send(t, engine, c.method, c.path, c.body, caller)
				var got map[string]any
				_ = json.Unmarshal([]byte(body), &got)
				if code != http.StatusBadRequest || !reflect.DeepEqual(got, unrecognized) {
					t.Errorf("%s, %s as %s: %d %s; want 400 %v", entry, c.name, caller.Name, code, body, unrecognized)
				}
			}
		}
		for _, c := range cases {
			callers := []policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin")}
			if c.service {
				callers = append(callers, frService)
			}
			for _, caller := range callers {
				code, body := x.send(t, engine, c.method, c.path, c.body, caller)
				if slices.Contains(c.allowed, caller.Name) {
					if code < 200 || code > 299 {
						t.Errorf("%s, %s as %s: %d %s; want success", entry, c.name, caller.Name, code, body)
					}
					continue
				}
				var got map[string]any
				_ = json.Unmarshal([]byte(body), &got)
				if want := npWrapped("PolicyNotAuthorized", c.match+" is disallowed by policy"); code != http.StatusForbidden || !reflect.DeepEqual(got, want) {
					t.Errorf("%s, %s as %s: %d %s; want 403 %q", entry, c.name, caller.Name, code, body, c.match+" is disallowed by policy")
				}
			}
		}
	})
}

// TestNeutronFailedBinding: a binding:host_id an administrator or a service writes that names no
// Lightstack node is stored and converged on no node, and the port then reports upstream's failed binding
// to an administrator — binding:vif_type binding_failed, status DOWN, as ML2 leaves a port no mechanism
// driver binds — and a listing's ?status= matches that status; a binding to this node keeps the bridge
// VIF type and the port's status, in the view and the filter alike.
func TestNeutronFailedBinding(t *testing.T) {
	requireDB(t)
	x := newFRFix(t)
	self, err := common.NodeName()
	if err != nil {
		t.Skipf("this host has no node name: %v", err)
	}
	// Both writes leave the port ACTIVE as stored: the fixture's port is, and so is a port created with
	// a device_owner.
	writes := func(host string) []frCase {
		return []frCase{
			{name: "create", method: http.MethodPost, path: "/v2.0/ports",
				body: `{"port": {"network_id": "` + x.net + `", "device_owner": "compute:nova", "binding:host_id": "` + host + `"}}`},
			{name: "update", method: http.MethodPut, path: "/v2.0/ports/" + x.port,
				body: `{"port": {"binding:host_id": "` + host + `"}}`},
		}
	}
	frEngines(t, func(entry string, engine *gin.Engine) {
		for _, b := range []struct{ host, vifType, status string }{
			{"spec039-node", "binding_failed", "DOWN"},
			{self, "bridge", "ACTIVE"},
		} {
			for _, writer := range []policytest.Caller{frCaller("admin"), frService} {
				for _, w := range writes(b.host) {
					code, body := x.send(t, engine, w.method, w.path, w.body, writer)
					if code < 200 || code > 299 {
						t.Errorf("%s, %s binding to %s as %s: %d %s; want success", entry, w.name, b.host, writer.Name, code, body)
						continue
					}
					id, _ := frItem(t, body, "port", "ports", "")["id"].(string)
					code, body = x.do(engine, http.MethodGet, "/v2.0/ports/"+id, "", frCaller("admin"))
					port := frItem(t, body, "port", "ports", id)
					if code != http.StatusOK || port["binding:host_id"] != b.host || port["binding:vif_type"] != b.vifType || port["status"] != b.status {
						t.Errorf("%s, %s binding to %s as %s, then shown to admin: %d %s; want binding:host_id %s, binding:vif_type %s, status %s",
							entry, w.name, b.host, writer.Name, code, body, b.host, b.vifType, b.status)
					}
					// ?status= matches the status the port reports, not the one stored.
					for _, status := range []string{"ACTIVE", "DOWN"} {
						code, body = x.do(engine, http.MethodGet, "/v2.0/ports?status="+status+"&id="+id, "", frCaller("admin"))
						if listed := frItem(t, body, "port", "ports", id) != nil; code != http.StatusOK || listed != (status == b.status) {
							t.Errorf("%s, %s binding to %s as %s, then listed with status=%s: %d %s; want listed %v",
								entry, w.name, b.host, writer.Name, status, code, body, status == b.status)
						}
					}
				}
			}
		}
	})
}

// frItem is the item of a show (single) or the item of id in a list (plural); nil when absent.
func frItem(t *testing.T, body, single, plural, id string) map[string]any {
	t.Helper()
	var got map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("%v (%s)", err, body)
	}
	if raw, ok := got[single]; ok {
		var item map[string]any
		_ = json.Unmarshal(raw, &item)
		return item
	}
	var items []map[string]any
	_ = json.Unmarshal(got[plural], &items)
	for _, item := range items {
		if item["id"] == id {
			return item
		}
	}
	return nil
}

// TestNeutronHiddenAttributes: §3.1's read-side rules strip a field from what a caller who fails them
// reads, shows, lists and creates alike: a port's binding:host_id and binding:vif_type are the
// administrator's or a service's, a router's distributed and ha the administrator's.
func TestNeutronHiddenAttributes(t *testing.T) {
	requireDB(t)
	x := newFRFix(t)
	probes := []struct {
		name, method, path, body, single, plural, id string
		fields                                       []string
		readers                                      []string
		callers                                      []policytest.Caller
	}{
		{"port show", http.MethodGet, "/v2.0/ports/" + x.port, "", "port", "ports", x.port,
			[]string{"binding:host_id", "binding:vif_type"}, []string{"admin", "service"},
			[]policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin"), frService}},
		{"port list", http.MethodGet, "/v2.0/ports", "", "port", "ports", x.port,
			[]string{"binding:host_id", "binding:vif_type"}, []string{"admin", "service"},
			[]policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin"), frService}},
		{"router show", http.MethodGet, "/v2.0/routers/" + x.router, "", "router", "routers", x.router,
			[]string{"distributed", "ha"}, []string{"admin"},
			[]policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin")}},
		{"router list", http.MethodGet, "/v2.0/routers", "", "router", "routers", x.router,
			[]string{"distributed", "ha"}, []string{"admin"},
			[]policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin")}},
		{"router create", http.MethodPost, "/v2.0/routers", `{"router": {"name": "spec039-fr"}}`, "router", "routers", "",
			[]string{"distributed", "ha"}, []string{"admin"},
			[]policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin")}},
	}
	frEngines(t, func(entry string, engine *gin.Engine) {
		for _, p := range probes {
			for _, caller := range p.callers {
				code, body := x.send(t, engine, p.method, p.path, p.body, caller)
				if code < 200 || code > 299 {
					t.Errorf("%s, %s as %s: %d %s; want success", entry, p.name, caller.Name, code, body)
					continue
				}
				item := frItem(t, body, p.single, p.plural, p.id)
				if item == nil {
					t.Errorf("%s, %s as %s: no item %s in %s", entry, p.name, caller.Name, p.id, body)
					continue
				}
				for _, field := range p.fields {
					_, shown := item[field]
					if want := slices.Contains(p.readers, caller.Name); shown != want {
						t.Errorf("%s, %s as %s: %s shown = %v; want %v", entry, p.name, caller.Name, field, shown, want)
					}
				}
			}
		}
	})
}

// TestNeutronMeteringReadsOwnOnly: §5 — get_metering_label has no shared clause, so another
// project's shared label is neither listed nor shown to anyone but an administrator, while the own
// label is.
func TestNeutronMeteringReadsOwnOnly(t *testing.T) {
	requireDB(t)
	x := newFRFix(t)
	frEngines(t, func(entry string, engine *gin.Engine) {
		for _, caller := range []policytest.Caller{frCaller("member"), frCaller("manager"), frCaller("admin")} {
			admin := caller.Name == "admin"
			code, body := x.send(t, engine, http.MethodGet, "/v2.0/metering/metering-labels", "", caller)
			if code != http.StatusOK {
				t.Errorf("%s, metering label list as %s: %d %s; want 200", entry, caller.Name, code, body)
				continue
			}
			if own, other := frItem(t, body, "metering_label", "metering_labels", x.label) != nil,
				frItem(t, body, "metering_label", "metering_labels", x.qLabel) != nil; !own || other != admin {
				t.Errorf("%s, metering label list as %s: own listed %v, another project's shared %v; want true, %v",
					entry, caller.Name, own, other, admin)
			}
			code, body = x.send(t, engine, http.MethodGet, "/v2.0/metering/metering-labels/"+x.qLabel, "", caller)
			if want := map[bool]int{true: http.StatusOK, false: http.StatusNotFound}[admin]; code != want {
				t.Errorf("%s, another project's shared metering label as %s: %d %s; want %d", entry, caller.Name, code, body, want)
			}
		}
	})
}

// TestNeutronAdminOnlyReadsToOthers: §5 — agents and IP availability are the administrator's
// (IP availability also a service's): anyone else lists exactly [] — another project's shared
// network included — and a show of a network the plugin returns is hidden with the bare 404.
func TestNeutronAdminOnlyReadsToOthers(t *testing.T) {
	requireDB(t)
	x := newFRFix(t)
	bare := map[string]any{"type": "HTTPNotFound", "message": npHidden, "detail": ""}
	frEngines(t, func(entry string, engine *gin.Engine) {
		for _, caller := range []policytest.Caller{frCaller("member"), frCaller("manager")} {
			for _, list := range []struct{ path, key string }{
				{"/v2.0/agents", "agents"},
				{"/v2.0/network-ip-availabilities", "network_ip_availabilities"},
			} {
				code, body := x.send(t, engine, http.MethodGet, list.path, "", caller)
				var got map[string]any
				_ = json.Unmarshal([]byte(body), &got)
				if want := map[string]any{list.key: []any{}}; code != http.StatusOK || !reflect.DeepEqual(got, want) {
					t.Errorf("%s, GET %s as %s: %d %s; want 200 exactly %v", entry, list.path, caller.Name, code, body, want)
				}
			}
			code, body := x.send(t, engine, http.MethodGet, "/v2.0/network-ip-availabilities/"+x.qShared, "", caller)
			var got map[string]any
			_ = json.Unmarshal([]byte(body), &got)
			if code != http.StatusNotFound || !reflect.DeepEqual(got, bare) {
				t.Errorf("%s, IP availability of another project's shared network as %s: %d %s; want 404 exactly %v",
					entry, caller.Name, code, body, bare)
			}
		}
		for _, caller := range []policytest.Caller{frCaller("admin"), frService} {
			code, body := x.send(t, engine, http.MethodGet, "/v2.0/network-ip-availabilities/"+x.qShared, "", caller)
			if code != http.StatusOK {
				t.Errorf("%s, IP availability of another project's shared network as %s: %d %s; want 200", entry, caller.Name, code, body)
			}
		}
	})
}

// TestNeutronRBACTargetProject: target_tenant is a project id or the wildcard '*', as upstream's
// valid_target_project validator has it; anything else is 400 InvalidInput before any policy, on create
// and update alike, whoever sends it.
func TestNeutronRBACTargetProject(t *testing.T) {
	requireDB(t)
	x := newFRFix(t)
	want := npWrapped("InvalidInput", "Invalid input for operation: 'spec039-nobody' is not a valid target project ID; expected a UUID or '*'.")
	frEngines(t, func(entry string, engine *gin.Engine) {
		for _, r := range []struct{ method, path, body string }{
			{http.MethodPost, "/v2.0/rbac-policies",
				`{"rbac_policy": {"object_type": "network", "object_id": "` + x.net + `", "target_tenant": "spec039-nobody", "action": "access_as_shared"}}`},
			{http.MethodPut, "/v2.0/rbac-policies/" + x.rbac, `{"rbac_policy": {"target_tenant": "spec039-nobody"}}`},
		} {
			for _, caller := range []policytest.Caller{frCaller("member"), frCaller("admin")} {
				code, body := x.send(t, engine, r.method, r.path, r.body, caller)
				var got map[string]any
				_ = json.Unmarshal([]byte(body), &got)
				if code != http.StatusBadRequest || !reflect.DeepEqual(got, want) {
					t.Errorf("%s, %s %s as %s: %d %s; want 400 %v", entry, r.method, r.path, caller.Name, code, body, want)
				}
			}
		}
	})
}
