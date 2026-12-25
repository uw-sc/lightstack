package neutron

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// SPEC-039 US3 (T046), FR-016, FR-017, FR-017b, FR-019a: every Network user route, as every caller,
// under both releases, against contracts/network-policy.md §2, with the refusal shapes of §1.3 and the
// messages of §1.4. The tables below are that contract written out; nothing here reads the rules under
// test. Field-level rules (§3) are field_rules_test.go's (T062); the bodies here set no attribute that
// enters a match rule, except where the route cannot be called without one (RBAC policies, §3.1).

// npShape is a row's Refusal column (§1.3).
type npShape uint8

const (
	npNone     npShape = iota // "—": never refused
	npFilter                  // list: 200, the items the caller fails the get_* rule for dropped, never 403
	np404b                    // show: 404 with the bare pecan body
	np403                     // create: 403 PolicyNotAuthorized
	np403or404                // update, delete: 403 when the caller passes the show rule, else 404
	np403e                    // agent-scheduler read: 403 before any lookup
	npAct                     // member action, enforced as the legacy controller (R15, FR-017b): 404 unless the show rule passes, else 403
	npQuota                   // quota read: own project needs no role; another's is TestNeutronQuotaOtherProject's
	npNoOp                    // "no upstream operation": the nearest rule's persona, refused 403
)

// npRow is one row of §2: the rule the route records ("" where the contract fixes none), its persona
// per entry (actual = 2026.2, previous = 2026.1), the refusal shape, and for update, delete and member
// actions the resource's get_* rule and its persona.
type npRow struct {
	rule              string
	actual, previous  string
	shape             npShape
	showRule, showFor string
	message           string // the 403 message when the body's attributes enter the match rule (§1.4)
}

func npR(rule, persona string, shape npShape) npRow {
	return npRow{rule: rule, actual: persona, previous: persona, shape: shape}
}

// npW is a write checked against the resource's get_* rule first (403/404, act).
func npW(rule, persona string, shape npShape, showRule, showFor string) npRow {
	return npRow{rule: rule, actual: persona, previous: persona, shape: shape, showRule: showRule, showFor: showFor}
}

// npRoutes is contracts/network-policy.md §2, by method and the path as gin registers it. Personas keep
// the contract's notation: X(net), X(sg), X(parent) bind to the related resource's project, which every
// fixture here shares with the callers; the cases across projects — shared and external resources,
// network_owner — are TestNeutronCrossProjectWrites'.
var npRoutes = map[string]npRow{
	// 2.1 Discovery
	"GET /":                        npR("", "none", npNone),
	"GET /v2.0":                    npR("", "none", npNone),
	"GET /v2.0/extensions":         npR("", "none", npNone),
	"GET /v2.0/availability_zones": npR("get_availability_zone", "reader*", npFilter),
	"GET /v2.0/service-providers":  npR("get_service_provider", "reader*", npFilter),

	// 2.2 Networks
	"GET /v2.0/networks":                 npR("get_network", "reader", npFilter),
	"POST /v2.0/networks":                npR("create_network", "member", np403),
	"GET /v2.0/networks/:id":             npR("get_network", "reader", np404b),
	"DELETE /v2.0/networks/:id":          npW("delete_network", "member", np403or404, "get_network", "reader"),
	"PUT /v2.0/networks/:id":             npW("update_network", "member", np403or404, "get_network", "reader"),
	"PATCH /v2.0/networks/:id":           npW("update_network", "member", np403or404, "get_network", "reader"),
	"GET /v2.0/networks/:id/dhcp-agents": npR("get_dhcp-agents", "admin", np403e),

	// 2.3 Subnets
	"GET /v2.0/subnets":        npR("get_subnet", "reader", npFilter),
	"POST /v2.0/subnets":       npR("create_subnet", "member(net)", np403),
	"GET /v2.0/subnets/:id":    npR("get_subnet", "reader", np404b),
	"DELETE /v2.0/subnets/:id": npW("delete_subnet", "member", np403or404, "get_subnet", "reader"),
	"PUT /v2.0/subnets/:id":    npW("update_subnet", "member", np403or404, "get_subnet", "reader"),
	"PATCH /v2.0/subnets/:id":  npW("update_subnet", "member", np403or404, "get_subnet", "reader"),

	// 2.4 Ports. create_port and delete_port differ per release (§4); both releases serve 2026.1's form
	// until #676, so both rows hold it.
	"GET /v2.0/ports":        npR("get_port", "reader", npFilter),
	"POST /v2.0/ports":       npR("create_port", "member", np403),
	"GET /v2.0/ports/:id":    npR("get_port", "reader", np404b),
	"DELETE /v2.0/ports/:id": npW("delete_port", "member", np403or404, "get_port", "reader"),
	"PUT /v2.0/ports/:id":    npW("update_port", "member", np403or404, "get_port", "reader"),
	"PATCH /v2.0/ports/:id":  npW("update_port", "member", np403or404, "get_port", "reader"),

	// 2.5 Security groups and rules
	"GET /v2.0/security-groups":             npR("get_security_group", "reader", npFilter),
	"POST /v2.0/security-groups":            npR("create_security_group", "member", np403),
	"GET /v2.0/security-groups/:id":         npR("get_security_group", "reader", np404b),
	"DELETE /v2.0/security-groups/:id":      npW("delete_security_group", "member", np403or404, "get_security_group", "reader"),
	"PUT /v2.0/security-groups/:id":         npW("update_security_group", "member", np403or404, "get_security_group", "reader"),
	"PATCH /v2.0/security-groups/:id":       npW("update_security_group", "member", np403or404, "get_security_group", "reader"),
	"GET /v2.0/security-group-rules":        npR("get_security_group_rule", "reader(sg)", npFilter),
	"GET /v2.0/security-group-rules/:id":    npR("get_security_group_rule", "reader(sg)", np404b),
	"POST /v2.0/security-group-rules":       npR("create_security_group_rule", "member(sg)", np403),
	"DELETE /v2.0/security-group-rules/:id": npW("delete_security_group_rule", "member(sg)", np403or404, "get_security_group_rule", "reader(sg)"),

	// 2.6 Routers
	"GET /v2.0/routers":                             npR("get_router", "reader", npFilter),
	"POST /v2.0/routers":                            npR("create_router", "member", np403),
	"GET /v2.0/routers/:id":                         npR("get_router", "reader", np404b),
	"DELETE /v2.0/routers/:id":                      npW("delete_router", "member", np403or404, "get_router", "reader"),
	"PUT /v2.0/routers/:id":                         npW("update_router", "member", np403or404, "get_router", "reader"),
	"PUT /v2.0/routers/:id/add_router_interface":    npW("add_router_interface", "member", npAct, "get_router", "reader"),
	"PUT /v2.0/routers/:id/remove_router_interface": npW("remove_router_interface", "member", npAct, "get_router", "reader"),
	"GET /v2.0/routers/:id/l3-agents":               npR("get_l3-agents", "admin", np403e),
	"POST /v2.0/routers/:id/l3-agents":              npR("", "admin", npNoOp),

	// 2.7 Floating IPs and port forwardings
	"GET /v2.0/floatingips":                                npR("get_floatingip", "reader", npFilter),
	"POST /v2.0/floatingips":                               npR("create_floatingip", "member", np403),
	"GET /v2.0/floatingips/:id":                            npR("get_floatingip", "reader", np404b),
	"PUT /v2.0/floatingips/:id":                            npW("update_floatingip", "member", np403or404, "get_floatingip", "reader"),
	"DELETE /v2.0/floatingips/:id":                         npW("delete_floatingip", "member", np403or404, "get_floatingip", "reader"),
	"GET /v2.0/floatingips/:id/port_forwardings":           npR("get_floatingip_port_forwarding", "reader(parent)", npFilter),
	"POST /v2.0/floatingips/:id/port_forwardings":          npR("create_floatingip_port_forwarding", "member(parent)", np403),
	"GET /v2.0/floatingips/:id/port_forwardings/:pf_id":    npR("get_floatingip_port_forwarding", "reader(parent)", np404b),
	"PUT /v2.0/floatingips/:id/port_forwardings/:pf_id":    npW("update_floatingip_port_forwarding", "member(parent)", np403or404, "get_floatingip_port_forwarding", "reader(parent)"),
	"DELETE /v2.0/floatingips/:id/port_forwardings/:pf_id": npW("delete_floatingip_port_forwarding", "member(parent)", np403or404, "get_floatingip_port_forwarding", "reader(parent)"),

	// 2.8 Quotas: the own project needs no role (the cases here); another project's is
	// TestNeutronQuotaOtherProject's. details has no policy rule upstream (context.is_admin).
	"GET /v2.0/quotas/:id":              npR("get_quota", "none", npQuota),
	"GET /v2.0/quotas/:id/details":      npR("", "none", npQuota),
	"GET /v2.0/quotas/:id/default":      npR("get_quota", "none", npQuota),
	"GET /v2.0/quotas/:id/details.json": npR("", "none", npQuota),
	"GET /v2.0/quotas/:id/default.json": npR("get_quota", "none", npQuota),

	// 2.9 QoS
	"GET /v2.0/qos/policies":                                    npR("get_policy", "reader", npFilter),
	"POST /v2.0/qos/policies":                                   npR("create_policy", "manager", np403),
	"GET /v2.0/qos/policies/:id":                                npR("get_policy", "reader", np404b),
	"PUT /v2.0/qos/policies/:id":                                npW("update_policy", "manager", np403or404, "get_policy", "reader"),
	"DELETE /v2.0/qos/policies/:id":                             npW("delete_policy", "manager", np403or404, "get_policy", "reader"),
	"GET /v2.0/qos/policies/:id/bandwidth_limit_rules":          npR("get_policy_bandwidth_limit_rule", "reader(parent)", npFilter),
	"POST /v2.0/qos/policies/:id/bandwidth_limit_rules":         npR("create_policy_bandwidth_limit_rule", "manager(parent)", np403),
	"GET /v2.0/qos/policies/:id/bandwidth_limit_rules/:rule_id": npR("get_policy_bandwidth_limit_rule", "reader(parent)", np404b),
	"PUT /v2.0/qos/policies/:id/bandwidth_limit_rules/:rule_id": npW("update_policy_bandwidth_limit_rule", "manager(parent)", np403or404,
		"get_policy_bandwidth_limit_rule", "reader(parent)"),
	"DELETE /v2.0/qos/policies/:id/bandwidth_limit_rules/:rule_id": npW("delete_policy_bandwidth_limit_rule", "manager(parent)", np403or404,
		"get_policy_bandwidth_limit_rule", "reader(parent)"),

	// 2.10 RBAC policies, trunks. RBAC's create carries four attributes that always enter its match
	// rule, in §3.2's order; its update sends target_tenant, the one attribute it takes (§3.1).
	"POST /v2.0/rbac-policies": {rule: "create_rbac_policy", actual: "member", previous: "member", shape: np403,
		message: "((((rule:create_rbac_policy and rule:create_rbac_policy:object_type) and rule:create_rbac_policy:object_id)" +
			" and rule:create_rbac_policy:target_tenant) and rule:create_rbac_policy:action) is disallowed by policy"},
	"GET /v2.0/rbac-policies":     npR("get_rbac_policy", "reader", npFilter),
	"GET /v2.0/rbac-policies/:id": npR("get_rbac_policy", "reader", np404b),
	"PUT /v2.0/rbac-policies/:id": {rule: "update_rbac_policy", actual: "member", previous: "member", shape: np403or404,
		showRule: "get_rbac_policy", showFor: "reader",
		message: "(rule:update_rbac_policy and rule:update_rbac_policy:target_tenant) is disallowed by policy"},
	"DELETE /v2.0/rbac-policies/:id":       npW("delete_rbac_policy", "member", np403or404, "get_rbac_policy", "reader"),
	"GET /v2.0/trunks":                     npR("get_trunk", "reader", npFilter),
	"POST /v2.0/trunks":                    npR("create_trunk", "member", np403),
	"GET /v2.0/trunks/:id":                 npR("get_trunk", "reader", np404b),
	"PUT /v2.0/trunks/:id":                 npW("update_trunk", "member", np403or404, "get_trunk", "reader"),
	"DELETE /v2.0/trunks/:id":              npW("delete_trunk", "member", np403or404, "get_trunk", "reader"),
	"PUT /v2.0/trunks/:id/add_subports":    npW("add_subports", "member", npAct, "get_trunk", "reader"),
	"PUT /v2.0/trunks/:id/remove_subports": npW("remove_subports", "member", npAct, "get_trunk", "reader"),

	// 2.11 Address scopes, subnet pools, auto-allocated topology, IP availability. The topology's
	// :project is the callers' own here; another project's is TestNeutronAutoAllocatedTopologyOtherProject's.
	"GET /v2.0/address-scopes":                    npR("get_address_scope", "reader", npFilter),
	"POST /v2.0/address-scopes":                   npR("create_address_scope", "member", np403),
	"GET /v2.0/address-scopes/:id":                npR("get_address_scope", "reader", np404b),
	"PUT /v2.0/address-scopes/:id":                npW("update_address_scope", "member", np403or404, "get_address_scope", "reader"),
	"DELETE /v2.0/address-scopes/:id":             npW("delete_address_scope", "member", np403or404, "get_address_scope", "reader"),
	"GET /v2.0/subnetpools":                       npR("get_subnetpool", "reader", npFilter),
	"POST /v2.0/subnetpools":                      npR("create_subnetpool", "member", np403),
	"GET /v2.0/subnetpools/:id":                   npR("get_subnetpool", "reader", np404b),
	"PUT /v2.0/subnetpools/:id":                   npW("update_subnetpool", "member", np403or404, "get_subnetpool", "reader"),
	"DELETE /v2.0/subnetpools/:id":                npW("delete_subnetpool", "member", np403or404, "get_subnetpool", "reader"),
	"GET /v2.0/auto-allocated-topology/:project":  npR("get_auto_allocated_topology", "reader", np404b),
	"POST /v2.0/auto-allocated-topology/:project": npR("", "member", npNoOp),
	"DELETE /v2.0/auto-allocated-topology/:project": npW("delete_auto_allocated_topology", "member", np403or404,
		"get_auto_allocated_topology", "reader"),
	"GET /v2.0/network-ip-availabilities":     npR("get_network_ip_availability", "admin", npFilter),
	"GET /v2.0/network-ip-availabilities/:id": npR("get_network_ip_availability", "admin", np404b),

	// 2.12 Metering, agents
	"GET /v2.0/metering/metering-labels":        npR("get_metering_label", "reader", npFilter),
	"POST /v2.0/metering/metering-labels":       npR("create_metering_label", "manager", np403),
	"GET /v2.0/metering/metering-labels/:id":    npR("get_metering_label", "reader", np404b),
	"DELETE /v2.0/metering/metering-labels/:id": npW("delete_metering_label", "manager", np403or404, "get_metering_label", "reader"),
	"GET /v2.0/metering/metering-label-rules":   npR("get_metering_label_rule", "reader", npFilter),
	"POST /v2.0/metering/metering-label-rules":  npR("create_metering_label_rule", "manager", np403),
	"DELETE /v2.0/metering/metering-label-rules/:id": npW("delete_metering_label_rule", "manager", np403or404,
		"get_metering_label_rule", "reader"),
	"GET /v2.0/agents":     npR("get_agent", "admin", npFilter),
	"GET /v2.0/agents/:id": npR("get_agent", "admin", np404b),
}

// npUserRoutes is §6's count of user routes.
const npUserRoutes = 104

const (
	// npHidden is the message of both 404 forms of §1.3: the bare show body and the wrapped one of a
	// refused update or delete.
	npHidden = "The resource could not be found."
	// npActHidden is what a member action's 404 must say: FR-017b keeps "404 as today", the legacy
	// controller says npHidden; both contain it.
	npActHidden = "could not be found"
)

// npPasses reports whether a caller of the fixtures' project passes a persona of §1.2 on a fixture.
// X(net), X(sg), X(parent) bind to the related resource's project, the callers' here, so they are X.
func npPasses(caller policytest.Caller, persona string) bool {
	if i := strings.IndexByte(persona, '('); i > 0 {
		persona = persona[:i]
	}
	switch persona {
	case "none":
		return true
	case "reader*":
		return slices.Contains(caller.Roles, common.RoleReader)
	case "reader", "member", "manager", "admin":
		return slices.Contains(caller.Roles, persona)
	}
	panic("unknown persona " + persona)
}

func (row npRow) persona(entry string) string {
	if entry == apiversion.Previous {
		return row.previous
	}
	return row.actual
}

// forbidden is the row's 403 message: the whole match rule (§1.4) — without attributes, the bare
// rule, no parentheses.
func (row npRow) forbidden() string {
	if row.message != "" {
		return row.message
	}
	return "rule:" + row.rule + " is disallowed by policy"
}

// npRefusal is the contract's answer for a case as a caller of the fixtures' project.
func npRefusal(c policytest.Case, caller policytest.Caller, entry string) *policytest.Refusal {
	row := npRoutes[c.Method+" "+c.Path]
	if npPasses(caller, row.persona(entry)) {
		return nil
	}
	quoted := `"` + row.forbidden() + `"`
	switch row.shape {
	case np404b:
		return &policytest.Refusal{Status: http.StatusNotFound, Body: npHidden}
	case np403, np403e:
		return &policytest.Refusal{Status: http.StatusForbidden, Body: quoted}
	case np403or404:
		if npPasses(caller, row.showFor) {
			return &policytest.Refusal{Status: http.StatusForbidden, Body: quoted}
		}
		return &policytest.Refusal{Status: http.StatusNotFound, Body: npHidden}
	case npAct:
		if npPasses(caller, row.showFor) {
			return &policytest.Refusal{Status: http.StatusForbidden, Body: quoted}
		}
		return &policytest.Refusal{Status: http.StatusNotFound, Body: npActHidden}
	case npNoOp:
		return &policytest.Refusal{Status: http.StatusForbidden, Body: "is disallowed by policy"}
	}
	return nil // npNone, npFilter, npQuota: never refused here
}

// npFix is one resource per family in project p, restored before every request that follows a write,
// with an external network of project q for floating IPs and an agent.
type npFix struct {
	p, q, other string // the callers' project, a second project, a project id no caller holds

	net, net2, autoNet, subnet, subnet2   string
	port, trunkPort, subPort, addPort     string
	freePort, ifacePort, iface, gwPort    string
	group, rule, router, floatingIP, pf   string
	qos, bwRule, rbac, trunk, scope, pool string
	label, labelRule, agent               string
	external, externalPrefix              string
	octet                                 int
	dirty                                 bool
}

func (f *npFix) ip(third, last int) string { return fmt.Sprintf("10.%d.%d.%d", third, f.octet, last) }

// newNPFix seeds the fixtures once and removes everything of p, then the projects, at the end.
func newNPFix(t *testing.T) *npFix {
	t.Helper()
	id := uuid.NewString
	f := &npFix{
		p: createTestProject(t, "spec039-np-p"), q: createTestProject(t, "spec039-np-q"), other: id(),
		net: id(), net2: id(), autoNet: id(), subnet: id(), subnet2: id(),
		port: id(), trunkPort: id(), subPort: id(), addPort: id(), freePort: id(), ifacePort: id(), iface: id(), gwPort: id(),
		group: id(), rule: id(), router: id(), floatingIP: id(), pf: id(),
		qos: id(), bwRule: id(), rbac: id(), trunk: id(), scope: id(), pool: id(),
		label: id(), labelRule: id(), agent: id(),
		octet: rand.IntN(250), externalPrefix: fmt.Sprintf("100.%d.%d", 70+rand.IntN(20), rand.IntN(250)),
		dirty: true,
	}
	f.external = seedExternalNetwork(t, "spec039-np-ext-"+id()[:6], f.q, false, true)
	gateway := f.externalPrefix + ".1"
	extSubnet := seedSubnet(t, f.external, "spec039-np-ext", f.externalPrefix+".0/24", &gateway, 4, false)
	storeTestPools(t, extSubnet, [2]string{f.externalPrefix + ".10", f.externalPrefix + ".40"})
	mustExec(t, `INSERT INTO neutron_agents (id, agent_type, "binary", host) VALUES ($1, 'L3 agent', 'neutron-l3-agent', $2)`,
		f.agent, "spec039-np-"+f.agent[:8])
	t.Cleanup(func() {
		mustExec(t, "DELETE FROM neutron_agents WHERE id = $1", f.agent)
	})
	t.Cleanup(func() { f.exec(t, f.wipe()) })
	return f
}

type npStmt struct {
	sql  string
	args []any
}

// wipe removes everything of p, children first.
func (f *npFix) wipe() []npStmt {
	nets := "(SELECT id FROM networks WHERE project_id = $1)"
	stmts := []string{
		"DELETE FROM port_forwardings WHERE project_id = $1",
		"DELETE FROM floating_ips WHERE project_id = $1",
		"DELETE FROM trunk_subports WHERE trunk_id IN (SELECT id FROM trunks WHERE project_id = $1)",
		"DELETE FROM trunks WHERE project_id = $1",
		"DELETE FROM rbac_policies WHERE project_id = $1",
		"DELETE FROM qos_bandwidth_limit_rules WHERE qos_policy_id IN (SELECT id FROM qos_policies WHERE project_id = $1)",
		"DELETE FROM qos_policies WHERE project_id = $1",
		"DELETE FROM metering_label_rules WHERE metering_label_id IN (SELECT id FROM metering_labels WHERE project_id = $1)",
		"DELETE FROM metering_labels WHERE project_id = $1",
		"DELETE FROM router_interfaces WHERE router_id IN (SELECT id FROM routers WHERE project_id = $1)",
		"DELETE FROM router_l3_agents WHERE router_id IN (SELECT id FROM routers WHERE project_id = $1)",
		"DELETE FROM ports WHERE device_id IN (SELECT id FROM routers WHERE project_id = $1)",
		"DELETE FROM port_security_groups WHERE port_id IN (SELECT id FROM ports WHERE project_id = $1 OR network_id IN " + nets + ")",
		"DELETE FROM ports WHERE project_id = $1 OR network_id IN " + nets,
		"DELETE FROM subnet_allocation_pools WHERE subnet_id IN (SELECT id FROM subnets WHERE project_id = $1 OR network_id IN " + nets + ")",
		"DELETE FROM subnets WHERE project_id = $1 OR network_id IN " + nets,
		"DELETE FROM routers WHERE project_id = $1",
		"DELETE FROM networks WHERE project_id = $1",
		"DELETE FROM security_group_rules WHERE security_group_id IN (SELECT id FROM security_groups WHERE project_id = $1)",
		"DELETE FROM security_groups WHERE project_id = $1",
		"DELETE FROM subnet_pools WHERE project_id = $1",
		"DELETE FROM address_scopes WHERE project_id = $1",
	}
	out := make([]npStmt, 0, len(stmts))
	for _, s := range stmts {
		out = append(out, npStmt{s, []any{f.p}})
	}
	return out
}

// inserts are the fixtures of p.
func (f *npFix) inserts() []npStmt {
	network := `INSERT INTO networks (id, name, project_id, admin_state_up, status, shared, external, network_type, mtu)
		VALUES ($1, $2, $3, true, 'ACTIVE', false, false, 'flat', 1500)`
	subnet := `INSERT INTO subnets (id, name, network_id, project_id, cidr, gateway_ip, ip_version, enable_dhcp)
		VALUES ($1, $2, $3, $4, $5, $6, 4, false)`
	port := `INSERT INTO ports (id, name, network_id, project_id, mac_address, status, fixed_ips)
		VALUES ($1, $2, $3, $4, $5, 'ACTIVE', $6::jsonb)`
	fixed := func(subnet, ip string) string { return `[{"subnet_id":"` + subnet + `","ip_address":"` + ip + `"}]` }
	mac := func(n int) string { return fmt.Sprintf("fa:16:3e:39:%02x:%02x", f.octet, n) }
	return []npStmt{
		{network, []any{f.net, "spec039-np-net", f.p}},
		{network, []any{f.net2, "spec039-np-net2", f.p}},
		{network, []any{f.autoNet, "auto-allocated-network", f.p}},
		{subnet, []any{f.subnet, "spec039-np-subnet", f.net, f.p, f.ip(39, 0) + "/24", f.ip(39, 1)}},
		{subnet, []any{f.subnet2, "spec039-np-subnet2", f.net2, f.p, f.ip(38, 0) + "/24", f.ip(38, 1)}},
		{port, []any{f.port, "spec039-np-port", f.net, f.p, mac(1), fixed(f.subnet, f.ip(39, 8))}},
		{port, []any{f.trunkPort, "spec039-np-trunk-parent", f.net, f.p, mac(2), fixed(f.subnet, f.ip(39, 5))}},
		{port, []any{f.subPort, "spec039-np-subport", f.net, f.p, mac(3), fixed(f.subnet, f.ip(39, 7))}},
		{port, []any{f.addPort, "spec039-np-add", f.net, f.p, mac(4), fixed(f.subnet, f.ip(39, 6))}},
		{port, []any{f.freePort, "spec039-np-free", f.net, f.p, mac(5), fixed(f.subnet, f.ip(39, 9))}},
		// The router: a gateway on the external network and an interface on the subnet, so the port
		// forwarding's internal port reaches the floating IP's network (port_forwarding.go:299).
		{`INSERT INTO routers (id, name, project_id, external_gateway_info) VALUES ($1, 'spec039-np-router', $2, $3)`,
			[]any{f.router, f.p, `{"network_id":"` + f.external + `"}`}},
		{`INSERT INTO ports (id, name, network_id, project_id, device_id, device_owner, mac_address, fixed_ips)
		  VALUES ($1, '', $2, NULL, $3, 'network:router_gateway', $4, '[]'::jsonb)`,
			[]any{f.gwPort, f.external, f.router, mac(7)}},
		{`INSERT INTO ports (id, name, network_id, project_id, mac_address, status, fixed_ips, device_owner, device_id)
		  VALUES ($1, '', $2, $3, $4, 'ACTIVE', $5::jsonb, 'network:router_interface', $6)`,
			[]any{f.ifacePort, f.net, f.p, mac(6), fixed(f.subnet, f.ip(39, 1)), f.router}},
		{`INSERT INTO router_interfaces (id, router_id, port_id, subnet_id) VALUES ($1, $2, $3, $4)`,
			[]any{f.iface, f.router, f.ifacePort, f.subnet}},
		{`INSERT INTO security_groups (id, name, project_id, description) VALUES ($1, 'spec039-np-group', $2, '')`, []any{f.group, f.p}},
		{`INSERT INTO security_group_rules (id, security_group_id, direction, ethertype) VALUES ($1, $2, 'ingress', 'IPv4')`,
			[]any{f.rule, f.group}},
		{`INSERT INTO floating_ips (id, project_id, floating_network_id, floating_ip_address, status) VALUES ($1, $2, $3, $4, 'DOWN')`,
			[]any{f.floatingIP, f.p, f.external, f.externalPrefix + ".12"}},
		{`INSERT INTO port_forwardings (id, project_id, floatingip_id, internal_port_id, internal_ip_address, external_port, internal_port, protocol)
		  VALUES ($1, $2, $3, $4, $5, 2039, 22, 'tcp')`, []any{f.pf, f.p, f.floatingIP, f.trunkPort, f.ip(39, 5)}},
		{`INSERT INTO qos_policies (id, project_id, name) VALUES ($1, $2, 'spec039-np-qos')`, []any{f.qos, f.p}},
		{`INSERT INTO qos_bandwidth_limit_rules (id, qos_policy_id, max_kbps, direction) VALUES ($1, $2, 500, 'egress')`,
			[]any{f.bwRule, f.qos}},
		{`INSERT INTO rbac_policies (id, project_id, object_type, object_id, target_tenant, action)
		  VALUES ($1, $2, 'network', $3, $4, 'access_as_shared')`, []any{f.rbac, f.p, f.net, f.other}},
		{`INSERT INTO trunks (id, name, description, project_id, port_id) VALUES ($1, 'spec039-np-trunk', '', $2, $3)`,
			[]any{f.trunk, f.p, f.trunkPort}},
		{`INSERT INTO trunk_subports (trunk_id, port_id, segmentation_type, segmentation_id) VALUES ($1, $2, 'vlan', 100)`,
			[]any{f.trunk, f.subPort}},
		{`INSERT INTO address_scopes (id, project_id, name, ip_version) VALUES ($1, $2, 'spec039-np-scope', 4)`, []any{f.scope, f.p}},
		{`INSERT INTO subnet_pools (id, project_id, name, prefixes) VALUES ($1, $2, 'spec039-np-pool', $3)`,
			[]any{f.pool, f.p, []string{fmt.Sprintf("10.%d.0.0/16", 200+f.octet%50)}}},
		{`INSERT INTO metering_labels (id, name, project_id) VALUES ($1, 'spec039-np-label', $2)`, []any{f.label, f.p}},
		{`INSERT INTO metering_label_rules (id, metering_label_id, remote_ip_prefix) VALUES ($1, $2, '10.0.0.0/8')`,
			[]any{f.labelRule, f.label}},
	}
}

func (f *npFix) exec(t *testing.T, stmts []npStmt) {
	t.Helper()
	ctx := context.Background()
	if err := database.WithTx(ctx, testPool, func(tx database.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s.sql, s.args...); err != nil {
				return fmt.Errorf("%s: %w", s.sql, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("fixtures: %v", err)
	}
}

// restore puts the fixtures back after a write; a read leaves them as they were.
func (f *npFix) restore(t *testing.T) {
	t.Helper()
	if !f.dirty {
		return
	}
	f.exec(t, append(f.wipe(), f.inserts()...))
	f.dirty = false
}

// authenticate makes req the caller's, a caller of p, and notes a write so the next request meets
// restored fixtures.
func (f *npFix) authenticate(req *http.Request, c policytest.Caller) {
	if req.Method != http.MethodGet {
		f.dirty = true
	}
	req.Header.Set("X-Test-Project", f.p)
	req.Header.Set("X-Test-Roles", strings.Join(c.Roles, ","))
}

// params are the fixture ids a case's path names.
func (f *npFix) params(c policytest.Case) map[string]string {
	rest := strings.TrimPrefix(c.Path, "/v2.0/")
	ids := []struct{ prefix, id string }{
		{"networks/", f.net}, {"subnets/", f.subnet}, {"ports/", f.port},
		{"security-groups/", f.group}, {"security-group-rules/", f.rule}, {"routers/", f.router},
		{"floatingips/", f.floatingIP}, {"quotas/", f.p}, {"qos/policies/", f.qos},
		{"rbac-policies/", f.rbac}, {"trunks/", f.trunk}, {"address-scopes/", f.scope},
		{"subnetpools/", f.pool}, {"network-ip-availabilities/", f.net},
		{"metering/metering-labels/", f.label}, {"metering/metering-label-rules/", f.labelRule},
		{"agents/", f.agent},
	}
	params := map[string]string{"project": f.p, "pf_id": f.pf, "rule_id": f.bwRule}
	for _, x := range ids {
		if strings.HasPrefix(rest, x.prefix) {
			params["id"] = x.id
		}
	}
	return params
}

// body is a valid request body for the case, setting no attribute that enters a match rule unless
// the route takes nothing else, so a refused caller meets the route's rule and not a body check.
func (f *npFix) body(c policytest.Case) string {
	switch c.Method + " " + c.Path {
	case "POST /v2.0/networks":
		return `{"network": {"name": "spec039-np-created"}}`
	case "PUT /v2.0/networks/:id", "PATCH /v2.0/networks/:id":
		return `{"network": {"name": "spec039-np-renamed"}}`
	case "POST /v2.0/subnets":
		return `{"subnet": {"network_id": "` + f.net + `", "name": "spec039-np-created", "cidr": "` + f.ip(37, 0) +
			`/24", "ip_version": 4, "enable_dhcp": false}}`
	case "PUT /v2.0/subnets/:id", "PATCH /v2.0/subnets/:id":
		return `{"subnet": {"name": "spec039-np-renamed"}}`
	case "POST /v2.0/ports":
		return `{"port": {"network_id": "` + f.net + `", "name": "spec039-np-created"}}`
	case "PUT /v2.0/ports/:id", "PATCH /v2.0/ports/:id":
		return `{"port": {"name": "spec039-np-renamed"}}`
	case "POST /v2.0/security-groups":
		return `{"security_group": {"name": "spec039-np-created"}}`
	case "PUT /v2.0/security-groups/:id", "PATCH /v2.0/security-groups/:id":
		return `{"security_group": {"description": "spec039"}}`
	case "POST /v2.0/security-group-rules":
		return `{"security_group_rule": {"security_group_id": "` + f.group +
			`", "direction": "egress", "ethertype": "IPv4", "protocol": "tcp", "port_range_min": 8039, "port_range_max": 8039}}`
	case "POST /v2.0/routers":
		return `{"router": {"name": "spec039-np-created"}}`
	case "PUT /v2.0/routers/:id":
		return `{"router": {"name": "spec039-np-renamed"}}`
	case "PUT /v2.0/routers/:id/add_router_interface":
		return `{"subnet_id": "` + f.subnet2 + `"}`
	case "PUT /v2.0/routers/:id/remove_router_interface":
		return `{"subnet_id": "` + f.subnet + `"}`
	case "POST /v2.0/routers/:id/l3-agents":
		return `{"agent_id": "` + f.agent + `"}`
	case "POST /v2.0/floatingips":
		return `{"floatingip": {"floating_network_id": "` + f.external + `"}}`
	case "PUT /v2.0/floatingips/:id":
		return `{"floatingip": {"description": "spec039"}}`
	case "POST /v2.0/floatingips/:id/port_forwardings":
		return `{"port_forwarding": {"internal_port_id": "` + f.trunkPort + `", "internal_ip_address": "` + f.ip(39, 5) +
			`", "internal_port": 80, "external_port": 8080, "protocol": "tcp"}}`
	case "PUT /v2.0/floatingips/:id/port_forwardings/:pf_id":
		return `{"port_forwarding": {"description": "spec039"}}`
	case "POST /v2.0/qos/policies":
		return `{"policy": {"name": "spec039-np-created"}}`
	case "PUT /v2.0/qos/policies/:id":
		return `{"policy": {"description": "spec039"}}`
	case "POST /v2.0/qos/policies/:id/bandwidth_limit_rules":
		return `{"bandwidth_limit_rule": {"max_kbps": 1000, "direction": "ingress"}}`
	case "PUT /v2.0/qos/policies/:id/bandwidth_limit_rules/:rule_id":
		return `{"bandwidth_limit_rule": {"max_kbps": 2000}}`
	case "POST /v2.0/rbac-policies":
		return `{"rbac_policy": {"object_type": "network", "object_id": "` + f.net + `", "target_tenant": "` + f.q +
			`", "action": "access_as_shared"}}`
	case "PUT /v2.0/rbac-policies/:id":
		return `{"rbac_policy": {"target_tenant": "` + f.q + `"}}`
	case "POST /v2.0/trunks":
		return `{"trunk": {"name": "spec039-np-created", "port_id": "` + f.freePort + `"}}`
	case "PUT /v2.0/trunks/:id":
		return `{"trunk": {"name": "spec039-np-renamed"}}`
	case "PUT /v2.0/trunks/:id/add_subports":
		return `{"sub_ports": [{"port_id": "` + f.addPort + `", "segmentation_type": "vlan", "segmentation_id": 101}]}`
	case "PUT /v2.0/trunks/:id/remove_subports":
		return `{"sub_ports": [{"port_id": "` + f.subPort + `"}]}`
	case "POST /v2.0/address-scopes":
		return `{"address_scope": {"name": "spec039-np-created", "ip_version": 4}}`
	case "PUT /v2.0/address-scopes/:id":
		return `{"address_scope": {"name": "spec039-np-renamed"}}`
	case "POST /v2.0/subnetpools":
		return `{"subnetpool": {"name": "spec039-np-created", "prefixes": ["` + fmt.Sprintf("10.%d.0.0/16", 150+f.octet%50) + `"]}}`
	case "PUT /v2.0/subnetpools/:id":
		return `{"subnetpool": {"name": "spec039-np-renamed"}}`
	case "POST /v2.0/metering/metering-labels":
		return `{"metering_label": {"name": "spec039-np-created"}}`
	case "POST /v2.0/metering/metering-label-rules":
		return `{"metering_label_rule": {"metering_label_id": "` + f.label +
			`", "remote_ip_prefix": "192.168.39.0/24", "direction": "egress"}}`
	}
	return ""
}

// neutronPolicyEngine is Network's router for an entry as production builds it — the error envelope
// first, then the user routes (the node route is not a user route, §0) — behind the test auth stand-in.
func neutronPolicyEngine(t *testing.T, rel apiversion.Release) (*Service, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(ErrorEnvelope())
	r.Use(func(c *gin.Context) {
		if p := c.GetHeader("X-Test-Project"); p != "" {
			c.Set("project_id", p)
		}
		c.Set("roles", policytest.HeaderRoles(c))
	})
	svc := NewService(testPool, rel, "stub", nil)
	svc.RegisterRoutes(&r.RouterGroup)
	return svc, r
}

// neutronCases are the routes the engine serves, each with the contract's rule. Built from what is
// served and what the contract says, not from the record under test.
func neutronCases(t *testing.T, engine *gin.Engine) []policytest.Case {
	t.Helper()
	var cases []policytest.Case
	served := map[string]bool{}
	for _, r := range engine.Routes() {
		key := r.Method + " " + r.Path
		served[key] = true
		row, ok := npRoutes[key]
		if !ok {
			t.Errorf("%s: served, but contracts/network-policy.md §2 lists no row for it", key)
			continue
		}
		cases = append(cases, policytest.Case{Method: r.Method, Path: r.Path, Rule: common.Rule{Name: row.rule}})
	}
	for key := range npRoutes {
		if !served[key] {
			t.Errorf("contract row %s is not served", key)
		}
	}
	if len(npRoutes) != npUserRoutes {
		t.Errorf("%d contract rows; §6 counts %d user routes", len(npRoutes), npUserRoutes)
	}
	return cases
}

// TestNeutronRouteRecord: the engine serves exactly the recorded routes, each recorded with the
// contract's rule (a show hiding, an update, delete or member action showing through the resource's
// get_* rule), and every contract row is recorded.
func TestNeutronRouteRecord(t *testing.T) {
	svc, engine := neutronPolicyEngine(t, testRelease)
	record := svc.RouteRecord()
	policytest.CompareRoutes(t, engine, record)

	recorded := map[string]bool{}
	for _, c := range policytest.Expand(record) {
		key := c.Method + " " + c.Path
		row, ok := npRoutes[key]
		if !ok {
			t.Errorf("%s: recorded, but the contract lists no row for it", key)
			continue
		}
		recorded[key] = true
		if row.rule != "" && c.Rule.Name != row.rule {
			t.Errorf("%s: recorded rule %q; the contract checks %q", key, c.Rule.Name, row.rule)
		}
		switch row.shape {
		case np403e:
			if c.When != common.Before {
				t.Errorf("%s: recorded %s; upstream checks %s before any lookup", key, c.When, row.rule)
			}
		case np404b:
			if !c.Rule.Hide {
				t.Errorf("%s: %s does not hide the resource; a refused show answers 404", key, c.Rule.Name)
			}
		case np403or404, npAct:
			if c.Rule.Show == nil || c.Rule.Show.Name != row.showRule {
				t.Errorf("%s: %s shows through %v; the contract's 403/404 reads %s", key, c.Rule.Name, c.Rule.Show, row.showRule)
			}
		}
	}
	for key := range npRoutes {
		if !recorded[key] {
			t.Errorf("contract row %s is not recorded", key)
		}
	}
}

// TestNeutronRoutePersonas: every route as every caller under both releases answers the contract's
// verdict (FR-016, FR-017, FR-017b).
func TestNeutronRoutePersonas(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	_, engine := neutronPolicyEngine(t, testRelease)
	policytest.Suite{
		Engine: func(t *testing.T, rel apiversion.Release) *gin.Engine {
			_, e := neutronPolicyEngine(t, rel)
			return e
		},
		Authenticate: f.authenticate,
		Params:       f.params,
		Body:         f.body,
		Seed:         f.restore,
		Refusal:      npRefusal,
		RefusalText:  "is disallowed by policy",
	}.Run(t, neutronCases(t, engine))
}

// npSend sends a case as a caller, as the harness does.
func npSend(engine *gin.Engine, f *npFix, c policytest.Case, caller policytest.Caller, params map[string]string) *httptest.ResponseRecorder {
	body := f.body(c)
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(c.Method, policytest.URL(c.Path, params), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(c.Method, policytest.URL(c.Path, params), nil)
	}
	f.authenticate(req, caller)
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

func npWrapped(kind, message string) map[string]any {
	return map[string]any{"NeutronError": map[string]any{"type": kind, "message": message, "detail": ""}}
}

// TestNeutronRefusalEnvelopes: the whole body of every refusal, which a substring cannot pin (§1.3):
// a refused show is the bare pecan body, without the NeutronError wrapper; a refused update or delete
// the wrapped HTTPNotFound or PolicyNotAuthorized; a refused create PolicyNotAuthorized with the bare
// rule, no parentheses (§1.4).
func TestNeutronRefusalEnvelopes(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	_, engine := neutronPolicyEngine(t, testRelease)
	for _, c := range neutronCases(t, engine) {
		row := npRoutes[c.Method+" "+c.Path]
		for _, caller := range policytest.Callers {
			if npPasses(caller, row.actual) {
				continue
			}
			var want map[string]any
			switch row.shape {
			case np404b:
				want = map[string]any{"type": "HTTPNotFound", "message": npHidden, "detail": ""}
			case np403, np403e:
				want = npWrapped("PolicyNotAuthorized", row.forbidden())
			case np403or404:
				want = npWrapped("HTTPNotFound", npHidden)
				if npPasses(caller, row.showFor) {
					want = npWrapped("PolicyNotAuthorized", row.forbidden())
				}
			case npAct:
				if !npPasses(caller, row.showFor) {
					continue // "404 as today" (FR-017b): the body is not fixed by the contract
				}
				want = npWrapped("PolicyNotAuthorized", row.forbidden())
			default:
				continue
			}
			f.restore(t)
			w := npSend(engine, f, c, caller, f.params(c))
			var got map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, want) {
				wantJSON, _ := json.Marshal(want)
				t.Errorf("%s as %s: %d %s; want exactly %s", c.Name(), caller.Name, w.Code, w.Body.String(), wantJSON)
			}
		}
	}
}

// npListed is where a list route's items sit and which fixture it must list to a caller who may read it
// ("" for the discovery lists, which hold no fixture: listed means not empty).
func (f *npFix) npListed(path string) (key, idKey, id string) {
	switch path {
	case "/v2.0/availability_zones":
		return "availability_zones", "", ""
	case "/v2.0/service-providers":
		return "service_providers", "", ""
	case "/v2.0/networks":
		return "networks", "id", f.net
	case "/v2.0/subnets":
		return "subnets", "id", f.subnet
	case "/v2.0/ports":
		return "ports", "id", f.port
	case "/v2.0/security-groups":
		return "security_groups", "id", f.group
	case "/v2.0/security-group-rules":
		return "security_group_rules", "id", f.rule
	case "/v2.0/routers":
		return "routers", "id", f.router
	case "/v2.0/floatingips":
		return "floatingips", "id", f.floatingIP
	case "/v2.0/floatingips/:id/port_forwardings":
		return "port_forwardings", "id", f.pf
	case "/v2.0/qos/policies":
		return "policies", "id", f.qos
	case "/v2.0/qos/policies/:id/bandwidth_limit_rules":
		return "bandwidth_limit_rules", "id", f.bwRule
	case "/v2.0/rbac-policies":
		return "rbac_policies", "id", f.rbac
	case "/v2.0/trunks":
		return "trunks", "id", f.trunk
	case "/v2.0/address-scopes":
		return "address_scopes", "id", f.scope
	case "/v2.0/subnetpools":
		return "subnetpools", "id", f.pool
	case "/v2.0/network-ip-availabilities":
		return "network_ip_availabilities", "network_id", f.net
	case "/v2.0/metering/metering-labels":
		return "metering_labels", "id", f.label
	case "/v2.0/metering/metering-label-rules":
		return "metering_label_rules", "id", f.labelRule
	case "/v2.0/agents":
		return "agents", "id", f.agent
	}
	return "", "", ""
}

// TestNeutronListsFilterNeverRefuse: a list is never refused (§1.3 filter): every caller gets 200, and
// the fixture is listed exactly to the callers who pass the list's get_* rule.
func TestNeutronListsFilterNeverRefuse(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	f.restore(t)
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := neutronPolicyEngine(t, rel)
		for _, c := range neutronCases(t, engine) {
			row := npRoutes[c.Method+" "+c.Path]
			if row.shape != npFilter {
				continue
			}
			key, idKey, id := f.npListed(c.Path)
			if key == "" {
				t.Errorf("%s: no fixture named for the list", c.Name())
				continue
			}
			for _, caller := range policytest.Callers {
				w := npSend(engine, f, c, caller, f.params(c))
				if w.Code != http.StatusOK {
					t.Errorf("%s, %s as %s: %d %s; want 200, a list is filtered, never refused",
						entry, c.Name(), caller.Name, w.Code, w.Body.String())
					continue
				}
				var got map[string][]map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
					t.Errorf("%s, %s as %s: %v (%s)", entry, c.Name(), caller.Name, err, w.Body.String())
					continue
				}
				listed := len(got[key]) > 0
				if id != "" {
					listed = slices.ContainsFunc(got[key], func(item map[string]any) bool { return item[idKey] == id })
				}
				if want := npPasses(caller, row.persona(entry)); listed != want {
					t.Errorf("%s, %s as %s: fixture listed = %v; want %v (%s)", entry, c.Name(), caller.Name, listed, want, row.persona(entry))
				}
			}
		}
	}
}

// TestNeutronNetworkListSharedAndExternal: get_network's +shared and +external clauses need no role
// (§1.2): a reader of another project, and a caller of the network's own project holding no reader
// role, list the shared and the external network and not the private one.
func TestNeutronNetworkListSharedAndExternal(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	f.restore(t)
	shared := seedExternalNetwork(t, "spec039-np-shared-"+uuid.NewString()[:6], f.p, true, false)
	external := seedExternalNetwork(t, "spec039-np-external-"+uuid.NewString()[:6], f.p, false, true)
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := neutronPolicyEngine(t, rel)
		for _, who := range []struct {
			name, project, roles string
		}{
			{"a reader of another project", f.q, common.RoleReader},
			{"a caller of the network's project without reader", f.p, "heat_stack_owner"},
		} {
			code, body := doReq(engine, http.MethodGet, "/v2.0/networks", map[string]string{
				"X-Test-Project": who.project, "X-Test-Roles": who.roles})
			if code != http.StatusOK {
				t.Errorf("%s, %s: %d %s; want 200", entry, who.name, code, body)
				continue
			}
			var got struct {
				Networks []struct {
					ID string `json:"id"`
				} `json:"networks"`
			}
			if err := json.Unmarshal([]byte(body), &got); err != nil {
				t.Fatalf("%s: %v", body, err)
			}
			listed := map[string]bool{}
			for _, n := range got.Networks {
				listed[n.ID] = true
			}
			if !listed[shared] || !listed[external] || listed[f.net] {
				t.Errorf("%s, %s: shared listed %v, external %v, private %v; want true, true, false",
					entry, who.name, listed[shared], listed[external], listed[f.net])
			}
		}
	}
}

// TestNeutronQuotaOtherProject: §2.8 — another project's quota and defaults need manager of the
// caller's own project ("rule:get_quota is disallowed by policy"), its details an administrator
// (AdminRequired); the caller's own needs no role at all.
func TestNeutronQuotaOtherProject(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	adminRequired := "User does not have admin privileges: Only admin is authorized to access quotas for another project."
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := neutronPolicyEngine(t, rel)
		for _, path := range []string{"/v2.0/quotas/%s", "/v2.0/quotas/%s/default", "/v2.0/quotas/%s/default.json",
			"/v2.0/quotas/%s/details", "/v2.0/quotas/%s/details.json"} {
			details := strings.Contains(path, "details")
			for _, caller := range policytest.Callers {
				hdr := map[string]string{"X-Test-Project": f.p, "X-Test-Roles": strings.Join(caller.Roles, ",")}
				own, other := fmt.Sprintf(path, f.p), fmt.Sprintf(path, f.q)
				if code, body := doReq(engine, http.MethodGet, own, hdr); code != http.StatusOK {
					t.Errorf("%s, own %s as %s: %d %s; want 200", entry, own, caller.Name, code, body)
				}
				code, body := doReq(engine, http.MethodGet, other, hdr)
				allowed := slices.Contains(caller.Roles, common.RoleManager)
				wantType, wantMessage := "PolicyNotAuthorized", "rule:get_quota is disallowed by policy"
				if details {
					allowed = slices.Contains(caller.Roles, common.RoleAdmin)
					wantType, wantMessage = "AdminRequired", adminRequired
				}
				if allowed {
					if code != http.StatusOK {
						t.Errorf("%s, another project's %s as %s: %d %s; want 200", entry, other, caller.Name, code, body)
					}
					continue
				}
				var got map[string]any
				_ = json.Unmarshal([]byte(body), &got)
				if want := npWrapped(wantType, wantMessage); code != http.StatusForbidden || !reflect.DeepEqual(got, want) {
					t.Errorf("%s, another project's %s as %s: %d %s; want 403 %v", entry, other, caller.Name, code, body, want)
				}
			}
		}
	}
}

// TestNeutronAutoAllocatedTopologyOtherProject: §2.11 — a non-administrator naming another project's
// topology is refused by the plugin before any policy: 403 NotAuthorized "Not authorized.".
func TestNeutronAutoAllocatedTopologyOtherProject(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := neutronPolicyEngine(t, rel)
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			for _, caller := range policytest.Callers {
				if slices.Contains(caller.Roles, common.RoleAdmin) {
					continue
				}
				code, body := doReq(engine, method, "/v2.0/auto-allocated-topology/"+f.q, map[string]string{
					"X-Test-Project": f.p, "X-Test-Roles": strings.Join(caller.Roles, ",")})
				var got map[string]any
				_ = json.Unmarshal([]byte(body), &got)
				if want := npWrapped("NotAuthorized", "Not authorized."); code != http.StatusForbidden || !reflect.DeepEqual(got, want) {
					t.Errorf("%s, %s another project's topology as %s: %d %s; want 403 %v", entry, method, caller.Name, code, body, want)
				}
			}
		}
	}
}

// TestNeutronAutoAllocatedTopologyInvalidProject: an administrator naming a project that is not a
// project id is refused 400 "invalid project_id", as a network create naming one is (ownerOf). It was
// bound into a uuid column — a 500 on PostgreSQL, a network stored under project "default" on SQLite.
func TestNeutronAutoAllocatedTopologyInvalidProject(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	_, engine := neutronPolicyEngine(t, testRelease)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		code, body := doReq(engine, method, "/v2.0/auto-allocated-topology/default", map[string]string{
			"X-Test-Project": f.p, "X-Test-Roles": common.RoleAdmin})
		var got map[string]any
		_ = json.Unmarshal([]byte(body), &got)
		if want := npWrapped("BadRequest", "invalid project_id"); code != http.StatusBadRequest || !reflect.DeepEqual(got, want) {
			t.Errorf("%s the topology of project \"default\" as an administrator: %d %s; want 400 %v", method, code, body, want)
		}
	}
	var stored int
	if err := testPool.QueryRow(context.Background(),
		"SELECT COUNT(*) FROM networks WHERE project_id::text = 'default'").Scan(&stored); err != nil || stored != 0 {
		t.Errorf("networks stored under project \"default\": %d (%v); want none", stored, err)
	}
}

// TestNeutronAgentReadsRefuseUnknownIDs: the agent-scheduler reads are checked before any lookup
// (§1.3 403e), so a caller who fails them is refused even for a router or network that does not exist.
func TestNeutronAgentReadsRefuseUnknownIDs(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	_, engine := neutronPolicyEngine(t, testRelease)
	gone := uuid.NewString()
	for _, path := range []string{"/v2.0/routers/:id/l3-agents", "/v2.0/networks/:id/dhcp-agents"} {
		row := npRoutes["GET "+path]
		code, body := doReq(engine, http.MethodGet, policytest.URL(path, map[string]string{"id": gone}), map[string]string{
			"X-Test-Project": f.p, "X-Test-Roles": common.RoleMember})
		var got map[string]any
		_ = json.Unmarshal([]byte(body), &got)
		if want := npWrapped("PolicyNotAuthorized", row.forbidden()); code != http.StatusForbidden || !reflect.DeepEqual(got, want) {
			t.Errorf("GET %s for an unknown id as a member: %d %s; want 403 %v", path, code, body, want)
		}
	}
}
