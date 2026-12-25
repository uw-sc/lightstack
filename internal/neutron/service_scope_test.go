package neutron

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestNeutronServiceScope: a caller holding the service role reaches every project's resources as an
// administrator does — upstream's model_query_scope_is_project is False for is_service_role, and
// can_set_project_id admits it (neutron-lib db/utils.py, context.py) — so the rules granting service
// decide, not the lookup: another project's network, subnet and port read, its port listed, updated and
// created for it. What upstream gates on is_admin alone stays an administrator's. A member of the same
// project, the control, still reads none of it.
func TestNeutronServiceScope(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	service := map[string]string{"X-Test-Project": f.q, "X-Test-Roles": "service"}
	member := map[string]string{"X-Test-Project": f.q, "X-Test-Roles": "member,reader"}
	frEngines(t, func(entry string, engine *gin.Engine) {
		send := func(method, path, body string, hdr map[string]string) (int, string) {
			f.restore(t)
			if method != http.MethodGet {
				f.dirty = true
			}
			return doJSONReq(engine, method, path, body, hdr)
		}
		for _, c := range []struct {
			name, method, path, body string
			want                     int
			lists                    string // an id the answer holds
		}{
			{"network show", http.MethodGet, "/v2.0/networks/" + f.net, "", http.StatusOK, f.net},
			{"subnet show", http.MethodGet, "/v2.0/subnets/" + f.subnet, "", http.StatusOK, f.subnet},
			{"port show", http.MethodGet, "/v2.0/ports/" + f.port, "", http.StatusOK, f.port},
			{"network list", http.MethodGet, "/v2.0/networks", "", http.StatusOK, f.net},
			{"port list", http.MethodGet, "/v2.0/ports", "", http.StatusOK, f.port},
			{"port update", http.MethodPut, "/v2.0/ports/" + f.port, `{"port": {"name": "spec039-service"}}`, http.StatusOK, f.port},
			{"port create for the project", http.MethodPost, "/v2.0/ports",
				`{"port": {"network_id": "` + f.net + `", "project_id": "` + f.p + `"}}`, http.StatusCreated, f.p},
			// auto_allocate's _validate: is_admin only.
			{"another project's topology", http.MethodGet, "/v2.0/auto-allocated-topology/" + f.p, "", http.StatusForbidden, ""},
		} {
			code, body := send(c.method, c.path, c.body, service)
			if code != c.want || !strings.Contains(body, c.lists) {
				t.Errorf("%s, %s as service: %d %s; want %d holding %s", entry, c.name, code, body, c.want, c.lists)
			}
		}
		if code, body := send(http.MethodGet, "/v2.0/ports/"+f.port, "", member); code != http.StatusNotFound {
			t.Errorf("%s, port show as another project's member: %d %s; want 404", entry, code, body)
		}
	})
}

// TestNeutronServiceListScope: a service's listing keeps the rows its get_* rule grants it (SRC-2).
// Upstream's model query is unscoped for a service, but the policy hook drops every listed item that
// fails the show rule (neutron/pecan_wsgi/hooks/policy_enforcement.py, after: policy.check per item). So
// a service lists another project's networks, subnets and ports, whose rules name service, and none of
// its routers, floating IPs, port forwardings, groups, rules, QoS policies, RBAC policies, trunks,
// address scopes, subnet pools, metering labels or label rules, whose rules bind the project — and the
// show of each of those hides it. A service holding member on the project lists its own as before.
func TestNeutronServiceListScope(t *testing.T) {
	requireDB(t)
	f := newNPFix(t)
	service := map[string]string{"X-Test-Project": f.q, "X-Test-Roles": "service"}
	serviceMember := map[string]string{"X-Test-Project": f.p, "X-Test-Roles": "service,member,reader"}
	lists := []struct {
		name, list, show, id string
		granted              bool // the list's rule names service
	}{
		{"networks", "/v2.0/networks", "/v2.0/networks/" + f.net, f.net, true},
		{"subnets", "/v2.0/subnets", "/v2.0/subnets/" + f.subnet, f.subnet, true},
		{"ports", "/v2.0/ports", "/v2.0/ports/" + f.port, f.port, true},
		{"routers", "/v2.0/routers", "/v2.0/routers/" + f.router, f.router, false},
		{"floating IPs", "/v2.0/floatingips", "/v2.0/floatingips/" + f.floatingIP, f.floatingIP, false},
		// Upstream reads the floating IP in the caller's context (pf_plugin.py _get_fip_obj), unscoped for
		// a service, then filters the forwardings: 200 with none of them.
		{"port forwardings", "/v2.0/floatingips/" + f.floatingIP + "/port_forwardings",
			"/v2.0/floatingips/" + f.floatingIP + "/port_forwardings/" + f.pf, f.pf, false},
		{"security groups", "/v2.0/security-groups", "/v2.0/security-groups/" + f.group, f.group, false},
		{"security group rules", "/v2.0/security-group-rules", "/v2.0/security-group-rules/" + f.rule, f.rule, false},
		{"QoS policies", "/v2.0/qos/policies", "/v2.0/qos/policies/" + f.qos, f.qos, false},
		{"RBAC policies", "/v2.0/rbac-policies", "/v2.0/rbac-policies/" + f.rbac, f.rbac, false},
		{"trunks", "/v2.0/trunks", "/v2.0/trunks/" + f.trunk, f.trunk, false},
		{"address scopes", "/v2.0/address-scopes", "/v2.0/address-scopes/" + f.scope, f.scope, false},
		{"subnet pools", "/v2.0/subnetpools", "/v2.0/subnetpools/" + f.pool, f.pool, false},
		{"metering labels", "/v2.0/metering/metering-labels", "/v2.0/metering/metering-labels/" + f.label, f.label, false},
		{"metering label rules", "/v2.0/metering/metering-label-rules",
			"/v2.0/metering/metering-label-rules/" + f.labelRule, f.labelRule, false},
	}
	frEngines(t, func(entry string, engine *gin.Engine) {
		f.restore(t)
		for _, l := range lists {
			code, body := doJSONReq(engine, http.MethodGet, l.list, "", service)
			if code != http.StatusOK || strings.Contains(body, l.id) != l.granted {
				t.Errorf("%s, %s listed by another project's service: %d %s; want 200, holding %s: %v", entry, l.name, code, body, l.id, l.granted)
			}
			if !l.granted {
				if code, body := doJSONReq(engine, http.MethodGet, l.show, "", service); code != http.StatusNotFound {
					t.Errorf("%s, %s shown to another project's service: %d %s; want 404", entry, l.name, code, body)
				}
			}
			if code, body := doJSONReq(engine, http.MethodGet, l.list, "", serviceMember); code != http.StatusOK || !strings.Contains(body, l.id) {
				t.Errorf("%s, %s listed by the project's service and member: %d %s; want 200 holding %s", entry, l.name, code, body, l.id)
			}
		}
	})
}
