package neutron

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/google/uuid"
)

// SPEC-039 US3 (T049, Network): each Lightstack refusal text of contracts/network-policy.md §5's
// "Refusal texts" rows no longer appears, and upstream's whole match rule (§1.4) does, for the request
// that sets the one attribute the site checks. Requests combining attributes, and every other attribute
// of §3.1, are field_rules_test.go's (T062).
//
// Sites: CreateNetwork's shared and router:external, UpdateNetwork's router:external, CreatePort's and
// UpdatePort's device_owner (deviceOwnerRule), CreateFloatingIP's floating_ip_address, and CreateRouter's
// and UpdateRouter's external_gateway_info enable_snat and external_fixed_ips (gatewayRules).

func TestNeutronRefusalTexts(t *testing.T) {
	requireDB(t)
	p, q := createTestProject(t, "spec039-texts-p"), createTestProject(t, "spec039-texts-q")
	octet := rand.IntN(250)

	private := seedExternalNetwork(t, "spec039-texts-private-"+uuid.NewString()[:6], p, false, false)
	shared := seedExternalNetwork(t, "spec039-texts-shared-"+uuid.NewString()[:6], p, true, false)
	sharedGateway := fmt.Sprintf("10.36.%d.1", octet)
	seedSubnet(t, shared, "spec039-texts-shared", fmt.Sprintf("10.36.%d.0/24", octet), &sharedGateway, 4, false)
	t.Cleanup(func() { mustExec(t, "DELETE FROM ports WHERE network_id = $1", shared) })

	prefix := fmt.Sprintf("100.%d.%d", 90+rand.IntN(20), rand.IntN(250))
	external := seedExternalNetwork(t, "spec039-texts-ext-"+uuid.NewString()[:6], q, false, true)
	externalGateway := prefix + ".1"
	externalSubnet := seedSubnet(t, external, "spec039-texts-ext", prefix+".0/24", &externalGateway, 4, false)
	storeTestPools(t, externalSubnet, [2]string{prefix + ".10", prefix + ".40"})

	router := uuid.NewString()
	mustExec(t, `INSERT INTO routers (id, name, project_id) VALUES ($1, 'spec039-texts-router', $2)`, router, p)
	t.Cleanup(func() {
		mustExec(t, "DELETE FROM ports WHERE device_id = $1", router)
		mustExec(t, "DELETE FROM routers WHERE id = $1", router)
	})

	// A port of project q on p's shared network: its owner may update it, but not give it a network:
	// device owner (FR-062).
	qPort := uuid.NewString()
	mustExec(t, `INSERT INTO ports (id, name, network_id, project_id, mac_address, status, fixed_ips, device_owner)
		VALUES ($1, 'spec039-texts-port', $2, $3, $4, 'ACTIVE', '[]'::jsonb, 'compute:nova')`,
		qPort, shared, q, fmt.Sprintf("fa:16:3e:36:%02x:01", octet))

	memberOfP := map[string]string{"X-Test-Project": p, "X-Test-Roles": "member"}
	memberOfQ := map[string]string{"X-Test-Project": q, "X-Test-Roles": "member"}
	gatewayRule := func(action, sub string) string {
		return "(rule:" + action + " and (rule:" + action + ":external_gateway_info and (rule:" + action +
			":external_gateway_info:network_id and rule:" + action + ":external_gateway_info:" + sub + "))) is disallowed by policy"
	}

	sites := []struct {
		site, method, path, body string
		hdr                      map[string]string
		today, upstream          string
	}{
		{"network.go:562", http.MethodPost, "/v2.0/networks", `{"network": {"name": "spec039-texts", "shared": true}}`, memberOfP,
			"only an administrator may create a shared network",
			"(rule:create_network and rule:create_network:shared) is disallowed by policy"},
		{"network.go:576", http.MethodPost, "/v2.0/networks", `{"network": {"name": "spec039-texts", "router:external": true}}`, memberOfP,
			"only an administrator may set router:external",
			"(rule:create_network and rule:create_network:router:external) is disallowed by policy"},
		{"network.go:1228", http.MethodPut, "/v2.0/networks/" + private, `{"network": {"router:external": false}}`, memberOfP,
			"only an administrator may set router:external",
			"(rule:update_network and rule:update_network:router:external) is disallowed by policy"},
		{"ports.go:941 create", http.MethodPost, "/v2.0/ports",
			`{"port": {"network_id": "` + shared + `", "device_owner": "network:dhcp"}}`, memberOfQ,
			"(rule:create_port:device_owner) is disallowed by policy",
			"(rule:create_port and rule:create_port:device_owner) is disallowed by policy"},
		{"ports.go:941 update", http.MethodPut, "/v2.0/ports/" + qPort, `{"port": {"device_owner": "network:dhcp"}}`, memberOfQ,
			"(rule:update_port:device_owner) is disallowed by policy",
			"(rule:update_port and rule:update_port:device_owner) is disallowed by policy"},
		{"floatingip.go:231", http.MethodPost, "/v2.0/floatingips",
			`{"floatingip": {"floating_network_id": "` + external + `", "floating_ip_address": "` + prefix + `.15"}}`, memberOfP,
			"(rule:create_floatingip:floating_ip_address) is disallowed by policy",
			"(rule:create_floatingip and rule:create_floatingip:floating_ip_address) is disallowed by policy"},
		{"router_gateway.go:87 create enable_snat", http.MethodPost, "/v2.0/routers",
			`{"router": {"name": "spec039-texts", "external_gateway_info": {"network_id": "` + external + `", "enable_snat": false}}}`, memberOfP,
			"(rule:create_router:external_gateway_info:enable_snat) is disallowed by policy",
			gatewayRule("create_router", "enable_snat")},
		{"router_gateway.go:87 create external_fixed_ips", http.MethodPost, "/v2.0/routers",
			`{"router": {"name": "spec039-texts", "external_gateway_info": {"network_id": "` + external +
				`", "external_fixed_ips": [{"subnet_id": "` + externalSubnet + `"}]}}}`, memberOfP,
			"(rule:create_router:external_gateway_info:external_fixed_ips) is disallowed by policy",
			gatewayRule("create_router", "external_fixed_ips")},
		{"router_gateway.go:87 update enable_snat", http.MethodPut, "/v2.0/routers/" + router,
			`{"router": {"external_gateway_info": {"network_id": "` + external + `", "enable_snat": false}}}`, memberOfP,
			"(rule:update_router:external_gateway_info:enable_snat) is disallowed by policy",
			gatewayRule("update_router", "enable_snat")},
	}

	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := neutronPolicyEngine(t, rel)
		for _, s := range sites {
			code, body := doJSONReq(engine, s.method, s.path, s.body, s.hdr)
			if strings.Contains(body, s.today) {
				t.Errorf("%s, %s: answers Lightstack's text %q: %s", entry, s.site, s.today, body)
			}
			var got struct {
				NeutronError *struct {
					Type    string `json:"type"`
					Message string `json:"message"`
					Detail  string `json:"detail"`
				} `json:"NeutronError"`
			}
			_ = json.Unmarshal([]byte(body), &got)
			if code != http.StatusForbidden || got.NeutronError == nil || got.NeutronError.Type != "PolicyNotAuthorized" ||
				got.NeutronError.Message != s.upstream || got.NeutronError.Detail != "" {
				t.Errorf("%s, %s: %d %s; want 403 PolicyNotAuthorized %q", entry, s.site, code, body, s.upstream)
			}
		}
	}
}
