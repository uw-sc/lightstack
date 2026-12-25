package neutron

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// SPEC-024 host-pass follow-up, finding 2 — Horizon's admin Network list rendered "-" in the
// Project column for every network, while the API returned the correct owner in both spellings.
//
// Upstream Horizon assigns that column inside a block guarded by DHCP-agent-scheduler support
// (admin/networks/views.py: `if networks and show_agents_column and
// is_dhcp_agent_scheduler_supported(...)`), so a missing alias blanks a column that has nothing to
// do with DHCP agents. The same block also fetches each network's agents, so the alias and the
// endpoint have to land together — advertising one without the other trades a blank column for an
// error pop-up per row.

// The route is upstream's get_dhcp-agents, administrator-only and checked before any lookup (SPEC-039,
// contracts/network-policy.md §2.2, §1.3 403e): Horizon's admin Network list, which calls it, runs as
// an administrator.

// TestListDHCPAgentsOnNetwork_EmptyForASingleNode: Lightstack runs dnsmasq directly rather than through a
// scheduled agent, so it hosts no DHCP agents and says so. Empty is the honest answer and matches
// GET /v2.0/agents, which reports the same because neutron_agents is never seeded.
func TestListDHCPAgentsOnNetwork_EmptyForASingleNode(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	netID := seedExternalNetwork(t, "agents-own-"+uuid.NewString()[:8], seededProjectID, false, false)

	code, body := doReq(r, http.MethodGet, "/v2.0/networks/"+netID+"/dhcp-agents", neutronAuthHdr(seededProjectID, true))
	if code != http.StatusOK {
		t.Fatalf("GET dhcp-agents: code=%d body=%s; want 200 — a 404 makes Horizon raise an error pop-up per network row", code, body)
	}
	var env struct {
		Agents []map[string]any `json:"agents"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("parse dhcp-agents: %v; body=%s", err, body)
	}
	if len(env.Agents) != 0 {
		t.Errorf("dhcp-agents = %v; want an empty list — Lightstack schedules no DHCP agents", env.Agents)
	}
	if env.Agents == nil {
		t.Errorf("dhcp-agents body is %s; want an \"agents\" key holding [], not a missing or null one", body)
	}
}

// An administrator reaches every project's network; a network that does not exist is 404.
func TestListDHCPAgentsOnNetwork_NotFound(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	path := "/v2.0/networks/" + uuid.NewString() + "/dhcp-agents"
	if code, body := doReq(r, http.MethodGet, path, neutronAuthHdr(seededProjectID, true)); code != http.StatusNotFound {
		t.Errorf("GET %s: code=%d body=%s; want 404", path, code, body)
	}
}

// A non-administrator is refused before the network is looked up — their own, a shared or external
// one, another project's, one that does not exist alike — so the answer says nothing about the network.
func TestListDHCPAgentsOnNetwork_RefusedToNonAdministrators(t *testing.T) {
	requireDB(t)
	requireSecondProject(t)
	r := newNeutronTestRouter()

	for _, tc := range []struct {
		name, id string
	}{
		{"own", seedExternalNetwork(t, "agents-own-"+uuid.NewString()[:8], seededProjectID, false, false)},
		{"shared", seedExternalNetwork(t, "agents-shared-"+uuid.NewString()[:8], otherProjectID, true, false)},
		{"external", seedExternalNetwork(t, "agents-external-"+uuid.NewString()[:8], otherProjectID, false, true)},
		{"another project's private", seedExternalNetwork(t, "agents-other-"+uuid.NewString()[:8], otherProjectID, false, false)},
		{"unknown", uuid.NewString()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := doReq(r, http.MethodGet, "/v2.0/networks/"+tc.id+"/dhcp-agents", neutronAuthHdr(seededProjectID, false))
			if code != http.StatusForbidden || !strings.Contains(body, "rule:get_dhcp-agents is disallowed by policy") {
				t.Errorf("GET dhcp-agents on %s network as a member: code=%d body=%s; want 403 rule:get_dhcp-agents", tc.name, code, body)
			}
		})
	}
}
