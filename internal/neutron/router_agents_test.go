package neutron

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// GET /v2.0/routers/{id}/l3-agents answered from an unscoped existence check:
//
//	SELECT EXISTS(SELECT 1 FROM routers WHERE id = $1)
//
// so another project's router returned 200 with an empty agent list while an id belonging to no
// router returned 404. The two answers distinguish existence, which makes the endpoint a probe for
// routers the caller may not see. Its sibling ListDHCPAgentsOnNetwork, added by the same follow-up,
// scopes properly; this one was missed.
//
// The response body is empty either way — Lightstack schedules no agents — so nothing is disclosed except
// the fact of existence. That is still one bit more than a caller is entitled to, and it is the same
// non-disclosure rule the rest of the service follows: an invisible resource is indistinguishable
// from an absent one.

func seedRouter(t *testing.T, name, projectID string) string {
	t.Helper()
	ctx := context.Background()
	id := uuid.NewString()
	if _, err := testPool.Exec(ctx, `
		INSERT INTO routers (id, name, project_id, admin_state_up, status, distributed, ha, created_at, updated_at)
		VALUES ($1, $2, $3, true, 'ACTIVE', false, false, now(), now())
	`, id, name, projectID); err != nil {
		t.Fatalf("seed router %s: %v", name, err)
	}
	t.Cleanup(func() {
		testPool.Exec(ctx, "DELETE FROM routers WHERE id = $1", id) //nolint:errcheck // best-effort
	})
	return id
}

// Since SPEC-039 the route is upstream's get_l3-agents, administrator-only and checked before any
// lookup (contracts/network-policy.md §2.6, §1.3 403e): a non-administrator is refused alike for their
// own router, another project's and one that does not exist, so the answer still discloses nothing.
func TestListL3AgentsOnRouterDoesNotDiscloseOtherProjectsRouters(t *testing.T) {
	requireDB(t)
	requireSecondProject(t)
	r := newNeutronTestRouter()

	foreign := seedRouter(t, "l3-foreign-"+uuid.NewString()[:8], otherProjectID)
	own := seedRouter(t, "l3-own-"+uuid.NewString()[:8], seededProjectID)

	for _, tc := range []struct{ name, id string }{
		{"the caller's own router", own},
		{"another project's router", foreign},
		{"a router that does not exist", uuid.NewString()},
		{"a malformed id", "not-a-uuid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := doReq(r, http.MethodGet, "/v2.0/routers/"+tc.id+"/l3-agents",
				neutronAuthHdr(seededProjectID, false))
			if code != http.StatusForbidden || !strings.Contains(body, "rule:get_l3-agents is disallowed by policy") {
				t.Errorf("GET l3-agents for %s as a member: code=%d body=%s; want 403 rule:get_l3-agents, "+
					"whatever the router", tc.name, code, body)
			}
		})
	}
	for _, id := range []string{uuid.NewString(), "not-a-uuid"} {
		if code, body := doReq(r, http.MethodGet, "/v2.0/routers/"+id+"/l3-agents", neutronAuthHdr(seededProjectID, true)); code != http.StatusNotFound {
			t.Errorf("GET l3-agents for an absent router %q as an administrator: code=%d body=%s; want 404", id, code, body)
		}
	}
}

// An administrator's request answers, with the empty list Lightstack genuinely has.
func TestListL3AgentsOnRouterAnswersForOwnRouter(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()

	own := seedRouter(t, "l3-own-"+uuid.NewString()[:8], seededProjectID)

	code, body := doReq(r, http.MethodGet, "/v2.0/routers/"+own+"/l3-agents",
		neutronAuthHdr(seededProjectID, true))
	if code != http.StatusOK {
		t.Fatalf("GET l3-agents for a router as an administrator: code=%d body=%s; want 200", code, body)
	}
	if agentsLen(t, body) != 0 {
		t.Errorf("agents = %s; want an empty list — Lightstack schedules no L3 agents", body)
	}
}

func agentsLen(t *testing.T, body string) int {
	t.Helper()
	var env struct {
		Agents []map[string]any `json:"agents"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("parse agents: %v; body=%s", err, body)
	}
	return len(env.Agents)
}

// The write path on the same subtree: scheduling a router is the administrator's (create_l3-router), so
// a member is refused before any router is looked up, another project's included.
func TestAddL3AgentToRouterDoesNotDiscloseOtherProjectsRouters(t *testing.T) {
	requireDB(t)
	requireSecondProject(t)
	r := newNeutronTestRouter()

	foreign := seedRouter(t, "l3-add-foreign-"+uuid.NewString()[:8], otherProjectID)

	code, body := doReqBody(r, http.MethodPost, "/v2.0/routers/"+foreign+"/l3-agents",
		`{"agent_id":"`+uuid.NewString()+`"}`, neutronAuthHdr(seededProjectID, false))
	if code != http.StatusForbidden || !strings.Contains(body, "rule:create_l3-router is disallowed by policy") {
		t.Errorf("POST l3-agents on another project's router as a member: code=%d body=%s; want 403 rule:create_l3-router", code, body)
	}
}
