package nova

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
)

// SPEC-039 FR-005: every Compute refusal Lightstack words itself — the operation names it passed to
// its admin-only helper (flavors.go, aggregates.go, migrations.go, console.go, tenant_usage.go,
// handlers.go), the quota texts (quotas.go, common/project.go), the tenant-usage show text
// (tenant_usage.go) and the evacuate / os-resetState texts (advanced_actions.go) — answers upstream's
// instead: 403 {"forbidden": {"code": 403, "message": "Policy doesn't allow <rule> to be performed."}},
// <rule> as contracts/compute-policy.md names it. Lightstack's text appears nowhere in the answer.

// novaRefusalText is one refusal Lightstack words today: the request, as a member of polP, and the
// rule the contract names for it.
type novaRefusalText struct {
	method, path, action string
	id                   string // the path's :id; "" is the fixture's
	rule                 string // upstream's
	today                string // Lightstack's text, which must no longer appear
}

var novaRefusalTexts = []novaRefusalText{
	{http.MethodPost, "/v2.1/flavors", "", "", "os_compute_api:os-flavor-manage:create", "flavor-create"},
	{http.MethodDelete, "/v2.1/flavors/:id", "", "", "os_compute_api:os-flavor-manage:delete", "flavor-delete"},
	{http.MethodPost, "/v2.1/flavors/:id/os-extra_specs", "", "", "os_compute_api:os-flavor-extra-specs:create", "flavor-extra-specs-create"},
	{http.MethodPut, "/v2.1/flavors/:id/os-extra_specs/:key", "", "", "os_compute_api:os-flavor-extra-specs:update", "flavor-extra-specs-update"},
	{http.MethodDelete, "/v2.1/flavors/:id/os-extra_specs/:key", "", "", "os_compute_api:os-flavor-extra-specs:delete", "flavor-extra-specs-delete"},
	{http.MethodPost, "/v2.1/flavors/:id/action", "addTenantAccess", "", "os_compute_api:os-flavor-access:add_tenant_access", "flavor-access-modify"},
	{http.MethodPost, "/v2.1/flavors/:id/action", "removeTenantAccess", "", "os_compute_api:os-flavor-access:remove_tenant_access", "flavor-access-modify"},
	{http.MethodGet, "/v2.1/flavors/:id/os-flavor-access", "", "", "os_compute_api:os-flavor-access", "flavor-access-list"},
	{http.MethodGet, "/v2.1/os-hypervisors", "", "", "os_compute_api:os-hypervisors:list", "os-hypervisors:index"},
	{http.MethodGet, "/v2.1/os-hypervisors/detail", "", "", "os_compute_api:os-hypervisors:list-detail", "os-hypervisors:detail"},
	{http.MethodGet, "/v2.1/os-hypervisors/statistics", "", "", "os_compute_api:os-hypervisors:statistics", "allow os-hypervisors:statistics"},
	{http.MethodGet, "/v2.1/os-services", "", "", "os_compute_api:os-services:list", "os-services:index"},
	{http.MethodGet, "/v2.1/os-simple-tenant-usage", "", "", "os_compute_api:os-simple-tenant-usage:list", "os-simple-tenant-usage:index"},
	{http.MethodGet, "/v2.1/os-simple-tenant-usage/:id", "", polQ, "os_compute_api:os-simple-tenant-usage:show", "allow os-simple-tenant-usage:show"},
	{http.MethodGet, "/v2.1/os-quota-sets/:id", "", polQ, "os_compute_api:os-quota-sets:show", "reading another project's quota"},
	{http.MethodGet, "/v2.1/os-quota-sets/:id/detail", "", polQ, "os_compute_api:os-quota-sets:detail", "reading another project's quota"},
	{http.MethodPut, "/v2.1/os-quota-sets/:id", "", "", "os_compute_api:os-quota-sets:update", "quota updates"},
	{http.MethodDelete, "/v2.1/os-quota-sets/:id", "", "", "os_compute_api:os-quota-sets:delete", "quota deletes"},
	{http.MethodGet, "/v2.1/os-migrations", "", "", "os_compute_api:os-migrations:index", "allow os-migrations:index"},
	{http.MethodGet, "/v2.1/os-console-auth-tokens/:token", "", "", "os_compute_api:os-console-auth-tokens", "os-console-auth-tokens:show"},
	{http.MethodGet, "/v2.1/os-aggregates", "", "", "os_compute_api:os-aggregates:index", "allow os-aggregates:index"},
	{http.MethodPost, "/v2.1/os-aggregates", "", "", "os_compute_api:os-aggregates:create", "allow os-aggregates:create"},
	{http.MethodGet, "/v2.1/os-aggregates/:id", "", "", "os_compute_api:os-aggregates:show", "allow os-aggregates:show"},
	{http.MethodPut, "/v2.1/os-aggregates/:id", "", "", "os_compute_api:os-aggregates:update", "allow os-aggregates:update"},
	{http.MethodDelete, "/v2.1/os-aggregates/:id", "", "", "os_compute_api:os-aggregates:delete", "allow os-aggregates:delete"},
	{http.MethodPost, "/v2.1/os-aggregates/:id/action", "add_host", "", "os_compute_api:os-aggregates:add_host", "os-aggregates:action"},
	{http.MethodPost, "/v2.1/os-aggregates/:id/action", "remove_host", "", "os_compute_api:os-aggregates:remove_host", "os-aggregates:action"},
	{http.MethodPost, "/v2.1/os-aggregates/:id/action", "set_metadata", "", "os_compute_api:os-aggregates:set_metadata", "os-aggregates:action"},
	{http.MethodPost, "/v2.1/servers/:id/action", "evacuate", "", "os_compute_api:os-evacuate", "allow evacuate"},
	{http.MethodPost, "/v2.1/servers/:id/action", "os-resetState", "", "os_compute_api:os-admin-actions:reset_state", "allow os-resetState"},
}

// TestNovaRefusalTextsAreUpstreams: each refusal above, as a member of polP under both releases,
// answers upstream's envelope and text, and neither Lightstack's wording nor "Admin role required"
// appears in it.
func TestNovaRefusalTextsAreUpstreams(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := novaPolicyEngine(t, rel)
		for _, r := range novaRefusalTexts {
			c := policytest.Case{Method: r.method, Path: r.path, Action: r.action}
			// The rule is the contract's (novaRules), not a second copy that could drift from it.
			if novaRules[r.rule] == "" {
				t.Fatalf("%s: rule %s is not in the contract's tables", c.Name(), r.rule)
			}
			params := novaParams(c)
			if r.id != "" {
				params["id"] = r.id
			}
			seedNovaPolicyFixtures(t)
			code, body := doReq(engine, r.method, policytest.URL(r.path, params), novaBody(c), novaHeaders(polP, "member"))
			what := entry + " " + c.Name() + " as a member"
			if strings.Contains(body, "Admin role required") || strings.Contains(body, r.today) {
				t.Errorf("%s: %s; Lightstack's own refusal text (%q), want upstream's", what, body, r.today)
			}
			assertNovaForbidden(t, what, code, body, r.rule)
		}
	}
}
