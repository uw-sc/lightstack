package cinder

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
)

// SPEC-039 FR-011: the Block Storage routes upstream keeps to administrators and Lightstack served to
// anyone are refused to a member, under both releases, with upstream's refusal; an administrator
// still reaches them. And no Block Storage refusal speaks Lightstack's own words any more.

// assertCinderFault: the answer is status with upstream Cinder's fault envelope and nothing else,
// {"<fault>": {"code": status, "message": message}} (wsgi.py Fault).
func assertCinderFault(t *testing.T, what string, code int, body string, status int, fault, message string) {
	t.Helper()
	want := map[string]map[string]any{fault: {"code": float64(status), "message": message}}
	var got map[string]map[string]any
	if code != status || json.Unmarshal([]byte(body), &got) != nil || !reflect.DeepEqual(got, want) {
		wantBody, _ := json.Marshal(want)
		t.Errorf("%s: %d %s; want %d %s", what, code, body, status, wantBody)
	}
}

// assertCinderForbidden: upstream Cinder's policy refusal of rule (exception.py:155-165,
// wsgi.py:1313-1340).
func assertCinderForbidden(t *testing.T, what string, code int, body, rule string) {
	t.Helper()
	assertCinderFault(t, what, code, body, http.StatusForbidden, "forbidden", "Policy doesn't allow "+rule+" to be performed.")
}

func TestCinderAdminOnlyGaps(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	gaps := []struct{ method, path, body, rule string }{
		{http.MethodPost, "/v3/volumes/" + polVol + "/action", `{"os-force_detach": {}}`, "volume_extension:volume_admin_actions:force_detach"},
		{http.MethodPost, "/v3/" + polP + "/volumes/" + polVol + "/action", `{"os-force_detach": {}}`, "volume_extension:volume_admin_actions:force_detach"},
		{http.MethodGet, "/v3/qos-specs", "", "volume_extension:qos_specs_manage:get_all"},
		{http.MethodGet, "/v3/qos-specs/" + polQoS, "", "volume_extension:qos_specs_manage:get"},
		{http.MethodGet, "/v3/os-services", "", "volume_extension:services:index"},
		{http.MethodGet, "/v3/" + polP + "/os-services", "", "volume_extension:services:index"},
		{http.MethodGet, "/v3/types/" + polType + "/os-volume-type-access", "", "volume_extension:volume_type_access:get_all_for_type"},
		{http.MethodGet, "/v3/" + polP + "/types/" + polType + "/os-volume-type-access", "", "volume_extension:volume_type_access:get_all_for_type"},
	}
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := policyEngine(t, rel)
		for _, g := range gaps {
			seedPolicyFixtures(t)
			code, body := doReq(engine, g.method, g.path, g.body, map[string]string{
				"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": "member"})
			assertCinderForbidden(t, entry+" "+g.method+" "+g.path+" as a member", code, body, g.rule)

			seedPolicyFixtures(t)
			code, body = doReq(engine, g.method, g.path, g.body, map[string]string{
				"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": "admin"})
			if code == http.StatusForbidden {
				t.Errorf("%s %s %s as an administrator: %d %s; want it served", entry, g.method, g.path, code, body)
			}
		}
	}
}

// TestCinderRefusalsAreUpstreams: every refusal a member meets on the administrators' routes Lightstack
// refused before this feature — types, extra specs, type access, QoS, manage, quotas, admin actions —
// is upstream's envelope and text, none of Lightstack's own ("Admin role required", "cinder:…").
func TestCinderRefusalsAreUpstreams(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	_, engine := policyEngine(t, testRelease)
	member := policytest.Caller{Name: "member", Roles: []string{"member", "reader"}}
	for _, c := range []policytest.Case{
		{Method: http.MethodPost, Path: "/v3/types"},
		{Method: http.MethodPut, Path: "/v3/types/:id"},
		{Method: http.MethodDelete, Path: "/v3/types/:id"},
		{Method: http.MethodPost, Path: "/v3/types/:id/action", Action: "addProjectAccess"},
		{Method: http.MethodPost, Path: "/v3/types/:id/extra_specs"},
		{Method: http.MethodPut, Path: "/v3/types/:id/extra_specs/:key"},
		{Method: http.MethodDelete, Path: "/v3/types/:id/extra_specs/:key"},
		{Method: http.MethodPost, Path: "/v3/qos-specs"},
		{Method: http.MethodPut, Path: "/v3/qos-specs/:id"},
		{Method: http.MethodDelete, Path: "/v3/qos-specs/:id"},
		{Method: http.MethodPost, Path: "/v3/os-volume-manage"},
		{Method: http.MethodGet, Path: "/v3/manageable_volumes"},
		{Method: http.MethodPost, Path: "/v3/os-snapshot-manage"},
		{Method: http.MethodPut, Path: "/v3/os-quota-sets/:id"},
		{Method: http.MethodDelete, Path: "/v3/os-quota-sets/:id"},
		{Method: http.MethodPost, Path: "/v3/volumes/:id/action", Action: "os-reset_status"},
		{Method: http.MethodPost, Path: "/v3/volumes/:id/action", Action: "os-unmanage"},
		{Method: http.MethodPost, Path: "/v3/snapshots/:id/action", Action: "os-reset_status"},
	} {
		seedPolicyFixtures(t)
		want := cinderRefusal(c, member, apiversion.Actual)
		if want == nil {
			t.Fatalf("%s: the contract lets a member through; this test lists admin rows only", c.Name())
		}
		code, body := doReq(engine, c.Method, policytest.URL(c.Path, cinderParams(c)), cinderBody(c), map[string]string{
			"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": "member"})
		if strings.Contains(body, "Admin role required") || strings.Contains(body, "cinder:") {
			t.Errorf("%s as a member: %s; Lightstack's own refusal text, want upstream's", c.Name(), body)
		}
		rule := strings.TrimSuffix(strings.TrimPrefix(want.Body, `"Policy doesn't allow `), ` to be performed."`)
		assertCinderForbidden(t, c.Name()+" as a member", code, body, rule)
	}
}
