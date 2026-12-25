package neutron

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// TestQoSRuleNotFound: a bandwidth limit rule its policy does not hold is upstream's QosRuleNotFound
// (neutron_lib/exceptions/qos.py) on show, update and delete; the rules of a policy the caller cannot
// read are its QosPolicyNotFound.
func TestQoSRuleNotFound(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	p := createTestProject(t, "spec039-qosrule")
	policy := uuid.NewString()
	mustExec(t, `INSERT INTO qos_policies (id, project_id, name) VALUES ($1, $2, 'spec039-qosrule')`, policy, p)
	t.Cleanup(func() { mustExec(t, "DELETE FROM qos_policies WHERE id = $1", policy) })
	hdr := map[string]string{"X-Test-Project": p, "X-Test-Roles": "manager"}
	// A rule id that is not a UUID is absent too, not a failed read: the column is uuid on PostgreSQL
	// (SQLite cannot show the difference).
	for _, rule := range []string{uuid.NewString(), "not-a-uuid"} {
		path := "/v2.0/qos/policies/" + policy + "/bandwidth_limit_rules/" + rule
		want := "QoS rule " + rule + " for policy " + policy + " could not be found."
		for _, m := range []struct{ method, body string }{
			{http.MethodGet, ""}, {http.MethodPut, `{"bandwidth_limit_rule":{"max_kbps":1000}}`}, {http.MethodDelete, ""},
		} {
			code, body := doJSONReq(r, m.method, path, m.body, hdr)
			if code != http.StatusNotFound {
				t.Errorf("%s rule %s: %d %s; want 404", m.method, rule, code, body)
				continue
			}
			assertNeutronError(t, body, "QosRuleNotFound", want)
		}
	}
	code, body := doReq(r, http.MethodGet, "/v2.0/qos/policies/"+uuid.NewString()+"/bandwidth_limit_rules", hdr)
	if code != http.StatusNotFound {
		t.Fatalf("rules of an absent policy: %d %s; want 404", code, body)
	}
	assertNeutronShape(t, neutronError(t, body), "QosPolicyNotFound")
}
