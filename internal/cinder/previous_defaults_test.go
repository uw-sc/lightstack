package cinder

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// SPEC-039 US2, FR-009: under previous Block Storage reads each rule's new default OR its deprecated
// one, so any role on the project does what the project's owner may; the administrator rows and
// os-reimage (no deprecated default) stay refused. The same requests under actual answer the new
// defaults.
func TestCinderPreviousDefaults(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	type request struct {
		name, method, path, body string
	}
	do := func(entry, roles string, r request) (int, string) {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := policyEngine(t, rel)
		seedPolicyFixtures(t)
		return doReq(engine, r.method, r.path, r.body, map[string]string{
			"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": roles})
	}
	refused := func(code int, body, rule string) bool {
		return code == http.StatusForbidden && strings.Contains(body, "Policy doesn't allow "+rule+" to be performed.")
	}

	// A reader-only caller writes its project's volume under previous (owner, or the empty
	// deprecated rule of volume:create), and is refused under actual (member).
	writes := []struct {
		r    request
		rule string
	}{
		{request{"create", http.MethodPost, "/v3/volumes", `{"volume": {"size": 1}}`}, "volume:create"},
		{request{"update", http.MethodPut, "/v3/volumes/" + polVol, `{"volume": {"name": "renamed"}}`}, "volume:update"},
		{request{"delete", http.MethodDelete, "/v3/volumes/" + polXVol, ""}, "volume:delete"},
	}
	for _, w := range writes {
		if code, body := do(apiversion.Previous, "reader", w.r); refused(code, body, w.rule) {
			t.Errorf("previous: a reader's volume %s: %d %s; want it past the policy (the deprecated default)", w.r.name, code, body)
		}
		if code, body := do(apiversion.Actual, "reader", w.r); !refused(code, body, w.rule) {
			t.Errorf("actual: a reader's volume %s: %d %s; want 403 naming %s", w.r.name, code, body, w.rule)
		}
	}

	// A caller holding only an operator-defined role creates a volume (volume:create's deprecated
	// rule is empty) and reads it (owner) under previous; under actual neither.
	create := request{"create", http.MethodPost, "/v3/volumes", `{"volume": {"size": 1}}`}
	code, body := do(apiversion.Previous, "heat_stack_owner", create)
	if code != http.StatusAccepted {
		t.Fatalf("previous: an operator-role-only volume create: %d %s; want 202", code, body)
	}
	var created struct {
		Volume struct {
			ID string `json:"id"`
		} `json:"volume"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.Volume.ID == "" {
		t.Fatalf("decode the created volume: %v (%s)", err, body)
	}
	// The reseed of the next request removes the volume; read the fixture, which the same rule
	// governs.
	if code, body := do(apiversion.Previous, "heat_stack_owner", request{"show", http.MethodGet, "/v3/volumes/" + polVol, ""}); code != http.StatusOK {
		t.Errorf("previous: an operator-role-only volume show: %d %s; want 200 (owner)", code, body)
	}
	if code, body := do(apiversion.Actual, "heat_stack_owner", create); !refused(code, body, "volume:create") {
		t.Errorf("actual: an operator-role-only volume create: %d %s; want 403 naming volume:create", code, body)
	}

	// Administrator rows: refused to reader and member under both entries.
	adminRows := []struct {
		r    request
		rule string
	}{
		{request{"os-reset_status", http.MethodPost, "/v3/volumes/" + polVol + "/action", `{"os-reset_status": {"status": "available"}}`}, "volume_extension:volume_admin_actions:reset_status"},
		{request{"os-force_detach", http.MethodPost, "/v3/volumes/" + polVol + "/action", `{"os-force_detach": {}}`}, "volume_extension:volume_admin_actions:force_detach"},
		{request{"os-unmanage", http.MethodPost, "/v3/volumes/" + polVol + "/action", `{"os-unmanage": {}}`}, "volume_extension:volume_unmanage"},
		{request{"type create", http.MethodPost, "/v3/types", `{"volume_type": {"name": "spec039-member"}}`}, "volume_extension:type_create"},
		{request{"type update", http.MethodPut, "/v3/types/" + polType, `{"volume_type": {"description": "d"}}`}, "volume_extension:type_update"},
		{request{"QoS create", http.MethodPost, "/v3/qos-specs", `{"qos_specs": {"name": "spec039-member"}}`}, "volume_extension:qos_specs_manage:create"},
		{request{"QoS delete", http.MethodDelete, "/v3/qos-specs/" + polQoS, ""}, "volume_extension:qos_specs_manage:delete"},
		{request{"quota update", http.MethodPut, "/v3/os-quota-sets/" + polP, `{"quota_set": {"volumes": 20}}`}, "volume_extension:quotas:update"},
	}
	for _, entry := range apiversion.Names() {
		for _, roles := range []string{"reader", "member"} {
			for _, a := range adminRows {
				if code, body := do(entry, roles, a.r); !refused(code, body, a.rule) {
					t.Errorf("%s: %s as %s: %d %s; want 403 naming %s", entry, a.r.name, roles, code, body, a.rule)
				}
			}
		}
	}

	// os-reimage has no deprecated default: a reader is refused under both entries.
	reimage := request{"os-reimage", http.MethodPost, "/v3/volumes/" + polVol + "/action", `{"os-reimage": {"image_id": "` + polImage + `"}}`}
	for _, entry := range apiversion.Names() {
		if code, body := do(entry, "reader", reimage); !refused(code, body, "volume:reimage") {
			t.Errorf("%s: os-reimage as a reader: %d %s; want 403 naming volume:reimage", entry, code, body)
		}
	}
}
