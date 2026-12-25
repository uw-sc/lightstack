package cinder

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/gin-gonic/gin"
)

// SPEC-039 contracts/block-storage-policy.md *Response-attribute rules*: rules checked with fatal=False
// on the caller's own project, which shape a body and never refuse. Covered: the attributes Lightstack
// renders — os-vol-tenant-attr:tenant_id (volume_extension:volume_tenant_attribute),
// os-vol-host-attr:host (volume_extension:volume_host_attribute), a type's extra_specs
// (volume_extension:access_types_extra_specs), os-volume-type-access:is_public
// (volume_extension:volume_type_access), the limits' used fields (limits_extension:used_limits), and
// the extra specs outside upstream's user-visible set (volume_extension:types_extra_specs:read_sensitive:
// RESKEY:availability_zones, multiattach, replication_enabled, policies/type_extra_specs.py:21-25), in
// type bodies and the …/extra_specs GETs. Lightstack's type list takes no extra_specs filter, so
// upstream's "a filter on a hidden key yields []" has nothing to apply to.
//
// Not rendered by Lightstack, so not added: os-vol-mig-status-attr:migstat/name_id,
// volume_image_metadata, os-extended-snapshot-attributes:project_id/progress, qos_specs_id,
// os-backup-project-attr:project_id/user_id, a group's project_id (3.58+).

// attrAt reads the object a case inspects from a decoded body.
func attrAt(body map[string]any, path ...string) map[string]any {
	var cur any = body
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	if l, ok := cur.([]any); ok { // a list: the fixture's entry
		for _, e := range l {
			if m, ok := e.(map[string]any); ok && (m["id"] == polVol || m["id"] == polType) {
				return m
			}
		}
		return nil
	}
	m, _ := cur.(map[string]any)
	return m
}

func TestCinderResponseAttributes(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	const (
		reader   = "reader"
		member   = "member"
		admin    = "admin"
		operator = "heat_stack_owner"
	)
	cases := []struct {
		entry, roles, path string
		at                 []string
		attr               string
		present            bool
	}{
		// volume show and detail: tenant_id reader/owner, host admin/admin.
		{apiversion.Actual, reader, "/v3/volumes/" + polVol, []string{"volume"}, "os-vol-tenant-attr:tenant_id", true},
		{apiversion.Actual, member, "/v3/volumes/" + polVol, []string{"volume"}, "os-vol-host-attr:host", false},
		{apiversion.Actual, admin, "/v3/volumes/" + polVol, []string{"volume"}, "os-vol-host-attr:host", true},
		{apiversion.Previous, operator, "/v3/volumes/" + polVol, []string{"volume"}, "os-vol-tenant-attr:tenant_id", true},
		{apiversion.Previous, operator, "/v3/volumes/" + polVol, []string{"volume"}, "os-vol-host-attr:host", false},
		{apiversion.Actual, member, "/v3/volumes/detail", []string{"volumes"}, "os-vol-host-attr:host", false},
		{apiversion.Actual, admin, "/v3/volumes/detail", []string{"volumes"}, "os-vol-host-attr:host", true},
		{apiversion.Actual, reader, "/v3/volumes/detail", []string{"volumes"}, "os-vol-tenant-attr:tenant_id", true},
		// type bodies: extra_specs reader/reader (the deprecated rule is admin_api), is_public member/owner.
		{apiversion.Actual, reader, "/v3/types/" + polType, []string{"volume_type"}, "extra_specs", true},
		{apiversion.Previous, operator, "/v3/types/" + polType, []string{"volume_type"}, "extra_specs", false},
		{apiversion.Actual, reader, "/v3/types/" + polType, []string{"volume_type"}, "os-volume-type-access:is_public", false},
		{apiversion.Actual, member, "/v3/types/" + polType, []string{"volume_type"}, "os-volume-type-access:is_public", true},
		{apiversion.Previous, operator, "/v3/types/" + polType, []string{"volume_type"}, "os-volume-type-access:is_public", true},
		{apiversion.Actual, reader, "/v3/types", []string{"volume_types"}, "os-volume-type-access:is_public", false},
		{apiversion.Actual, member, "/v3/types", []string{"volume_types"}, "os-volume-type-access:is_public", true},
		// the default type: the view builder's extra_specs, and no access attribute — the access
		// extension finds no cached type under the id "default" (volume_type_access.py:62-67).
		{apiversion.Actual, reader, "/v3/types/default", []string{"volume_type"}, "extra_specs", true},
		{apiversion.Previous, operator, "/v3/types/default", []string{"volume_type"}, "extra_specs", false},
		{apiversion.Actual, member, "/v3/types/default", []string{"volume_type"}, "os-volume-type-access:is_public", false},
		// limits: the used fields reader/owner; never refused.
		{apiversion.Actual, reader, "/v3/limits", []string{"limits", "absolute"}, "totalVolumesUsed", true},
		{apiversion.Actual, operator, "/v3/limits", []string{"limits", "absolute"}, "totalVolumesUsed", false},
		{apiversion.Actual, operator, "/v3/limits", []string{"limits", "absolute"}, "totalGigabytesUsed", false},
		{apiversion.Actual, operator, "/v3/limits", []string{"limits", "absolute"}, "totalSnapshotsUsed", false},
		{apiversion.Actual, operator, "/v3/limits", []string{"limits", "absolute"}, "totalBackupsUsed", false},
		{apiversion.Actual, operator, "/v3/limits", []string{"limits", "absolute"}, "totalBackupGigabytesUsed", false},
		{apiversion.Previous, operator, "/v3/limits", []string{"limits", "absolute"}, "totalVolumesUsed", true},
	}
	engines := map[string]*gin.Engine{}
	for _, name := range apiversion.Names() {
		rel, err := apiversion.Select(name)
		if err != nil {
			t.Fatal(err)
		}
		_, engines[name] = policyEngine(t, rel)
	}
	seedPolicyFixtures(t)
	for _, tc := range cases {
		code, raw := doReq(engines[tc.entry], http.MethodGet, tc.path, "", map[string]string{
			"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": tc.roles})
		if code != http.StatusOK {
			t.Errorf("%s GET %s as %s: %d %s; want 200 (a response-attribute rule never refuses)", tc.entry, tc.path, tc.roles, code, raw)
			continue
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		obj := attrAt(body, tc.at...)
		if obj == nil {
			t.Errorf("%s GET %s as %s: no %v in %s", tc.entry, tc.path, tc.roles, tc.at, raw)
			continue
		}
		if _, got := obj[tc.attr]; got != tc.present {
			t.Errorf("%s GET %s as %s: %s present = %v; want %v", tc.entry, tc.path, tc.roles, tc.attr, got, tc.present)
		}
	}
}

// TestCinderSensitiveExtraSpecs: a caller who fails read_sensitive (admin/admin) sees only the
// user-visible keys of a type's extra specs, in the type body and the …/extra_specs GETs, and another
// key answers 404; the administrator sees all (contract *User-visible extra specs*).
func TestCinderSensitiveExtraSpecs(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	visible := map[string]any{"multiattach": "<is> True"}
	all := map[string]any{"multiattach": "<is> True", "k": "v"}
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		_, engine := policyEngine(t, rel)
		seedPolicyFixtures(t)
		get := func(path, roles string) (int, map[string]any) {
			code, raw := doReq(engine, http.MethodGet, path, "", map[string]string{
				"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": roles})
			var body map[string]any
			_ = json.Unmarshal([]byte(raw), &body)
			return code, body
		}
		for _, tc := range []struct {
			roles string
			want  map[string]any
		}{{"reader", visible}, {"member", visible}, {"admin", all}} {
			_, body := get("/v3/types/"+polType, tc.roles)
			if got := attrAt(body, "volume_type"); got == nil || !reflect.DeepEqual(got["extra_specs"], tc.want) {
				t.Errorf("%s GET type as %s: extra_specs = %v; want %v", entry, tc.roles, got["extra_specs"], tc.want)
			}
			_, body = get("/v3/types", tc.roles)
			if got := attrAt(body, "volume_types"); got == nil || !reflect.DeepEqual(got["extra_specs"], tc.want) {
				t.Errorf("%s GET types as %s: extra_specs = %v; want %v", entry, tc.roles, got["extra_specs"], tc.want)
			}
			_, body = get("/v3/types/"+polType+"/extra_specs", tc.roles)
			if !reflect.DeepEqual(body["extra_specs"], tc.want) {
				t.Errorf("%s GET extra_specs as %s: %v; want %v", entry, tc.roles, body["extra_specs"], tc.want)
			}
		}
		if code, _ := get("/v3/types/"+polType+"/extra_specs/multiattach", "reader"); code != http.StatusOK {
			t.Errorf("%s GET a user-visible key as a reader: %d; want 200", entry, code)
		}
		if code, _ := get("/v3/types/"+polType+"/extra_specs/k", "reader"); code != http.StatusNotFound {
			t.Errorf("%s GET a sensitive key as a reader: %d; want 404", entry, code)
		}
		if code, _ := get("/v3/types/"+polType+"/extra_specs/k", "admin"); code != http.StatusOK {
			t.Errorf("%s GET a sensitive key as an administrator: %d; want 200", entry, code)
		}
	}
}
