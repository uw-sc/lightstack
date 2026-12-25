package cinder

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/database/dbtest"
	"github.com/gin-gonic/gin"
)

// The private types of TestCinderPrivateTypeVisibility and TestCinderTypeLookupRoutes.
const (
	hiddenType  = "03900000-0000-4000-8000-000000000051" // private, granted to nobody
	grantedType = "03900000-0000-4000-8000-000000000052" // private, granted to polP
)

// seedPrivateTypes restores polP's fixtures and adds hiddenType and grantedType, both with the extra
// spec k=v.
func seedPrivateTypes(t *testing.T) {
	t.Helper()
	seedPolicyFixtures(t)
	specs := map[string]string{"k": "v"}
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO volume_types (id, name, is_public, extra_specs) VALUES ($1, 'spec039-hidden', false, $2)", []any{hiddenType, specs}},
		{"INSERT INTO volume_types (id, name, is_public, extra_specs) VALUES ($1, 'spec039-granted', false, $2)", []any{grantedType, specs}},
		{"INSERT INTO volume_type_access (volume_type_id, project_id) VALUES ($1, $2)", []any{grantedType, polP}},
	} {
		if _, err := testPool.Exec(context.Background(), s.sql, s.args...); err != nil {
			t.Fatalf("seed %q: %v", s.sql, err)
		}
	}
}

// typeNotFound asserts upstream's VolumeTypeNotFound for id (exception.py:366-367).
func typeNotFound(t *testing.T, what string, code int, raw, id string) {
	t.Helper()
	assertCinderFault(t, what, code, raw, http.StatusNotFound, "itemNotFound", "Volume type "+id+" could not be found.")
}

// The type list as upstream filters it (api/v3/types.py _get_volume_types, db/api.py
// _process_volume_types_filters and _volume_type_get_query): a non-administrator always gets the
// public types and those granted to its project, whatever it asks; an administrator gets the same by
// default and with is_public=true, the private types with is_public=false, every type with
// is_public=none (api_utils._parse_is_public), and 400 for another value. Showing a type follows the
// same visibility, without the administrator's filter: a hidden type answers VolumeTypeNotFound.
func TestCinderPrivateTypeVisibility(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	type listed struct{ public, granted, hidden bool }
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, tt := range []struct {
			roles, query string
			want         listed
		}{
			{"member", "", listed{true, true, false}},
			{"member", "?is_public=false", listed{true, true, false}},
			{"member", "?is_public=none", listed{true, true, false}},
			{"reader", "", listed{true, true, false}},
			{"admin", "", listed{true, true, false}},
			{"admin", "?is_public=True", listed{true, true, false}},
			{"admin", "?is_public=false", listed{false, true, true}},
			{"admin", "?is_public=None", listed{true, true, true}},
		} {
			seedPrivateTypes(t)
			what := entry + " GET /v3/types" + tt.query + " as " + tt.roles
			code, raw := doReq(engine, http.MethodGet, "/v3/types"+tt.query, "", polHeaders(tt.roles))
			var list struct {
				Types []struct{ ID string } `json:"volume_types"`
			}
			if code != http.StatusOK || json.Unmarshal([]byte(raw), &list) != nil {
				t.Fatalf("%s: %d %s", what, code, raw)
			}
			ids := map[string]bool{}
			for _, vt := range list.Types {
				ids[vt.ID] = true
			}
			if got := (listed{ids[polType], ids[grantedType], ids[hiddenType]}); got != tt.want {
				t.Errorf("%s: listed public, granted, hidden = %v; want %v", what, got, tt.want)
			}
		}
		code, raw := doReq(engine, http.MethodGet, "/v3/types?is_public=maybe", "", polHeaders("admin"))
		assertCinderFault(t, entry+" is_public=maybe", code, raw, http.StatusBadRequest, "badRequest", "Invalid is_public filter [maybe]")

		for _, roles := range []string{"member", "reader", "admin"} {
			seedPrivateTypes(t)
			what := entry + " as " + roles
			if code, raw := doReq(engine, http.MethodGet, "/v3/types/"+grantedType, "", polHeaders(roles)); code != http.StatusOK {
				t.Errorf("%s: show the granted type: %d %s; want 200", what, code, raw)
			}
			code, raw := doReq(engine, http.MethodGet, "/v3/types/"+hiddenType, "", polHeaders(roles))
			if roles == "admin" {
				if code != http.StatusOK {
					t.Errorf("%s: show the hidden type: %d %s; want 200", what, code, raw)
				}
				continue
			}
			typeNotFound(t, what+": show the hidden type", code, raw, hiddenType)
		}
	}
}

// Every route that names a type by id resolves it as a type show does (types_extra_specs.py
// _check_type, types_manage.py, volume_type_access.py → volume_types.get_volume_type): a private type
// the caller may not see, or an id no type has, answers VolumeTypeNotFound — never a 200 for a write
// to nothing.
func TestCinderTypeLookupRoutes(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, tt := range []struct{ roles, id, method, path, body string }{
			{"member", hiddenType, http.MethodGet, "/extra_specs", ""},
			{"member", hiddenType, http.MethodGet, "/extra_specs/k", ""},
			{"admin", polGone, http.MethodGet, "/extra_specs", ""},
			{"admin", polGone, http.MethodGet, "/extra_specs/k", ""},
			{"admin", polGone, http.MethodPost, "/extra_specs", `{"extra_specs": {"k": "v"}}`},
			{"admin", polGone, http.MethodPut, "/extra_specs/k", `{"k": "v"}`},
			{"admin", polGone, http.MethodDelete, "/extra_specs/k", ""},
			{"admin", polGone, http.MethodDelete, "", ""},
			{"admin", polGone, http.MethodPut, "", `{"volume_type": {"description": "d"}}`},
			{"admin", polGone, http.MethodGet, "/os-volume-type-access", ""},
			{"admin", polGone, http.MethodPost, "/action", `{"removeProjectAccess": {"project": "` + polP + `"}}`},
		} {
			seedPrivateTypes(t)
			what := entry + " " + tt.method + " /v3/types/" + tt.id + tt.path + " as " + tt.roles
			code, raw := doReq(engine, tt.method, "/v3/types/"+tt.id+tt.path, tt.body, polHeaders(tt.roles))
			typeNotFound(t, what, code, raw, tt.id)
		}
	}
}

// A type update answers the type without os-volume-type-access:is_public: upstream's access
// extension extends show, index and create, not update (api/contrib/volume_type_access.py:62-96).
func TestCinderTypeUpdateOmitsAccessAttribute(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	for _, entry := range apiversion.Names() {
		seedPolicyFixtures(t)
		code, raw := doReq(servedEngine(t, entry), http.MethodPut, "/v3/types/"+polType,
			`{"volume_type": {"description": "d"}}`, polHeaders("admin"))
		var body map[string]map[string]any
		if code != http.StatusOK || json.Unmarshal([]byte(raw), &body) != nil {
			t.Fatalf("%s: update %d %s; want 200", entry, code, raw)
		}
		if _, got := body["volume_type"]["os-volume-type-access:is_public"]; got {
			t.Errorf("%s: update answered os-volume-type-access:is_public: %s", entry, raw)
		}
		if body["volume_type"]["description"] != "d" {
			t.Errorf("%s: update answered %s; want the updated type", entry, raw)
		}
	}
}

// The type-access actions refuse a body of the wrong shape with 400, and an addProjectAccess on a type
// that does not exist with upstream's VolumeTypeNotFound (volume_types.add_volume_type_access).
func TestCinderTypeAccessActionRefusals(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, tt := range []struct{ id, body, message string }{
			{polType, `{"addProjectAccess": "x"}`, "addProjectAccess must be an object"},
			{polType, `{"removeProjectAccess": {"project": 1}}`, "removeProjectAccess.project must be a string"},
		} {
			seedPolicyFixtures(t)
			code, raw := doReq(engine, http.MethodPost, "/v3/types/"+tt.id+"/action", tt.body, polHeaders("admin"))
			assertCinderFault(t, entry+" "+tt.body, code, raw, http.StatusBadRequest, "badRequest", tt.message)
		}
		code, raw := doReq(engine, http.MethodPost, "/v3/types/"+polGone+"/action",
			`{"addProjectAccess": {"project": "`+polP+`"}}`, polHeaders("admin"))
		assertCinderFault(t, entry+" addProjectAccess on an unknown type", code, raw, http.StatusNotFound, "itemNotFound",
			"Volume type "+polGone+" could not be found.")
	}
}

// A volume body leaves out os-vol-tenant-attr:tenant_id for a caller who fails
// volume_extension:volume_tenant_attribute (contract *Response-attribute rules*). With the role chain
// every caller who may read a volume also passes the rule, so the view is driven directly: a caller
// holding no reader role on its project under actual.
func TestCinderVolumeViewHidesTenantAttribute(t *testing.T) {
	rel, err := apiversion.Select(apiversion.Actual)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(nil, rel, "stub", "", "", nil)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set("project_id", polP)
	c.Set("roles", []string{"heat_stack_owner"})
	view := svc.volumeView(c, volumeRow{ID: polVol, TenantID: polP})
	if _, got := view["os-vol-tenant-attr:tenant_id"]; got {
		t.Errorf("os-vol-tenant-attr:tenant_id rendered for a caller failing volume_tenant_attribute: %v", view)
	}
}

// POST …/types/{id}/extra_specs sets the body's specs and keeps the type's others
// (db.volume_type_extra_specs_update_or_create), answering the body's.
func TestCinderExtraSpecsCreateMerges(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	for _, entry := range apiversion.Names() {
		seedPolicyFixtures(t)
		engine := servedEngine(t, entry)
		code, raw := doReq(engine, http.MethodPost, "/v3/types/"+polType+"/extra_specs", `{"extra_specs": {"k2": "v2"}}`, polHeaders("admin"))
		if code != http.StatusOK || raw != `{"extra_specs":{"k2":"v2"}}` {
			t.Errorf("%s: create %d %s; want 200 with the body's specs", entry, code, raw)
		}
		code, raw = doReq(engine, http.MethodGet, "/v3/types/"+polType+"/extra_specs", "", polHeaders("admin"))
		var got struct {
			ExtraSpecs map[string]string `json:"extra_specs"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(raw), &got) != nil ||
			len(got.ExtraSpecs) != 3 || got.ExtraSpecs["k"] != "v" || got.ExtraSpecs["k2"] != "v2" {
			t.Errorf("%s: stored %d %s; want k, multiattach and k2", entry, code, raw)
		}
	}
}

// Concurrent extra-spec writes of different keys keep every key: upstream upserts each key
// (db.volume_type_extra_specs_update_or_create), so no write overwrites another's with a stale copy of
// the type's specs.
func TestCinderExtraSpecsConcurrentWrites(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	seedPolicyFixtures(t)
	engine := servedEngine(t, apiversion.Actual)
	const n = concurrentRequests
	for round := range 5 {
		codes := make([]int, 2*n)
		dbtest.Concurrently(2*n, func(i int) {
			key := fmt.Sprintf("r%d-k%d", round, i)
			if i%2 == 0 {
				codes[i], _ = doReq(engine, http.MethodPost, "/v3/types/"+polType+"/extra_specs", `{"extra_specs": {"`+key+`": "v"}}`, polHeaders("admin"))
			} else {
				codes[i], _ = doReq(engine, http.MethodPut, "/v3/types/"+polType+"/extra_specs/"+key, `{"`+key+`": "v"}`, polHeaders("admin"))
			}
		})
		code, raw := doReq(engine, http.MethodGet, "/v3/types/"+polType+"/extra_specs", "", polHeaders("admin"))
		var got struct {
			ExtraSpecs map[string]string `json:"extra_specs"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(raw), &got) != nil {
			t.Fatalf("read the specs: %d %s", code, raw)
		}
		for i := range 2 * n {
			if key := fmt.Sprintf("r%d-k%d", round, i); codes[i] != http.StatusOK || got.ExtraSpecs[key] != "v" {
				t.Errorf("round %d: write of %s answered %d, stored %q; want 200 and kept", round, key, codes[i], got.ExtraSpecs[key])
			}
		}
	}
}

// A type created with a description answers it; one created without answers null.
func TestCinderTypeCreateDescription(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	seedPolicyFixtures(t)
	engine := servedEngine(t, apiversion.Actual)
	for _, tt := range []struct{ body, want string }{
		{`{"volume_type": {"name": "spec039-described", "description": "d"}}`, `"d"`},
		{`{"volume_type": {"name": "spec039-undescribed"}}`, `null`},
	} {
		code, raw := doReq(engine, http.MethodPost, "/v3/types", tt.body, polHeaders("admin"))
		var got struct {
			VolumeType struct {
				Description json.RawMessage `json:"description"`
			} `json:"volume_type"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(raw), &got) != nil || string(got.VolumeType.Description) != tt.want {
			t.Errorf("POST /v3/types %s: %d %s; want 200 with description %s", tt.body, code, raw, tt.want)
		}
	}
}
