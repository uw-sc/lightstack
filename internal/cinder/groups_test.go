package cinder

import (
	"encoding/json"
	"net/http"
	"testing"
)

// SPEC-020 (cloud-storage#533) — B1: the groups path Horizon reaches through
// python-cinderclient that Lightstack did not serve. N3's os-quota-sets, the other, is
// Block Storage's only quota path since SPEC-039 and is covered in quotas_test.go.

func cinderGroups(t *testing.T, body string) []map[string]any {
	t.Helper()
	var env struct {
		Groups []map[string]any `json:"groups"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("parse groups: %v; body=%s", err, body)
	}
	if env.Groups == nil {
		t.Fatalf("groups key missing or null; body=%s", body)
	}
	return env.Groups
}

// TestGroupsDetailIsNotShadowedByID is the regression test for B1, the defect that
// made Horizon's Create Volume dialog open nothing.
//
// python-cinderclient's groups.list(detailed=True) requests `groups/detail`. Lightstack
// registered only `groups/:id`, so gin matched "detail" as a group id and GetGroup
// answered 500 "failed to get group". Horizon's CreateForm._populate_group_choices
// turns any group_list error into a redirect, so the modal returned an empty 200
// with X-Horizon-Location and the button appeared inert — no traceback anywhere.
//
// The catalog decides which of the two spellings a client uses (flat
// http://host:8776/v3 vs project-scoped .../v3/{project_id}), so both must work.
func TestGroupsDetailIsNotShadowedByID(t *testing.T) {
	requireDB(t)
	r := newCinderTestRouter()
	hdr := cinderAuthHdr(seededProjectID, seededUserID)

	for _, path := range []string{
		"/v3/groups/detail",
		"/v3/" + seededProjectID + "/groups",
		"/v3/" + seededProjectID + "/groups/detail",
	} {
		t.Run(path, func(t *testing.T) {
			code, body := doReq(r, http.MethodGet, path, "", hdr)
			if code != http.StatusOK {
				t.Fatalf("GET %s: code=%d body=%s; want 200", path, code, body)
			}
			// A non-nil array, not the 500 the shadowed route produced.
			cinderGroups(t, body)
		})
	}
}

// TestGroupsIDStillResolves guards the ordering fix from over-correcting: adding the
// static `detail` route must not stop a real group id from matching `:id`. A missing
// group is a 404 — anything else (notably 500) means the route table is wrong again.
func TestGroupsIDStillResolves(t *testing.T) {
	requireDB(t)
	r := newCinderTestRouter()
	hdr := cinderAuthHdr(seededProjectID, seededUserID)

	code, body := doReq(r, http.MethodGet, "/v3/groups/11111111-1111-1111-1111-111111111111", "", hdr)
	if code != http.StatusNotFound {
		t.Errorf("GET unknown group id: code=%d body=%s; want 404", code, body)
	}
}
