package glance

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/google/uuid"
)

// imageOwner is the `owner` of an image body, and whether the body has the key.
func imageOwner(t *testing.T, body string) (owner any, present bool) {
	t.Helper()
	var view map[string]any
	if err := json.Unmarshal([]byte(body), &view); err != nil {
		t.Fatalf("decode image %s: %v", body, err)
	}
	owner, present = view["owner"]
	return owner, present
}

// TestImageViewsRenderOwner: every image view renders `owner` — the create echo, the show, the list
// entry and the patch's answer — and the image schema names it, as upstream's (images.py
// _format_image, get_base_properties). The administrator's `/owner` patch shows the new owner.
func TestImageViewsRenderOwner(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	seedFieldRuleFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	admin := map[string]string{"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": common.RoleAdmin}
	assertOwner := func(what, body, want string) {
		t.Helper()
		if owner, ok := imageOwner(t, body); !ok || owner != want {
			t.Errorf("%s: owner %v (present %v); want %s in %s", what, owner, ok, want, body)
		}
	}

	code, body := doReqBody(engine, http.MethodPost, "/v2/images",
		`{"name": "`+glCreated+`", "disk_format": "raw", "container_format": "bare", "owner": "`+glR+`"}`, admin)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s; want 201", code, body)
	}
	assertOwner("create", body, glR)
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &created)

	_, body = doReqBody(engine, http.MethodGet, "/v2/images/"+created.ID, "", admin)
	assertOwner("show", body, glR)

	_, body = doReqBody(engine, http.MethodGet, "/v2/images?owner="+glR+"&name="+glCreated, "", admin)
	var list struct {
		Images []json.RawMessage `json:"images"`
	}
	if json.Unmarshal([]byte(body), &list) != nil || len(list.Images) != 1 {
		t.Fatalf("list: %s; want one image", body)
	}
	assertOwner("list", string(list.Images[0]), glR)

	code, body = doReqBody(engine, http.MethodPatch, "/v2/images/"+created.ID,
		`[{"op": "replace", "path": "/owner", "value": "`+glQ+`"}]`, admin)
	if code != http.StatusOK {
		t.Fatalf("patch /owner: %d %s; want 200", code, body)
	}
	assertOwner("patch", body, glQ)

	_, body = doReqBody(engine, http.MethodGet, "/v2/schemas/image", "", admin)
	var schema struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	if json.Unmarshal([]byte(body), &schema) != nil || schema.Properties["owner"] == nil {
		t.Errorf("image schema: %s; want an owner property", body)
	} else if schema.Properties["owner"]["maxLength"] != float64(255) {
		t.Errorf("image schema's owner: %v; want maxLength 255", schema.Properties["owner"])
	}
}

// TestImageViewOwnerlessRendersNull: an image without an owner renders `"owner": null`, as upstream
// renders an image whose owner is None.
func TestImageViewOwnerlessRendersNull(t *testing.T) {
	requireDB(t)
	_, engine := glancePolicyEngine(t, testRelease)
	id := ownerlessImage(t, "public")
	_, body := doReqBody(engine, http.MethodGet, "/v2/images/"+id, "", hdr(seededProjectID, common.RoleReader))
	if owner, ok := imageOwner(t, body); !ok || owner != nil {
		t.Errorf("show an ownerless image: owner %v (present %v); want null in %s", owner, ok, body)
	}
}

// ownerlessImage inserts an active image of visibility with no owner (a legacy row), removed at the
// end.
func ownerlessImage(t *testing.T, visibility string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := testPool.Exec(context.Background(),
		`INSERT INTO images (id, name, project_id, status, visibility, disk_format, container_format, size_bytes)
		 VALUES ($1, 'spec039-ownerless', NULL, 'active', $2, 'raw', 'bare', 12)`, id, visibility); err != nil {
		t.Fatalf("insert ownerless image: %v", err)
	}
	t.Cleanup(func() { _, _ = testPool.Exec(context.Background(), "DELETE FROM images WHERE id = $1", id) })
	return id
}

// TestOwnerlessImageRules: get_image binds to the image's owner, its consumer and its visibility
// (`project_id:%(project_id)s or project_id:%(member_id)s or 'public'|'community'|'shared':
// %(visibility)s`), so an ownerless private image — which the lookup finds — is hidden from everyone
// but the administrator: show, download and a write answer the bare 404. An ownerless public image
// is shown, and a write answers 403.
func TestOwnerlessImageRules(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	private, public := ownerlessImage(t, "private"), ownerlessImage(t, "public")
	member := holds(common.RoleMember)
	reader := holds(common.RoleReader)
	rename := `[{"op": "replace", "path": "/name", "value": "spec039-renamed"}]`
	runFieldCases(t, []fieldCase{
		{name: "show an ownerless private image", method: http.MethodGet, path: "/v2/images/" + private, project: glQ,
			steps: []step{hidden(isAdmin)}, ok: http.StatusOK},
		{name: "download an ownerless private image", method: http.MethodGet, path: "/v2/images/" + private + "/file", project: glQ,
			steps: []step{hidden(isAdmin)}, ok: http.StatusOK},
		{name: "patch an ownerless private image", method: http.MethodPatch, path: "/v2/images/" + private, body: rename, project: glQ,
			steps: []step{hidden(isAdmin)}, ok: http.StatusOK},
		{name: "show an ownerless public image", method: http.MethodGet, path: "/v2/images/" + public, project: glQ,
			steps: []step{hidden(reader)}, ok: http.StatusOK},
		{name: "download an ownerless public image", method: http.MethodGet, path: "/v2/images/" + public + "/file", project: glQ,
			steps: []step{hidden(reader), rule("download_image", member)}, ok: http.StatusOK},
		{name: "patch an ownerless public image", method: http.MethodPatch, path: "/v2/images/" + public, body: rename, project: glQ,
			steps: []step{hidden(reader), rule("modify_image", isAdmin)}, ok: http.StatusOK},
	})
}

// TestImageNullOwner: upstream's schema takes a null owner (images.py:1943-1947). The administrator
// creates an ownerless image with it — add_image binds to the owner as sent, so a member is refused
// "…owned by 'None'" (images.py:97-102, v2/policy.py:243-258) — and an administrator's `/owner`
// patch to null leaves the image ownerless (_do_replace). Both render `"owner": null`.
func TestImageNullOwner(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	as := func(roles string) map[string]string {
		return map[string]string{"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": roles}
	}
	const create = `{"name": "spec039-null-owner", "disk_format": "raw", "container_format": "bare", "owner": null}`

	code, body := doReqBody(engine, http.MethodPost, "/v2/images", create, as(common.RoleMember))
	if want := "You are not permitted to create images owned by 'None'"; code != http.StatusForbidden || !strings.Contains(body, want) {
		t.Errorf("create with a null owner as a member: %d %s; want 403 containing %q", code, body, want)
	}

	code, body = doReqBody(engine, http.MethodPost, "/v2/images", create, as(common.RoleAdmin))
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	if created.ID != "" {
		t.Cleanup(func() { _, _ = testPool.Exec(context.Background(), "DELETE FROM images WHERE id = $1", created.ID) })
	}
	if owner, ok := imageOwner(t, body); code != http.StatusCreated || !ok || owner != nil {
		t.Fatalf("create with a null owner as the administrator: %d %s; want 201 with owner null", code, body)
	}
	if _, body = doReqBody(engine, http.MethodGet, "/v2/images/"+created.ID, "", as(common.RoleAdmin)); !strings.Contains(body, `"owner":null`) {
		t.Errorf("show the ownerless image: %s; want owner null", body)
	}

	code, body = doReqBody(engine, http.MethodPatch, "/v2/images/"+glImage,
		`[{"op": "replace", "path": "/owner", "value": null}]`, as(common.RoleAdmin))
	if owner, ok := imageOwner(t, body); code != http.StatusOK || !ok || owner != nil {
		t.Errorf("patch /owner to null as the administrator: %d %s; want 200 with owner null", code, body)
	}
	var stored sql.NullString
	if err := testPool.QueryRow(context.Background(), "SELECT project_id::text FROM images WHERE id = $1", glImage).Scan(&stored); err != nil || stored.Valid {
		t.Errorf("stored owner after the patch: %v (%v); want NULL", stored, err)
	}
}
