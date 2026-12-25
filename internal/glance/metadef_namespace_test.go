package glance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// namespaceCall sends a namespace request as a caller of glP holding roles and decodes the answer.
func namespaceCall(t *testing.T, engine *gin.Engine, method, name, body, roles string) (int, map[string]any) {
	t.Helper()
	path := "/v2/metadefs/namespaces"
	if name != "" {
		path += "/" + name
	}
	code, raw := doReqBody(engine, method, path, body,
		map[string]string{"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": roles})
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil && raw != "" {
		t.Fatalf("%s %s: decode %s: %v", method, path, raw, err)
	}
	return code, out
}

// storedNamespace is the visibility and owner a namespace's row holds.
func storedNamespace(t *testing.T, name string) (visibility, owner string) {
	t.Helper()
	if err := testPool.QueryRow(context.Background(),
		"SELECT visibility, COALESCE(owner, '') FROM metadef_namespaces WHERE namespace = $1", name).Scan(&visibility, &owner); err != nil {
		t.Fatalf("read namespace %s: %v", name, err)
	}
	return visibility, owner
}

// TestMetadefNamespaceOwnerDefaults: a namespace created without `owner` is the caller's project's
// (metadef_namespaces.py:156-160), so a reader of that project reads it when private; an update
// without `visibility` makes it private and one without `owner` gives it the caller's project
// (:366-371). Both used to store "": an owner no project matches, and a visibility outside the
// schema's public|private.
func TestMetadefNamespaceOwnerDefaults(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	const name = "spec039-defaults"

	code, created := namespaceCall(t, engine, http.MethodPost, "", `{"namespace": "`+name+`", "visibility": "private"}`, common.RoleAdmin)
	if code != http.StatusCreated || created["owner"] != glP {
		t.Fatalf("create without an owner: %d %v; want 201 owned by %s", code, created, glP)
	}
	if code, shown := namespaceCall(t, engine, http.MethodGet, name, "", common.RoleReader); code != http.StatusOK || shown["owner"] != glP {
		t.Errorf("a reader of the owner shows it: %d %v; want 200 owned by %s", code, shown, glP)
	}

	if _, err := testPool.Exec(context.Background(),
		"UPDATE metadef_namespaces SET visibility = 'public', owner = $2 WHERE namespace = $1", name, glR); err != nil {
		t.Fatal(err)
	}
	code, updated := namespaceCall(t, engine, http.MethodPut, name, `{"namespace": "`+name+`"}`, common.RoleAdmin)
	if code != http.StatusOK || updated["visibility"] != "private" || updated["owner"] != glP {
		t.Errorf("update without visibility and owner: %d %v; want 200, private, owned by %s", code, updated, glP)
	}
	if visibility, owner := storedNamespace(t, name); visibility != "private" || owner != glP {
		t.Errorf("update without visibility and owner stored %q, %q; want private, %s", visibility, owner, glP)
	}

	code, updated = namespaceCall(t, engine, http.MethodPut, name, `{"namespace": "`+name+`", "visibility": "public", "owner": "`+glR+`"}`, common.RoleAdmin)
	if code != http.StatusOK || updated["visibility"] != "public" || updated["owner"] != glR {
		t.Errorf("update with visibility and owner: %d %v; want 200, public, owned by %s", code, updated, glR)
	}
}

// TestMetadefNamespaceResourceTypes: the resource-type associations a namespace is created with are
// stored and shown — name and prefix — to a reader of its project (metadef_namespaces.py:164-174,
// 280-293).
func TestMetadefNamespaceResourceTypes(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	const name = "spec039-associations"

	code, _ := namespaceCall(t, engine, http.MethodPost, "", `{"namespace": "`+name+`", "visibility": "private",
		"resource_type_associations": [{"name": "OS::Glance::Image", "prefix": "hw_"}, {"name": "OS::Nova::Flavor"}]}`, common.RoleAdmin)
	if code != http.StatusCreated {
		t.Fatalf("create with associations: %d; want 201", code)
	}
	code, shown := namespaceCall(t, engine, http.MethodGet, name, "", common.RoleReader)
	assocs, _ := shown["resource_type_associations"].([]any)
	if code != http.StatusOK || len(assocs) != 2 {
		t.Fatalf("show: %d %v; want 200 with two associations", code, shown)
	}
	got := map[string]any{}
	for _, a := range assocs {
		m, _ := a.(map[string]any)
		got[m["name"].(string)] = m["prefix"]
	}
	if got["OS::Glance::Image"] != "hw_" {
		t.Errorf("OS::Glance::Image's prefix: %v; want hw_", got["OS::Glance::Image"])
	}
	if p, ok := got["OS::Nova::Flavor"]; !ok || p != nil {
		t.Errorf("OS::Nova::Flavor: prefix %v (listed %v); want listed without a prefix", p, ok)
	}
}

// TestMetadefNamespaceListAssociations: the namespace list renders each namespace's resource-type
// associations, as show does, and leaves the key out of a namespace without any
// (metadef_namespaces.py:93-114).
func TestMetadefNamespaceListAssociations(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	const name = "spec039-list-associations"

	if code, _ := namespaceCall(t, engine, http.MethodPost, "", `{"namespace": "`+name+`", "visibility": "private",
		"resource_type_associations": [{"name": "OS::Glance::Image", "prefix": "hw_"}]}`, common.RoleAdmin); code != http.StatusCreated {
		t.Fatalf("create with an association: %d; want 201", code)
	}
	code, listed := namespaceCall(t, engine, http.MethodGet, "", "", common.RoleReader)
	entries, _ := listed["namespaces"].([]any)
	byName := map[string]map[string]any{}
	for _, e := range entries {
		m, _ := e.(map[string]any)
		byName[m["namespace"].(string)] = m
	}
	if code != http.StatusOK || byName[name] == nil || byName[glNS] == nil {
		t.Fatalf("list: %d %v; want 200 listing %s and %s", code, listed, name, glNS)
	}
	assocs, _ := byName[name]["resource_type_associations"].([]any)
	if len(assocs) != 1 {
		t.Fatalf("%s's associations: %v; want one", name, byName[name])
	}
	if a, _ := assocs[0].(map[string]any); a["name"] != "OS::Glance::Image" || a["prefix"] != "hw_" {
		t.Errorf("%s's association: %v; want OS::Glance::Image with prefix hw_", name, a)
	}
	if a, present := byName[glNS]["resource_type_associations"]; present {
		t.Errorf("%s lists associations %v; want the key absent", glNS, a)
	}
}

// TestMetadefNamespaceProtectedDelete: a protected namespace is refused deletion after
// delete_metadef_namespace, 403 with upstream's text (domain/__init__.py MetadefNamespace.delete,
// exception.py ProtectedMetadefNamespaceDelete), and stays; once unprotected it is deleted.
func TestMetadefNamespaceProtectedDelete(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	const name = "spec039-protected"

	if code, _ := namespaceCall(t, engine, http.MethodPost, "", `{"namespace": "`+name+`", "protected": true}`, common.RoleAdmin); code != http.StatusCreated {
		t.Fatalf("create a protected namespace: %d; want 201", code)
	}
	code, refused := namespaceCall(t, engine, http.MethodDelete, name, "", common.RoleAdmin)
	if want := "Metadata definition namespace " + name + " is protected and cannot be deleted."; code != http.StatusForbidden || !strings.Contains(fmt.Sprint(refused), want) {
		t.Errorf("delete a protected namespace: %d %v; want 403 containing %q", code, refused, want)
	}
	if code, _ := namespaceCall(t, engine, http.MethodGet, name, "", common.RoleAdmin); code != http.StatusOK {
		t.Errorf("show after the refused delete: %d; want 200", code)
	}
	if code, _ := namespaceCall(t, engine, http.MethodDelete, name, "", common.RoleMember); code != http.StatusForbidden {
		t.Errorf("delete a protected namespace as a member: %d; want delete_metadef_namespace's 403 first", code)
	}
	if code, _ := namespaceCall(t, engine, http.MethodPut, name, `{"namespace": "`+name+`", "protected": false}`, common.RoleAdmin); code != http.StatusOK {
		t.Fatalf("unprotect: %d; want 200", code)
	}
	if code, _ := namespaceCall(t, engine, http.MethodDelete, name, "", common.RoleAdmin); code != http.StatusNoContent {
		t.Errorf("delete the unprotected namespace: %d; want 204", code)
	}
}

// TestMetadefNamespaceUpdateRename: an update's body needs `namespace` (the schema's one mandatory
// attribute, checked before the lookup) and renames the namespace to it, its resource-type
// associations along; a name another namespace has is refused 409 (metadef_namespaces.py:342-385,
// 612-631; metadef_api/namespace.py update).
func TestMetadefNamespaceUpdateRename(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	const name, renamed = "spec039-rename", "spec039-renamed"

	if code, _ := namespaceCall(t, engine, http.MethodPost, "", `{"namespace": "`+name+`", "visibility": "private",
		"resource_type_associations": [{"name": "OS::Nova::Flavor"}]}`, common.RoleAdmin); code != http.StatusCreated {
		t.Fatalf("create: %d; want 201", code)
	}
	const required = "Provided object does not match schema 'namespace': 'namespace' is a required property"
	for _, missing := range []string{"spec039-none", name} {
		if code, out := namespaceCall(t, engine, http.MethodPut, missing, `{"display_name": "x"}`, common.RoleAdmin); code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out), required) {
			t.Errorf("update %s without namespace: %d %v; want 400 containing %q", missing, code, out, required)
		}
	}
	if code, out := namespaceCall(t, engine, http.MethodPost, "", `{"display_name": "x"}`, common.RoleAdmin); code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out), required) {
		t.Errorf("create without namespace: %d %v; want 400 containing %q", code, out, required)
	}
	const notString = "Provided object does not match schema 'namespace': 7 is not of type 'string'"
	if code, out := namespaceCall(t, engine, http.MethodPut, name, `{"namespace": 7}`, common.RoleAdmin); code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out), notString) {
		t.Errorf("update with a numeric namespace: %d %v; want 400 containing %q", code, out, notString)
	}

	code, out := namespaceCall(t, engine, http.MethodPut, name, `{"namespace": "`+renamed+`", "display_name": "Renamed"}`, common.RoleAdmin)
	if code != http.StatusOK || out["namespace"] != renamed || out["display_name"] != "Renamed" {
		t.Fatalf("rename: %d %v; want 200 naming %s", code, out, renamed)
	}
	if code, _ := namespaceCall(t, engine, http.MethodGet, name, "", common.RoleAdmin); code != http.StatusNotFound {
		t.Errorf("show the old name: %d; want 404", code)
	}
	code, shown := namespaceCall(t, engine, http.MethodGet, renamed, "", common.RoleAdmin)
	if assocs, _ := shown["resource_type_associations"].([]any); code != http.StatusOK || len(assocs) != 1 {
		t.Errorf("show the new name: %d %v; want 200 with its association", code, shown)
	}

	const duplicate = "Invalid update. It would result in a duplicate metadata definition namespace with the same name of " + glNS
	if code, out := namespaceCall(t, engine, http.MethodPut, renamed, `{"namespace": "`+glNS+`"}`, common.RoleAdmin); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out), duplicate) {
		t.Errorf("rename onto %s: %d %v; want 409 containing %q", glNS, code, out, duplicate)
	}
	if code, _ := namespaceCall(t, engine, http.MethodGet, renamed, "", common.RoleAdmin); code != http.StatusOK {
		t.Errorf("show after the refused rename: %d; want 200", code)
	}
}
