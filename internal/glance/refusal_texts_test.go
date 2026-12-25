package glance

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// SPEC-039 FR-005 (T049): every refusal text of contracts/image-policy.md *Lightstack refusal texts
// to replace* — images.go, stores.go, cache.go — is gone, and the request that met it answers
// upstream's refusal instead. Each request is one that meets the Lightstack text today; its expected
// answer is the contract's for that request.
func TestGlanceRefusalTextsAreUpstreams(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	type row struct {
		name, method, path, body string
		project, roles           string
		lightstack               string // today's text, matched as the whole JSON string
		status                   int
		upstream                 string
	}
	rows := []row{
		{"delete a foreign public image", http.MethodDelete, "/v2/images/" + glPublic, "", glQ, "member",
			"not authorized to delete this image", http.StatusForbidden, notAuthorized("delete_image")},
		{"upload to a foreign public image", http.MethodPut, "/v2/images/" + glPublicQueue + "/file", "spec039-data", glQ, "member",
			"not authorized to upload data to this image", http.StatusForbidden, notAuthorized("upload_image")},
		{"add a member as the consumer", http.MethodPost, "/v2/images/" + glImage + "/members", `{"member": "` + glR + `"}`, glQ, "member",
			"not authorized to share this image", http.StatusForbidden, notAuthorized("add_member")},
		{"add a member to a public image", http.MethodPost, "/v2/images/" + glPublic + "/members", `{"member": "` + glR + `"}`, glR, "member",
			"not authorized to share this image", http.StatusForbidden, "Not allowed to create members for image " + glPublic + "."},
		{"list members as the consumer", http.MethodGet, "/v2/images/" + glImage + "/members", "", glQ, "member",
			"not authorized to view image members", http.StatusOK, ""},
		{"list members of a public image", http.MethodGet, "/v2/images/" + glPublic + "/members", "", glR, "member",
			"not authorized to view image members", http.StatusForbidden,
			"Not allowed to list members for image " + glPublic + ": Only shared images have members."},
		{"show a member of a public image", http.MethodGet, "/v2/images/" + glPublic + "/members/" + glQ, "", glR, "member",
			"not authorized", http.StatusNotFound, "Only shared images have members."},
		{"update a member of a public image", http.MethodPut, "/v2/images/" + glPublic + "/members/" + glQ, `{"status": "accepted"}`, glR, "member",
			"not authorized", http.StatusForbidden, "Not allowed to update members for image " + glPublic + "."},
		{"accept a membership as the owner", http.MethodPut, "/v2/images/" + glImage + "/members/" + glQ, `{"status": "accepted"}`, glP, "member",
			"owner can only set status to pending", http.StatusForbidden, notAuthorized("modify_member")},
		{"delete a member as the consumer", http.MethodDelete, "/v2/images/" + glImage + "/members/" + glQ, "", glQ, "member",
			"not authorized", http.StatusForbidden, notAuthorized("delete_member")},
		{"tag a foreign public image", http.MethodPut, "/v2/images/" + glPublic + "/tags/" + glTag, "", glQ, "member",
			"not authorized", http.StatusForbidden, notAuthorized("modify_image")},
		{"untag a foreign public image", http.MethodDelete, "/v2/images/" + glPublic + "/tags/" + glTag, "", glQ, "member",
			"not authorized", http.StatusForbidden, notAuthorized("modify_image")},
		{"deactivate a foreign public image", http.MethodPost, "/v2/images/" + glPublic + "/actions/deactivate", "", glQ, "member",
			"not authorized", http.StatusForbidden, notAuthorized("deactivate")},
		{"reactivate a foreign public image", http.MethodPost, "/v2/images/" + glPublic + "/actions/reactivate", "", glQ, "member",
			"not authorized", http.StatusForbidden, notAuthorized("reactivate")},
		{"store details as a member", http.MethodGet, "/v2/info/stores/detail", "", glP, "member",
			"not authorized to view store details", http.StatusForbidden, notAuthorized("stores_info_detail")},
		{"change the owner as a member", http.MethodPatch, "/v2/images/" + glImage, `[{"op": "replace", "path": "/owner", "value": "` + glR + `"}]`, glP, "member",
			"Cannot modify /owner: it is not a client-writable image property", http.StatusForbidden, "Owner can't be updated by non admin."},
		{"download a deactivated image as a member", http.MethodGet, "/v2/images/" + glDeactivated + "/file", "", glP, "member",
			"image is not active", http.StatusForbidden, "The requested image has been deactivated. Image data download is forbidden."},
	}
	for _, c := range []struct{ method, path, rule string }{
		{http.MethodGet, "/v2/cache", "cache_list"},
		{http.MethodDelete, "/v2/cache", "cache_delete"},
		{http.MethodPut, "/v2/cache/" + glImage, "cache_image"},
		{http.MethodDelete, "/v2/cache/" + glImage, "cache_delete"},
		{http.MethodPost, "/v2/cache/clean", "cache_clean"},
		{http.MethodPost, "/v2/cache/prune", "cache_prune"},
		{http.MethodGet, "/v2/cache/nodes/" + glImage, "list_cached_nodes"},
	} {
		rows = append(rows, row{"cache " + c.rule + " as a member", c.method, c.path, "", glP, "member",
			"Policy doesn't allow glance:" + c.rule + " to be performed. Admin role required.", http.StatusForbidden, notAuthorized(c.rule)})
	}

	rel, err := apiversion.Select(apiversion.Actual)
	if err != nil {
		t.Fatal(err)
	}
	_, engine := glancePolicyEngine(t, rel)
	for _, r := range rows {
		seedGlanceFixtures(t)
		code, body := doReqBody(engine, r.method, r.path, r.body, map[string]string{
			"X-Test-Project": r.project, "X-Test-User": glU, "X-Test-Roles": r.roles})
		if strings.Contains(body, `"`+r.lightstack+`"`) || strings.Contains(body, "Admin role required") || strings.Contains(body, "glance:") {
			t.Errorf("%s: %d %s; Lightstack's own refusal text, want upstream's", r.name, code, body)
		}
		if code != r.status || !strings.Contains(body, r.upstream) {
			t.Errorf("%s: %d %s; want %d containing %q", r.name, code, body, r.status, r.upstream)
		}
	}
}

// TestGlanceNotFoundAndValueTexts: what a request naming something that is not there, or a value
// Lightstack cannot store, answers — upstream's text each, in upstream's order.
func TestGlanceNotFoundAndValueTexts(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	const gone = "03900000-0000-4000-8000-0000000000ff" // an id nothing has
	const noNS = "spec039-none"
	rows := []struct {
		name, method, path, body string
		roles                    string
		status                   int
		text                     string
	}{
		// metadef_namespaces.py:261-278 lets the repository's MetadefNamespaceNotFound through to
		// the outer handler (exception.py:407-409); update and delete replace it (:346-350, :393-397).
		{"show a missing namespace", http.MethodGet, "/v2/metadefs/namespaces/" + noNS, "", common.RoleAdmin,
			http.StatusNotFound, "Metadata definition namespace=" + noNS + " was not found."},
		{"update a missing namespace", http.MethodPut, "/v2/metadefs/namespaces/" + noNS, `{"namespace": "` + noNS + `"}`, common.RoleAdmin,
			http.StatusNotFound, "Namespace " + noNS + " not found"},
		{"delete a missing namespace", http.MethodDelete, "/v2/metadefs/namespaces/" + noNS, "", common.RoleAdmin,
			http.StatusNotFound, "Namespace " + noNS + " not found"},
		// image_tags.py:82-83: a bare HTTPNotFound, after modify_image.
		{"untag a tag the image does not carry", http.MethodDelete, "/v2/images/" + glImage + "/tags/" + noNS, "", common.RoleMember,
			http.StatusNotFound, bareNotFound},
		{"list the members of a missing image", http.MethodGet, "/v2/images/" + gone + "/members", "", common.RoleMember,
			http.StatusNotFound, "Image " + gone + " not found."},
		{"show a member the image does not have", http.MethodGet, "/v2/images/" + glImage + "/members/" + glR, "", common.RoleMember,
			http.StatusNotFound, glR + " not found in the member list of the image " + glImage + "."},
		// add_image binds to the owner as sent (v2/policy.py:243-258): a member naming one that is no
		// project id is refused by it before Lightstack's own check of the id.
		{"create for an owner that is no project id, as a member", http.MethodPost, "/v2/images", `{"owner": "not-a-project"}`, common.RoleMember,
			http.StatusForbidden, "You are not permitted to create images owned by 'not-a-project'"},
		{"create for an owner that is no project id, as the administrator", http.MethodPost, "/v2/images", `{"owner": "not-a-project"}`, common.RoleAdmin,
			http.StatusBadRequest, "Field 'owner' has invalid value 'not-a-project'"},
		// A patch's owner meets upstream's schema (a string of at most 255 characters, or null) in the
		// deserializer, then context.is_admin (images.py:668-669, 689-690, 1943-1947); that it names a
		// project is Lightstack's own check, after both.
		{"give an image an owner that is no project id", http.MethodPatch, "/v2/images/" + glImage,
			`[{"op": "replace", "path": "/owner", "value": "not-a-project"}]`, common.RoleAdmin,
			http.StatusBadRequest, "Field '/owner' has invalid value 'not-a-project'"},
		{"give an image an owner that is no project id, as a member", http.MethodPatch, "/v2/images/" + glImage,
			`[{"op": "replace", "path": "/owner", "value": "not-a-project"}]`, common.RoleMember,
			http.StatusForbidden, "Owner can't be updated by non admin."},
		{"give an image a null owner, as a member", http.MethodPatch, "/v2/images/" + glImage,
			`[{"op": "add", "path": "/owner", "value": null}]`, common.RoleMember,
			http.StatusForbidden, "Owner can't be updated by non admin."},
		{"give an image an owner that is no string, as a member", http.MethodPatch, "/v2/images/" + glImage,
			`[{"op": "replace", "path": "/owner", "value": 7}]`, common.RoleMember,
			http.StatusBadRequest, "Field '/owner' has invalid value '7'"},
	}
	_, engine := glancePolicyEngine(t, testRelease)
	for _, r := range rows {
		seedGlanceFixtures(t)
		code, body := doReqBody(engine, r.method, r.path, r.body, map[string]string{
			"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": r.roles})
		if code != r.status || !strings.Contains(body, r.text) {
			t.Errorf("%s: %d %s; want %d containing %q", r.name, code, body, r.status, r.text)
		}
	}
}

// captureLog sends the process log to a buffer for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = prev })
	return &buf
}

// TestGlanceContextIsAdminRefusalsAreLogged: the two checks upstream hard-codes as context.is_admin
// — `/owner` in a patch (images.py:668-669, 689-690) and a deactivated image's download
// (image_data.py:483-486) — are refusals of context_is_admin through the enforcer, logged as every
// policy refusal is, with upstream's own text on the wire.
func TestGlanceContextIsAdminRefusalsAreLogged(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	_, engine := glancePolicyEngine(t, testRelease)
	for _, r := range []struct{ name, method, path, body, text string }{
		{"change the owner", http.MethodPatch, "/v2/images/" + glImage,
			`[{"op": "replace", "path": "/owner", "value": "` + glR + `"}]`, "Owner can't be updated by non admin."},
		{"download a deactivated image", http.MethodGet, "/v2/images/" + glDeactivated + "/file", "",
			"The requested image has been deactivated. Image data download is forbidden."},
	} {
		seedGlanceFixtures(t)
		logs := captureLog(t)
		code, body := doReqBody(engine, r.method, r.path, r.body, map[string]string{
			"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": common.RoleMember})
		if code != http.StatusForbidden || !strings.Contains(body, r.text) {
			t.Errorf("%s: %d %s; want 403 containing %q", r.name, code, body, r.text)
		}
		if l := logs.String(); !strings.Contains(l, "refused by policy") || !strings.Contains(l, `"rule":"context_is_admin"`) {
			t.Errorf("%s: log %q; want the refusal of context_is_admin", r.name, l)
		}
	}
}

// TestGlanceEmptyPatchIsNoMissingCheck: an empty patch document checks no rule, as upstream
// (images.py:623-628), answers the image, and is not logged as a route whose rule was never checked.
func TestGlanceEmptyPatchIsNoMissingCheck(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	logs := captureLog(t)
	code, body := doReqBody(engine, http.MethodPatch, "/v2/images/"+glImage, `[]`, map[string]string{
		"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": common.RoleReader})
	if code != http.StatusOK || !strings.Contains(body, glImage) {
		t.Errorf("empty patch: %d %s; want 200 with the image", code, body)
	}
	if strings.Contains(logs.String(), "route rule not evaluated") {
		t.Errorf("empty patch logged as a missing check: %s", logs.String())
	}
}
