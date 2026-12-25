package glance

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
)

// SPEC-039 US4a, FR-017, FR-017a, FR-017b (T063): contracts/image-policy.md *Field-level rules* and
// *Lightstack today vs upstream* — the rules a request meets by what it carries or by whose image it
// names, as every caller under both releases. The answers are the contract's (and upstream Glance's,
// glance/api/v2/{images,image_data,image_members,metadef_namespaces,policy}.py), written out per
// request; nothing here reads the rules under test. The fixtures are policy_routes_test.go's, plus
// glP's images of every visibility in every status a write needs.

// glP's further images: by visibility, the active, queued (stage) and uploading (glance-direct
// import) one. The shared ones are shared with glQ.
const (
	glPublicStaged    = "03900000-0000-4000-8000-000000000b01"
	glSharedQueued    = "03900000-0000-4000-8000-000000000b02"
	glSharedStaged    = "03900000-0000-4000-8000-000000000b03"
	glCommunity       = "03900000-0000-4000-8000-000000000b04"
	glCommunityQueued = "03900000-0000-4000-8000-000000000b05"
	glCommunityStaged = "03900000-0000-4000-8000-000000000b06"
	glPublicDeact     = "03900000-0000-4000-8000-000000000b07" // public, deactivated
	glNSPublic        = "spec039-ns-public"                    // public, owned by glP
	glCreated         = "spec039-field-rules"                  // the name of every image a case creates
	glTaskType        = "api_image_import"                     // the type of every task a case creates: one upstream's schema takes
)

// glVisible is glP's images a caller of another project sees, by visibility: active, queued,
// uploading.
var glVisible = map[string][3]string{
	"public":    {glPublic, glPublicQueue, glPublicStaged},
	"shared":    {glImage, glSharedQueued, glSharedStaged},
	"community": {glCommunity, glCommunityQueued, glCommunityStaged},
}

// seedFieldRuleFixtures restores policy_routes_test.go's fixtures, then adds glP's further images,
// the tag on every image of glP, glR as a second (pending) member of glImage, and glP's public
// namespace. The images a case created under another owner and the tasks a case created are removed
// first.
func seedFieldRuleFixtures(t *testing.T) {
	t.Helper()
	seedGlanceFixtures(t)
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{"DELETE FROM images WHERE name = $1", []any{glCreated}},
		{"DELETE FROM image_tasks WHERE type = $1 AND owner = $2", []any{glTaskType, glU}},
		{`INSERT INTO images (id, name, project_id, status, visibility, disk_format, container_format, size_bytes) VALUES
		  ($1, 'spec039-public-staged', $8, 'uploading', 'public', 'raw', 'bare', 12),
		  ($2, 'spec039-shared-queued', $8, 'queued', 'shared', 'raw', 'bare', NULL),
		  ($3, 'spec039-shared-staged', $8, 'uploading', 'shared', 'raw', 'bare', 12),
		  ($4, 'spec039-community', $8, 'active', 'community', 'raw', 'bare', 1024),
		  ($5, 'spec039-community-queued', $8, 'queued', 'community', 'raw', 'bare', NULL),
		  ($6, 'spec039-community-staged', $8, 'uploading', 'community', 'raw', 'bare', 12),
		  ($7, 'spec039-public-deactivated', $8, 'deactivated', 'public', 'raw', 'bare', 1024)`,
			[]any{glPublicStaged, glSharedQueued, glSharedStaged, glCommunity, glCommunityQueued, glCommunityStaged, glPublicDeact, glP}},
		{"INSERT INTO image_members (image_id, member_id, status) VALUES ($1, $3, 'accepted'), ($2, $3, 'accepted'), ($4, $5, 'pending')",
			[]any{glSharedQueued, glSharedStaged, glQ, glImage, glR}},
		{"INSERT INTO image_tags (image_id, tag) SELECT id, $2 FROM images WHERE project_id = $1 AND id <> $3",
			[]any{glP, glTag, glImage}},
		{"INSERT INTO metadef_namespaces (namespace, visibility, owner) VALUES ($1, 'public', $2)", []any{glNSPublic, glP}},
	} {
		if _, err := testPool.Exec(context.Background(), s.sql, s.args...); err != nil {
			t.Fatalf("seed %q: %v", s.sql, err)
		}
	}
}

// seedFieldRuleProject is seedGlanceProject, and the images a case created under another owner and
// the tasks a case created removed at the end.
func seedFieldRuleProject(t *testing.T) {
	t.Helper()
	seedGlanceProject(t)
	t.Cleanup(func() {
		if _, err := testPool.Exec(context.Background(), "DELETE FROM images WHERE name = $1", glCreated); err != nil {
			t.Errorf("cleanup created images: %v", err)
		}
		if _, err := testPool.Exec(context.Background(), "DELETE FROM image_tasks WHERE type = $1 AND owner = $2", glTaskType, glU); err != nil {
			t.Errorf("cleanup created tasks: %v", err)
		}
	})
}

// holds is a persona check: the caller holds role. Every rule is "admin or …", so the administrator
// holds them all; isAdmin is a check only the administrator passes — context_is_admin, and every
// rule a caller fails by the target (another project's image or namespace).
func holds(role string) func(policytest.Caller) bool {
	return func(c policytest.Caller) bool {
		return slices.Contains(c.Roles, common.RoleAdmin) || slices.Contains(c.Roles, role)
	}
}

var isAdmin = holds(common.RoleAdmin)

// step is one check of a request in upstream's order and the answer of a caller who fails it.
type step struct {
	pass   func(policytest.Caller) bool
	status int
	text   string
}

// rule is a policy rule's straight refusal: 403 "You are not authorized to complete <name> action.".
func rule(name string, pass func(policytest.Caller) bool) step {
	return step{pass, http.StatusForbidden, notAuthorized(name)}
}

// hidden is get_image or get_metadef_namespace refused: the bare 404 (the 403/404† and ‡ shapes as
// a step before the route's rule).
func hidden(pass func(policytest.Caller) bool) step {
	return step{pass, http.StatusNotFound, bareNotFound}
}

// unlessAdmin is a check only the administrator passes, answered status and text: an image or
// namespace the lookup hides, and upstream's hard-coded administrator checks.
func unlessAdmin(status int, text string) step { return step{isAdmin, status, text} }

// fieldCase is one request as every caller of project: the checks it meets in order, the status of a
// caller who passes them all, the texts that caller's body shows, and one only the administrator's
// shows (a row a list hides from everyone else).
type fieldCase struct {
	name, method, path, body, project string
	steps                             []step
	ok                                int
	shows                             []string
	adminOnly                         string
}

// runFieldCases sends every case as every caller under both releases, the fixtures restored before
// each request, and asserts the first step the caller fails, or the passing answer.
func runFieldCases(t *testing.T, cases []fieldCase) {
	t.Helper()
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		svc, engine := glancePolicyEngine(t, rel)
		// The data of every image a case downloads.
		for _, fc := range cases {
			id, isDownload := strings.CutSuffix(strings.TrimPrefix(fc.path, "/v2/images/"), "/file")
			if !isDownload || fc.method != http.MethodGet {
				continue
			}
			if _, _, err := svc.imageStore.UploadImage(context.Background(), id, strings.NewReader("spec039-data")); err != nil {
				t.Fatalf("store %s's data: %v", id, err)
			}
		}
		for _, fc := range cases {
			for _, caller := range policytest.Callers {
				seedFieldRuleFixtures(t)
				code, body := doReqBody(engine, fc.method, fc.path, fc.body, map[string]string{
					"X-Test-Project": fc.project, "X-Test-User": glU, "X-Test-Roles": strings.Join(caller.Roles, ",")})
				if msg := fc.verdict(caller, code, body); msg != "" {
					t.Errorf("%s, %s as %s: %d %s; %s", entry, fc.name, caller.Name, code, body, msg)
				}
			}
		}
	}
}

// verdict is what is wrong with an answer to caller, or "".
func (fc fieldCase) verdict(caller policytest.Caller, code int, body string) string {
	for _, s := range fc.steps {
		if s.pass(caller) {
			continue
		}
		if code != s.status || !strings.Contains(body, s.text) {
			return "want refused " + http.StatusText(s.status) + " containing " + strconv.Quote(s.text)
		}
		return ""
	}
	if code != fc.ok {
		return "want " + http.StatusText(fc.ok)
	}
	for _, text := range fc.shows {
		if !strings.Contains(body, text) {
			return "want the body to show " + strconv.Quote(text)
		}
	}
	if fc.adminOnly != "" && strings.Contains(body, fc.adminOnly) != isAdmin(caller) {
		return "want " + strconv.Quote(fc.adminOnly) + " shown to the administrator only"
	}
	return ""
}

// TestImageCreateFieldRules: POST /v2/images checks add_image on the requested owner (the caller's
// project unless `owner` is sent; a foreign owner refused with upstream's own text, no final
// period), then publicize_image for `public` (admin) or communitize_image for `community`
// (member@owner); a create is never 404 (contract *Field-level rules*; v2/policy.py:243-258).
func TestImageCreateFieldRules(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	create := func(fields string) string {
		return `{"name": "` + glCreated + `", "disk_format": "raw", "container_format": "bare"` + fields + `}`
	}
	addImage := rule("add_image", holds(common.RoleMember))
	foreignOwner := unlessAdmin(http.StatusForbidden, "You are not permitted to create images owned by '"+glR+"'")
	var cases []fieldCase
	for _, c := range []struct {
		name, fields string
		steps        []step
	}{
		{"private", `, "visibility": "private"`, []step{addImage}},
		{"own owner", `, "owner": "` + glP + `"`, []step{addImage}},
		{"community", `, "visibility": "community"`, []step{addImage, rule("communitize_image", holds(common.RoleMember))}},
		{"public", `, "visibility": "public"`, []step{addImage, rule("publicize_image", isAdmin)}},
		{"foreign owner", `, "owner": "` + glR + `"`, []step{foreignOwner}},
		{"foreign owner, public", `, "owner": "` + glR + `", "visibility": "public"`, []step{foreignOwner}},
	} {
		cases = append(cases, fieldCase{name: "create " + c.name, method: http.MethodPost, path: "/v2/images",
			body: create(c.fields), project: glP, steps: c.steps, ok: http.StatusCreated})
	}
	runFieldCases(t, cases)

	// The administrator's image owned by another project is that project's.
	_, engine := glancePolicyEngine(t, testRelease)
	seedFieldRuleFixtures(t)
	code, body := doReqBody(engine, http.MethodPost, "/v2/images", create(`, "owner": "`+glR+`"`), map[string]string{
		"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": common.RoleAdmin})
	var created struct {
		ID string `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &created) != nil {
		t.Fatalf("administrator's create for %s: %d %s; want 201", glR, code, body)
	}
	var owner string
	if err := testPool.QueryRow(context.Background(), "SELECT project_id::text FROM images WHERE id = $1", created.ID).Scan(&owner); err != nil {
		t.Fatalf("read created image: %v", err)
	}
	if common.CallerProjectID(owner) != common.CallerProjectID(glR) {
		t.Errorf("administrator's create for %s: stored owner %s; want %s", glR, owner, glR)
	}
}

// TestImagePatchFieldRules: PATCH /v2/images/:id checks `visibility` → public with publicize_image
// and → community with communitize_image, before modify_image and never as 404 (upstream enforces
// them outside ImageAPIPolicy._enforce); any other change is modify_image's 403/404†; `/owner` is
// the administrator's, refused before any rule. As the owner's callers and as the consumer's; the
// administrator patches any project's image (contract *Field-level rules*; images.py:647-700).
func TestImagePatchFieldRules(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	patch := func(path, value string) string {
		return `[{"op": "replace", "path": "` + path + `", "value": "` + value + `"}]`
	}
	var cases []fieldCase
	for _, who := range []struct {
		name, project string
		owns          bool
	}{{"owner", glP, true}, {"consumer", glQ, false}} {
		member := isAdmin // member@owner: only the administrator, for another project's image
		if who.owns {
			member = holds(common.RoleMember)
		}
		modify := []step{hidden(holds(common.RoleReader)), rule("modify_image", member)}
		for _, c := range []struct {
			name, body string
			steps      []step
		}{
			{"visibility public", patch("/visibility", "public"), []step{rule("publicize_image", isAdmin)}},
			{"visibility community", patch("/visibility", "community"), append([]step{rule("communitize_image", member)}, modify...)},
			{"visibility private", patch("/visibility", "private"), modify},
			{"name", patch("/name", "spec039-renamed"), modify},
			{"owner", patch("/owner", glR), []step{unlessAdmin(http.StatusForbidden, "Owner can't be updated by non admin.")}},
		} {
			cases = append(cases, fieldCase{name: who.name + " patches " + c.name, method: http.MethodPatch,
				path: "/v2/images/" + glImage, body: c.body, project: who.project, steps: c.steps, ok: http.StatusOK})
		}
	}
	runFieldCases(t, cases)
}

// TestForeignImageWrites: an image of another project the caller sees — public, shared with it, or
// community — answers 403 to PATCH, stage, import, delete and tags for every caller holding a role
// of the chain (it passes get_image), the bare 404 for an operator-defined role only, and the
// administrator reaches it; a private one answers its controller's not-found text, and the
// administrator reaches it too (contract *Visibility lookup*, *Lightstack today vs upstream*).
func TestForeignImageWrites(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	type write struct {
		name, method, suffix, body string
		image                      int    // glVisible's index: active, queued, uploading
		rule                       string // the route's rule
		ok                         int
		invisible                  func(id string) string // the lookup's 404 text
	}
	noImage := func(id string) string { return "No image found with ID " + id }
	writes := []write{
		{"patch", http.MethodPatch, "", `[{"op": "replace", "path": "/name", "value": "spec039-renamed"}]`, 0, "modify_image", http.StatusOK, noImage},
		{"stage", http.MethodPut, "/stage", "spec039-data", 1, "modify_image", http.StatusNoContent, noImage},
		{"import", http.MethodPost, "/import", `{"method": {"name": "glance-direct"}}`, 2, "modify_image", http.StatusAccepted, noImage},
		{"delete", http.MethodDelete, "", "", 0, "delete_image", http.StatusNoContent,
			func(id string) string { return "Failed to find image " + id + " to delete" }},
		{"tag", http.MethodPut, "/tags/spec039-new", "", 0, "modify_image", http.StatusNoContent,
			func(id string) string { return "Image " + id + " not found." }},
		{"untag", http.MethodDelete, "/tags/" + glTag, "", 0, "modify_image", http.StatusNoContent,
			func(id string) string { return "Image " + id + " not found." }},
	}
	private := [3]string{glQueued, glQueued, glStaged}
	var cases []fieldCase
	for _, w := range writes {
		for _, visibility := range []string{"public", "shared", "community"} {
			id := glVisible[visibility][w.image]
			cases = append(cases, fieldCase{name: w.name + " a foreign " + visibility + " image", method: w.method,
				path: "/v2/images/" + id + w.suffix, body: w.body, project: glQ,
				steps: []step{hidden(holds(common.RoleReader)), rule(w.rule, isAdmin)}, ok: w.ok})
		}
		id := private[w.image]
		cases = append(cases, fieldCase{name: w.name + " a foreign private image", method: w.method,
			path: "/v2/images/" + id + w.suffix, body: w.body, project: glQ,
			steps: []step{unlessAdmin(http.StatusNotFound, w.invisible(id))}, ok: w.ok})
	}
	runFieldCases(t, cases)
}

// TestDeactivatedImageDownload: a deactivated image's data is the administrator's — anyone else who
// sees the image is refused 403 before download_image is checked (image_data.py:479-486), its
// owner's callers and another project's alike; an image the caller cannot see stays 404.
func TestDeactivatedImageDownload(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	deactivated := unlessAdmin(http.StatusForbidden, "The requested image has been deactivated. Image data download is forbidden.")
	runFieldCases(t, []fieldCase{
		{name: "the owner downloads its deactivated image", method: http.MethodGet, path: "/v2/images/" + glDeactivated + "/file",
			project: glP, steps: []step{deactivated}, ok: http.StatusOK},
		{name: "another project downloads a deactivated public image", method: http.MethodGet, path: "/v2/images/" + glPublicDeact + "/file",
			project: glQ, steps: []step{deactivated}, ok: http.StatusOK},
		{name: "another project downloads a deactivated private image", method: http.MethodGet, path: "/v2/images/" + glDeactivated + "/file",
			project: glQ, steps: []step{unlessAdmin(http.StatusNotFound, "No image found with ID "+glDeactivated)}, ok: http.StatusOK},
	})
}

// TestImageMemberRules: the contract's member rows as the consumer glQ, a second consumer glR, and
// the owner. get_image first (bare 404 for an operator-defined role only); a consumer reads, lists
// and changes its own row only — another consumer's is "not found in the member list" (the row
// filter); modify_member is the consumer's (member@consumer), the owner refused it; delete_member and
// add_member are the owner's; the administrator, of any project, does all of it.
func TestImageMemberRules(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	members := "/v2/images/" + glImage + "/members"
	getImage := hidden(holds(common.RoleReader))
	notListed := func(m string) step {
		return unlessAdmin(http.StatusNotFound, m+" not found in the member list of the image "+glImage+".")
	}
	accept := `{"status": "rejected"}`
	runFieldCases(t, []fieldCase{
		{name: "the consumer sets its own status", method: http.MethodPut, path: members + "/" + glQ, body: accept, project: glQ,
			steps: []step{getImage, rule("modify_member", holds(common.RoleMember))}, ok: http.StatusOK, shows: []string{`"rejected"`}},
		{name: "the consumer sets another consumer's status", method: http.MethodPut, path: members + "/" + glR, body: accept, project: glQ,
			steps: []step{getImage, notListed(glR)}, ok: http.StatusOK},
		{name: "the owner sets the consumer's status", method: http.MethodPut, path: members + "/" + glQ, body: accept, project: glP,
			steps: []step{getImage, rule("modify_member", isAdmin)}, ok: http.StatusOK},
		{name: "the consumer shows another consumer's row", method: http.MethodGet, path: members + "/" + glR, project: glQ,
			steps: []step{getImage, notListed(glR)}, ok: http.StatusOK},
		{name: "the consumer lists the members", method: http.MethodGet, path: members, project: glQ,
			steps: []step{getImage}, ok: http.StatusOK, shows: []string{glQ}, adminOnly: glR},
		{name: "the consumer removes its own row", method: http.MethodDelete, path: members + "/" + glQ, project: glQ,
			steps: []step{getImage, rule("delete_member", isAdmin)}, ok: http.StatusNoContent},
		{name: "a consumer adds a member", method: http.MethodPost, path: members, body: `{"member": "` + glU + `"}`, project: glR,
			steps: []step{getImage, rule("add_member", isAdmin)}, ok: http.StatusOK},
	})
}

// TestMetadefNamespaceRules: metadef namespace reads show only what the caller may read — its own
// project's and public namespaces (get_metadef_namespace as the list's filter; a hidden one the
// bare 404 on show) — and the writes are the administrator's: another project's private namespace
// is "not found" to anyone else before any rule (upstream's repository lookup), a visible one 403,
// a caller without the reader role 404 (contract *Metadefs*; metadef_namespaces.py).
func TestMetadefNamespaceRules(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	ns := "/v2/metadefs/namespaces/"
	reader := holds(common.RoleReader)
	notFound := unlessAdmin(http.StatusNotFound, "Namespace "+glNS+" not found")
	runFieldCases(t, []fieldCase{
		{name: "list another project's namespaces", method: http.MethodGet, path: "/v2/metadefs/namespaces", project: glQ,
			steps: []step{hidden(reader)}, ok: http.StatusOK,
			shows: []string{`"` + glNSPublic + `"`}, adminOnly: `"` + glNS + `"`},
		{name: "show another project's private namespace", method: http.MethodGet, path: ns + glNS, project: glQ,
			steps: []step{hidden(isAdmin)}, ok: http.StatusOK},
		{name: "show another project's public namespace", method: http.MethodGet, path: ns + glNSPublic, project: glQ,
			steps: []step{hidden(reader)}, ok: http.StatusOK},
		{name: "create a namespace", method: http.MethodPost, path: "/v2/metadefs/namespaces", project: glQ,
			body:  `{"namespace": "spec039-created", "visibility": "private"}`,
			steps: []step{hidden(reader), rule("add_metadef_namespace", isAdmin)}, ok: http.StatusCreated},
		{name: "update another project's private namespace", method: http.MethodPut, path: ns + glNS, project: glQ,
			body: `{"namespace": "` + glNS + `", "visibility": "private"}`, steps: []step{notFound}, ok: http.StatusOK},
		{name: "update another project's public namespace", method: http.MethodPut, path: ns + glNSPublic, project: glQ,
			body:  `{"namespace": "` + glNSPublic + `", "visibility": "public"}`,
			steps: []step{hidden(reader), rule("modify_metadef_namespace", isAdmin)}, ok: http.StatusOK},
		{name: "delete another project's private namespace", method: http.MethodDelete, path: ns + glNS, project: glQ,
			steps: []step{notFound}, ok: http.StatusNoContent},
		{name: "delete another project's public namespace", method: http.MethodDelete, path: ns + glNSPublic, project: glQ,
			steps: []step{hidden(reader), rule("delete_metadef_namespace", isAdmin)}, ok: http.StatusNoContent},
	})
}

// TestTasksAPIRules: tasks_api_access is the administrator's and checked before anything else, on
// every tasks route (contract *Tasks*; tasks.py:137-141, 232-234, 249-251).
func TestTasksAPIRules(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	access := []step{rule("tasks_api_access", isAdmin)}
	runFieldCases(t, []fieldCase{
		{name: "list tasks", method: http.MethodGet, path: "/v2/tasks", project: glQ, steps: access, ok: http.StatusOK},
		{name: "show a task", method: http.MethodGet, path: "/v2/tasks/" + glTask, project: glQ, steps: access, ok: http.StatusOK},
		{name: "create a task", method: http.MethodPost, path: "/v2/tasks", body: `{"type": "` + glTaskType + `", "input": {}}`,
			project: glQ, steps: access, ok: http.StatusCreated},
	})
}
