package glance

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/cobaltcore-dev/lightstack/internal/middleware"
	"github.com/gin-gonic/gin"
)

// SPEC-039 US3, FR-005, FR-016, FR-019a: every Image route, as every caller, under both releases,
// against contracts/image-policy.md. The tables below are that contract written out; nothing here
// reads the rules under test.

// glanceRules is every rule the contract's route tables check, with its persona (contract *Personas*;
// the same in both releases). Every persona is "admin or …".
var glanceRules = map[string]string{
	"get_images":                  "reader@own",
	"add_image":                   "member@owner",
	"get_image":                   "reader@visible",
	"delete_image":                "member@owner",
	"modify_image":                "member@owner",
	"upload_image":                "member@owner",
	"download_image":              "member@visible",
	"add_member":                  "member@owner",
	"get_members":                 "reader@owner|consumer",
	"get_member":                  "reader@owner|consumer",
	"modify_member":               "member@consumer",
	"delete_member":               "member@owner",
	"deactivate":                  "member@owner",
	"reactivate":                  "member@owner",
	"stores_info_detail":          "admin|service",
	"tasks_api_access":            "admin",
	"get_metadef_namespaces":      "reader@own",
	"add_metadef_namespace":       "admin",
	"get_metadef_namespace":       "reader@ns",
	"modify_metadef_namespace":    "admin",
	"delete_metadef_namespace":    "admin",
	"list_metadef_resource_types": "reader@own",
	"cache_list":                  "admin",
	"cache_delete":                "admin",
	"cache_image":                 "admin",
	"cache_clean":                 "admin",
	"cache_prune":                 "admin",
	"list_cached_nodes":           "admin",
}

// glanceShape is how a refusal of a row's rules answers (contract *Refusal shapes*). A refused
// get_image or get_metadef_namespace is always the bare 404.
type glanceShape uint8

const (
	plain403  glanceShape = iota // straight 403; lists, creates, tasks, stores, cache, member rules
	image404                     // 403/404†: 404 when the caller also fails get_image
	ns404                        // 403/404‡: 404 when the caller also fails get_metadef_namespace
	every404                     // member show: every refusal is 404, the explanation kept
	unchecked                    // no rule
)

// glanceRow is one row of the contract's route tables: when its rule is checked, the rules a request
// meets in order, the refusal shape, and whether only `actual` serves it.
type glanceRow struct {
	when       common.When
	rules      []string
	shape      glanceShape
	actualOnly bool
}

var (
	glBefore     = common.Before
	glAfter      = common.AfterLookup
	glUnenforced = common.Unenforced
	glAny        = glanceRow{glUnenforced, nil, unchecked, false}
)

// glanceRoutes is the contract's route tables (51 routes + 2 version routes), by method and path as
// production serves them. When: a rule upstream checks before anything of the request is `before`;
// one checked after the image/namespace lookup, or after the request's own 400s, is `after-lookup`;
// no rule is `unenforced`.
var glanceRoutes = map[string]glanceRow{
	// Versions
	"GET /":   glAny,
	"GET /v2": glAny,

	// Images
	"GET /v2/images":              {glAfter, []string{"get_images"}, plain403, false},
	"POST /v2/images":             {glAfter, []string{"add_image"}, plain403, false},
	"GET /v2/images/:id":          {glAfter, []string{"get_image"}, image404, false},
	"DELETE /v2/images/:id":       {glAfter, []string{"delete_image"}, image404, false},
	"PATCH /v2/images/:id":        {glAfter, []string{"modify_image"}, image404, false},
	"PUT /v2/images/:id/file":     {glAfter, []string{"upload_image"}, image404, false},
	"GET /v2/images/:id/file":     {glAfter, []string{"download_image"}, image404, false},
	"PUT /v2/images/:id/stage":    {glAfter, []string{"modify_image"}, image404, false},
	"POST /v2/images/:id/import":  {glAfter, []string{"modify_image"}, image404, false},
	"POST /v2/images/:id/members": {glAfter, []string{"get_image", "add_member"}, plain403, false},
	"GET /v2/images/:id/members":  {glAfter, []string{"get_image", "get_members"}, plain403, false},
	"GET /v2/images/:id/members/:member_id": {
		glAfter, []string{"get_image", "get_member"}, every404, false},
	"PUT /v2/images/:id/members/:member_id": {
		glAfter, []string{"get_image", "get_member", "modify_member"}, plain403, false},
	"DELETE /v2/images/:id/members/:member_id": {
		glAfter, []string{"get_image", "get_member", "delete_member"}, plain403, false},
	"PUT /v2/images/:id/tags/:tag":              {glAfter, []string{"modify_image"}, image404, false},
	"DELETE /v2/images/:id/tags/:tag":           {glAfter, []string{"modify_image"}, image404, false},
	"POST /v2/images/:id/actions/deactivate":    {glAfter, []string{"deactivate"}, image404, false},
	"POST /v2/images/:id/actions/reactivate":    {glAfter, []string{"reactivate"}, image404, false},
	"GET /v2/schemas/image":                     glAny,
	"GET /v2/schemas/images":                    glAny,
	"GET /v2/schemas/member":                    glAny,
	"GET /v2/schemas/members":                   glAny,
	"GET /v2/schemas/metadefs/namespace":        glAny,
	"GET /v2/schemas/metadefs/namespaces":       glAny,
	"GET /v2/schemas/metadefs/resource_type":    glAny,
	"GET /v2/schemas/metadefs/resource_types":   glAny,
	"GET /v2/schemas/metadefs/object":           glAny,
	"GET /v2/schemas/metadefs/objects":          glAny,
	"GET /v2/schemas/metadefs/property":         glAny,
	"GET /v2/schemas/metadefs/properties":       glAny,
	"GET /v2/schemas/metadefs/tag":              glAny,
	"GET /v2/schemas/metadefs/tags":             glAny,
	"GET /v2/info/import":                       glAny,
	"GET /v2/info/stores":                       glAny,
	"GET /v2/info/stores/detail":                {glBefore, []string{"stores_info_detail"}, plain403, false},
	"POST /v2/tasks":                            {glBefore, []string{"tasks_api_access"}, plain403, false},
	"GET /v2/tasks":                             {glBefore, []string{"tasks_api_access"}, plain403, false},
	"GET /v2/tasks/:id":                         {glBefore, []string{"tasks_api_access"}, plain403, false},
	"GET /v2/metadefs/namespaces":               {glBefore, []string{"get_metadef_namespaces"}, ns404, false},
	"POST /v2/metadefs/namespaces":              {glAfter, []string{"add_metadef_namespace"}, ns404, false},
	"GET /v2/metadefs/namespaces/:namespace":    {glAfter, []string{"get_metadef_namespace"}, ns404, false},
	"PUT /v2/metadefs/namespaces/:namespace":    {glAfter, []string{"modify_metadef_namespace"}, ns404, false},
	"DELETE /v2/metadefs/namespaces/:namespace": {glAfter, []string{"delete_metadef_namespace"}, ns404, false},
	"GET /v2/metadefs/resource_types":           {glBefore, []string{"list_metadef_resource_types"}, ns404, false},
	"GET /v2/cache":                             {glBefore, []string{"cache_list"}, plain403, false},
	"DELETE /v2/cache":                          {glBefore, []string{"cache_delete"}, plain403, false},
	"PUT /v2/cache/:id":                         {glAfter, []string{"cache_image"}, plain403, false},
	"DELETE /v2/cache/:id":                      {glAfter, []string{"cache_delete"}, plain403, false},
	"POST /v2/cache/clean":                      {glBefore, []string{"cache_clean"}, plain403, true},
	"POST /v2/cache/prune":                      {glBefore, []string{"cache_prune"}, plain403, true},
	"GET /v2/cache/nodes/:id":                   {glBefore, []string{"list_cached_nodes"}, plain403, true},
}

// glanceMethodRejections are the paths whose other methods `actual` answers 405 naming only theirs
// (rejectOtherMethods, SPEC-038 R3). The contract counts them as no route and gives them no rule.
var glanceMethodRejections = map[string]string{
	"/v2/cache/clean":     http.MethodPost,
	"/v2/cache/prune":     http.MethodPost,
	"/v2/cache/nodes/:id": http.MethodGet,
}

func isMethodRejection(method, path string) bool {
	allowed, ok := glanceMethodRejections[path]
	return ok && method != allowed
}

// The fixtures, restored before every request. glP owns them all; glQ is the consumer of glImage;
// glR is a project with no relation to anything.
const (
	glP           = "03900000-0000-4000-8000-000000000a01"
	glQ           = "03900000-0000-4000-8000-000000000a02"
	glR           = "03900000-0000-4000-8000-000000000a03"
	glU           = seededUserID
	glImage       = "03900000-0000-4000-8000-000000000a10" // shared, active, consumer glQ, tag spec039-tag
	glQueued      = "03900000-0000-4000-8000-000000000a11" // private, queued: upload and stage
	glStaged      = "03900000-0000-4000-8000-000000000a12" // private, uploading: glance-direct import
	glPublic      = "03900000-0000-4000-8000-000000000a13" // public, active
	glPublicQueue = "03900000-0000-4000-8000-000000000a14" // public, queued
	glDeactivated = "03900000-0000-4000-8000-000000000a15" // private, deactivated
	glTask        = "03900000-0000-4000-8000-000000000a20"
	glNS          = "spec039-ns" // private, owned by glP
	glTag         = "spec039-tag"
)

// relation is the callers' project's relation to the fixtures.
type relation uint8

const (
	asOwner    relation = iota // the image's and the namespace's owning project
	asConsumer                 // the project glImage is shared with
)

// glancePasses reports whether a caller of a project in rel passes a persona on the fixtures.
func glancePasses(caller policytest.Caller, rel relation, persona string) bool {
	has := func(role string) bool { return slices.Contains(caller.Roles, role) }
	if has(common.RoleAdmin) {
		return true // every rule is "admin or …"
	}
	switch persona {
	case "any", "none":
		return true
	case "reader@own", "reader@visible":
		return has(common.RoleReader)
	case "reader@ns": // the namespace is glP's and private
		return has(common.RoleReader) && rel == asOwner
	case "reader@owner|consumer":
		return has(common.RoleReader)
	case "member@visible":
		return has(common.RoleMember)
	case "member@owner":
		return has(common.RoleMember) && rel == asOwner
	case "member@consumer": // the owner's member_id is None
		return has(common.RoleMember) && rel == asConsumer
	case "admin":
		return false
	case "admin|service":
		return has(common.RoleService)
	}
	panic("unknown persona " + persona)
}

// glanceRow returns the contract row of a case; ok is false for a case the contract does not list.
func glanceRowOf(c policytest.Case) (glanceRow, bool) {
	row, ok := glanceRoutes[c.Method+" "+c.Path]
	return row, ok
}

// notAuthorized is upstream's policy message (glance/common/exception.py:108-109).
func notAuthorized(rule string) string {
	return "You are not authorized to complete " + rule + " action."
}

// bareNotFound is webob's default 404 explanation, which a refused get_image or
// get_metadef_namespace answers.
const bareNotFound = "The resource could not be found."

// glanceRefusalFor is the contract's answer for a case as a caller of a project in rel.
func glanceRefusalFor(rel relation) func(c policytest.Case, caller policytest.Caller, entry string) *policytest.Refusal {
	return func(c policytest.Case, caller policytest.Caller, entry string) *policytest.Refusal {
		row, _ := glanceRowOf(c)
		if row.actualOnly && entry != apiversion.Actual {
			return nil
		}
		for _, rule := range row.rules {
			if glancePasses(caller, rel, glanceRules[rule]) {
				continue
			}
			switch {
			case rule == "get_image" || rule == "get_metadef_namespace":
				return &policytest.Refusal{Status: http.StatusNotFound, Body: bareNotFound}
			case row.shape == image404 && !glancePasses(caller, rel, glanceRules["get_image"]),
				row.shape == ns404 && !glancePasses(caller, rel, glanceRules["get_metadef_namespace"]):
				return &policytest.Refusal{Status: http.StatusNotFound, Body: bareNotFound}
			case row.shape == every404:
				return &policytest.Refusal{Status: http.StatusNotFound, Body: notAuthorized(rule)}
			}
			return &policytest.Refusal{Status: http.StatusForbidden, Body: notAuthorized(rule)}
		}
		return nil
	}
}

// glanceParams are the fixture ids a case's path names.
func glanceParams(c policytest.Case) map[string]string {
	params := map[string]string{"id": glImage, "member_id": glQ, "tag": glTag, "namespace": glNS}
	switch {
	case strings.HasSuffix(c.Path, "/file") && c.Method == http.MethodPut, strings.HasSuffix(c.Path, "/stage"):
		params["id"] = glQueued
	case strings.HasSuffix(c.Path, "/import"):
		params["id"] = glStaged
	case strings.HasPrefix(c.Path, "/v2/tasks/"):
		params["id"] = glTask
	}
	return params
}

// glanceBodies are valid request bodies, so a refused caller reaches the policy rather than a check
// upstream runs first.
var glanceBodies = map[string]string{
	"POST /v2/images":                        `{"name": "spec039-created", "disk_format": "raw", "container_format": "bare"}`,
	"PATCH /v2/images/:id":                   `[{"op": "replace", "path": "/name", "value": "spec039-renamed"}]`,
	"PUT /v2/images/:id/file":                "spec039-data",
	"PUT /v2/images/:id/stage":               "spec039-data",
	"POST /v2/images/:id/import":             `{"method": {"name": "glance-direct"}}`,
	"POST /v2/images/:id/members":            `{"member": "` + glR + `"}`,
	"PUT /v2/images/:id/members/:member_id":  `{"status": "accepted"}`,
	"POST /v2/tasks":                         `{"type": "spec039", "input": {}}`,
	"POST /v2/metadefs/namespaces":           `{"namespace": "spec039-created", "visibility": "private"}`,
	"PUT /v2/metadefs/namespaces/:namespace": `{"namespace": "` + glNS + `", "visibility": "private"}`,
}

func glanceBody(c policytest.Case) string { return glanceBodies[c.Method+" "+c.Path] }

// seedGlanceFixtures restores the fixtures: everything of glP removed, then each fixture inserted.
func seedGlanceFixtures(t *testing.T) {
	t.Helper()
	for _, s := range []struct {
		sql  string
		args []any
	}{
		// image_members has no foreign key: a deleted image's rows stay unless removed by id.
		{"DELETE FROM image_members WHERE image_id IN (SELECT id FROM images WHERE project_id = $1) OR image_id IN ($2, $3, $4, $5, $6, $7)",
			[]any{glP, glImage, glQueued, glStaged, glPublic, glPublicQueue, glDeactivated}},
		{"DELETE FROM image_tags WHERE image_id IN (SELECT id FROM images WHERE project_id = $1) OR image_id IN ($2, $3, $4, $5, $6, $7)",
			[]any{glP, glImage, glQueued, glStaged, glPublic, glPublicQueue, glDeactivated}},
		{"DELETE FROM images WHERE project_id = $1 OR id IN ($2, $3, $4, $5, $6, $7)",
			[]any{glP, glImage, glQueued, glStaged, glPublic, glPublicQueue, glDeactivated}},
		{"DELETE FROM image_tasks WHERE id = $1 OR type = 'spec039'", []any{glTask}},
		{"DELETE FROM metadef_namespaces WHERE namespace LIKE 'spec039-%'", nil},
		{`INSERT INTO images (id, name, project_id, status, visibility, disk_format, container_format, size_bytes) VALUES
		  ($1, 'spec039-image', $7, 'active', 'shared', 'raw', 'bare', 1024),
		  ($2, 'spec039-queued', $7, 'queued', 'private', 'raw', 'bare', NULL),
		  ($3, 'spec039-staged', $7, 'uploading', 'private', 'raw', 'bare', 12),
		  ($4, 'spec039-public', $7, 'active', 'public', 'raw', 'bare', 1024),
		  ($5, 'spec039-public-queued', $7, 'queued', 'public', 'raw', 'bare', NULL),
		  ($6, 'spec039-deactivated', $7, 'deactivated', 'private', 'raw', 'bare', 1024)`,
			[]any{glImage, glQueued, glStaged, glPublic, glPublicQueue, glDeactivated, glP}},
		{"INSERT INTO image_members (image_id, member_id, status) VALUES ($1, $2, 'accepted')", []any{glImage, glQ}},
		{"INSERT INTO image_tags (image_id, tag) VALUES ($1, $2)", []any{glImage, glTag}},
		{"INSERT INTO image_tasks (id, type, status, owner) VALUES ($1, 'spec039', 'pending', $2)", []any{glTask, glU}},
		{"INSERT INTO metadef_namespaces (namespace, visibility, owner) VALUES ($1, 'private', $2)", []any{glNS, glP}},
	} {
		if _, err := testPool.Exec(context.Background(), s.sql, s.args...); err != nil {
			t.Fatalf("seed %q: %v", s.sql, err)
		}
	}
}

// seedGlanceProject creates glP for the test and removes it, and everything of it, at the end.
func seedGlanceProject(t *testing.T) {
	t.Helper()
	if _, err := testPool.Exec(context.Background(),
		"INSERT INTO projects (id, name, description, enabled, domain_id) VALUES ($1, 'spec039-glance', '', true, '00000000-0000-0000-0000-000000000100') ON CONFLICT (id) DO NOTHING",
		glP); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	t.Cleanup(func() {
		seedGlanceFixtures(t)
		for _, s := range []string{
			"DELETE FROM image_members WHERE image_id IN (SELECT id FROM images WHERE project_id = $1)",
			"DELETE FROM images WHERE project_id = $1",
			"DELETE FROM metadef_namespaces WHERE owner = $1",
			"DELETE FROM projects WHERE id = $1",
		} {
			if _, err := testPool.Exec(context.Background(), s, glP); err != nil {
				t.Errorf("cleanup %q: %v", s, err)
			}
		}
		if _, err := testPool.Exec(context.Background(), "DELETE FROM image_tasks WHERE type = 'spec039'"); err != nil {
			t.Errorf("cleanup tasks: %v", err)
		}
	})
}

// glanceTestAuth is the auth stand-in the test engine puts where production has AuthMiddleware.
func glanceTestAuth(c *gin.Context) {
	if p := c.GetHeader("X-Test-Project"); p != "" {
		c.Set("project_id", p)
	}
	if u := c.GetHeader("X-Test-User"); u != "" {
		c.Set("user_id", u)
	}
	c.Set("roles", policytest.HeaderRoles(c))
}

// glancePolicyEngine is Image's router for an entry as createGlanceServer (cmd/lightstack/main.go)
// builds it: RegisterRoutes on the root, the version routes without authentication, the API under
// /v2 behind the auth stand-in.
func glancePolicyEngine(t *testing.T, rel apiversion.Release) (*Service, *gin.Engine) {
	t.Helper()
	svc := newGlanceTestServiceFor(t, rel, "stub")
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.HandleMethodNotAllowed = true
	r.NoMethod(middleware.MethodNotAllowedHandler())
	r.NoRoute(middleware.NotFoundHandler())
	svc.RegisterRoutes(r.Group(""), glanceTestAuth)
	return svc, r
}

// glanceAuthenticate makes a request a caller's of project.
func glanceAuthenticate(project string) func(req *http.Request, c policytest.Caller) {
	return func(req *http.Request, c policytest.Caller) {
		req.Header.Set("X-Test-Project", project)
		req.Header.Set("X-Test-User", glU)
		req.Header.Set("X-Test-Roles", strings.Join(c.Roles, ","))
	}
}

// glanceCases are the routes the engine serves, the 405 rejections left out, with the contract's
// When. Built from what is served and what the contract says, not from the record under test.
func glanceCases(t *testing.T, engine *gin.Engine) []policytest.Case {
	t.Helper()
	var cases []policytest.Case
	for _, r := range engine.Routes() {
		if isMethodRejection(r.Method, r.Path) {
			continue
		}
		c := policytest.Case{Method: r.Method, Path: r.Path}
		row, ok := glanceRowOf(c)
		if !ok {
			t.Errorf("%s: served, but the contract lists no row for it", c.Name())
			continue
		}
		c.When = row.when
		cases = append(cases, c)
	}
	return cases
}

// TestGlanceRoutePersonas: every route as every caller of the owning project under both releases
// answers the contract's verdict (FR-005, FR-016, FR-017): a refused get 404, a refused write 403 when
// the caller passes get_image and 404 otherwise, a refused list 403, "You are not authorized to
// complete <rule> action.", and a reader refused the image download.
func TestGlanceRoutePersonas(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	_, engine := glancePolicyEngine(t, testRelease)
	cases := glanceCases(t, engine)
	if len(cases) != len(glanceRoutes) {
		t.Errorf("%d cases; the contract lists %d routes", len(cases), len(glanceRoutes))
	}
	glancePersonaSuite(glP, asOwner).Run(t, cases)
}

// TestGlanceConsumerPersonas: the routes whose persona depends on the image's owner or consumer, as
// every caller of the project the shared image is shared with (member@owner, member@consumer,
// reader@owner|consumer, member@visible): the consumer may read, list and show members and accept
// its own membership, and is refused the owner's writes with 403, since it passes get_image.
func TestGlanceConsumerPersonas(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	var cases []policytest.Case
	for _, key := range []string{
		"GET /v2/images/:id",
		"GET /v2/images/:id/file",
		"DELETE /v2/images/:id",
		"PATCH /v2/images/:id",
		"POST /v2/images/:id/members",
		"GET /v2/images/:id/members",
		"GET /v2/images/:id/members/:member_id",
		"PUT /v2/images/:id/members/:member_id",
		"DELETE /v2/images/:id/members/:member_id",
		"PUT /v2/images/:id/tags/:tag",
		"DELETE /v2/images/:id/tags/:tag",
		"POST /v2/images/:id/actions/deactivate",
		"POST /v2/images/:id/actions/reactivate",
	} {
		method, path, _ := strings.Cut(key, " ")
		cases = append(cases, policytest.Case{Method: method, Path: path, When: glanceRoutes[key].when})
	}
	glancePersonaSuite(glQ, asConsumer).Run(t, cases)
}

// glancePersonaSuite is the persona suite as callers of project, in rel to the fixtures. Before every
// request the fixtures are restored and so is the shared image's data in the engine's store, so an
// allowed download serves it.
func glancePersonaSuite(project string, rel relation) policytest.Suite {
	var svc *Service // the current release's engine's
	return policytest.Suite{
		Engine: func(t *testing.T, r apiversion.Release) *gin.Engine {
			s, e := glancePolicyEngine(t, r)
			svc = s
			return e
		},
		Authenticate: glanceAuthenticate(project),
		Params:       glanceParams,
		Body:         glanceBody,
		Seed: func(t *testing.T) {
			seedGlanceFixtures(t)
			if _, _, err := svc.imageStore.UploadImage(context.Background(), glImage, bytes.NewReader(make([]byte, 1024))); err != nil {
				t.Fatalf("seed the shared image's data: %v", err)
			}
		},
		Refusal:     glanceRefusalFor(rel),
		RefusalText: "You are not authorized to complete",
	}
}

// TestGlanceRouteRecord: the engine serves exactly the recorded routes, every recorded route has a
// contract row with the recorded When and one of the row's rules, and every contract row is
// recorded. The 405 rejections carry no rule: recorded or not, a recorded one is unenforced.
func TestGlanceRouteRecord(t *testing.T) {
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		svc, engine := glancePolicyEngine(t, rel)
		record := svc.RouteRecord()
		withRejections := slices.Clone(record)
		for _, r := range engine.Routes() {
			if isMethodRejection(r.Method, r.Path) {
				withRejections = append(withRejections, common.RouteEntry{Method: r.Method, Path: r.Path, When: glUnenforced})
			}
		}
		policytest.CompareRoutes(t, engine, withRejections)

		listed := map[string]bool{}
		for _, c := range policytest.Expand(record) {
			if isMethodRejection(c.Method, c.Path) {
				if c.When != glUnenforced || c.Rule.Name != "" {
					t.Errorf("%s, %s: a 405 rejection recorded %s with rule %q; want unenforced, no rule", entry, c.Name(), c.When, c.Rule.Name)
				}
				continue
			}
			row, ok := glanceRowOf(c)
			if !ok {
				t.Errorf("%s, %s: recorded, but the contract lists no row for it", entry, c.Name())
				continue
			}
			if c.When != row.when {
				t.Errorf("%s, %s: recorded %s; the contract checks it %s", entry, c.Name(), c.When, row.when)
			}
			switch {
			case len(row.rules) == 0 && c.Rule.Name != "":
				t.Errorf("%s, %s: recorded rule %q; the contract checks none", entry, c.Name(), c.Rule.Name)
			case len(row.rules) > 0 && !slices.Contains(row.rules, c.Rule.Name):
				t.Errorf("%s, %s: recorded rule %q; the contract checks %v", entry, c.Name(), c.Rule.Name, row.rules)
			}
			listed[c.Method+" "+c.Path] = true
		}
		for key, row := range glanceRoutes {
			if row.actualOnly && entry != apiversion.Actual {
				if listed[key] {
					t.Errorf("%s: contract row %s is served only under actual", entry, key)
				}
				continue
			}
			if !listed[key] {
				t.Errorf("%s: contract row %s is not recorded", entry, key)
			}
		}
	}
}

// TestGlanceRequestChecksBeforePolicy: the image list's query, the image create's body (`owner`'s
// maxLength among it), the namespace create's and update's bodies and a membership update without a
// status answer their 400 before the route's rule, as upstream's deserializers check them before
// the controller's policy (images.py:1330-1336, 1663-1690; metadef_namespaces.py:612-626;
// image_members.py:377-387): a caller the rule refuses still gets the 400.
func TestGlanceRequestChecksBeforePolicy(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	_, engine := glancePolicyEngine(t, testRelease)
	for _, r := range []struct{ name, method, path, body, roles string }{
		{"list with an unknown visibility, no role of the chain", http.MethodGet, "/v2/images?visibility=bogus", "", "operator"},
		{"create with an unknown visibility, as a reader", http.MethodPost, "/v2/images", `{"visibility": "bogus"}`, common.RoleReader},
		{"create a namespace without a name, as a reader", http.MethodPost, "/v2/metadefs/namespaces", `{"visibility": "private"}`, common.RoleReader},
		{"create with an owner over 255 characters, as a reader", http.MethodPost, "/v2/images",
			`{"owner": "` + strings.Repeat("o", 256) + `"}`, common.RoleReader},
		{"create a namespace with an unknown visibility, as a reader", http.MethodPost, "/v2/metadefs/namespaces",
			`{"namespace": "spec039-created", "visibility": "bogus"}`, common.RoleReader},
		{"update a namespace with an unknown visibility, as a reader", http.MethodPut, "/v2/metadefs/namespaces/" + glNS,
			`{"namespace": "` + glNS + `", "visibility": "bogus"}`, common.RoleReader},
		{"update a membership without a status, no role of the chain", http.MethodPut, "/v2/images/" + glImage + "/members/" + glQ,
			`{}`, "operator"},
	} {
		seedGlanceFixtures(t)
		code, body := doReqBody(engine, r.method, r.path, r.body, map[string]string{
			"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": r.roles})
		if code != http.StatusBadRequest {
			t.Errorf("%s: %d %s; want 400 before the policy", r.name, code, body)
		}
	}
}

// TestShowMemberRefusalKeepsExplanation: member show turns a refused get_member into a 404 that keeps
// the refusal's explanation (image_members.py:305-312). Through the routes no caller reaches it — the
// lookup leaves only the owner and the consumer, and both pass — so the enforcer is asked directly.
func TestShowMemberRefusalKeepsExplanation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/v2/images/"+glImage+"/members/"+glQ, nil)
	c.Set("project_id", glR)
	c.Set("roles", []string{common.RoleReader})
	if policyEnforcer().Authorize(c, common.Target{Projects: []string{glP}}, ruleShowMember) {
		t.Fatal("a reader of another project passed get_member on the owner's image")
	}
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), notAuthorized("get_member")) {
		t.Errorf("refused member show: %d %s; want 404 containing %q", w.Code, w.Body.String(), notAuthorized("get_member"))
	}
}
