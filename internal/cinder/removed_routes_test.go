package cinder

import (
	"net/http"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/middleware"
	"github.com/gin-gonic/gin"
)

// SPEC-039 US5, FR-012, R7 (contracts/block-storage-api.md *Removed routes*): the Lightstack-only
// Block Storage paths are gone. PATCH on a volume or a snapshot and every quota-sets route answer the
// not-found envelope any unrouted path answers; os-quota-sets, upstream's spelling, stays.

// servedEngine is Block Storage's router for entry as createCinderServer builds it: the routes behind
// the test auth stand-in, Lightstack's not-found envelope for anything unrouted, and no 405 (R7; that
// createCinderServer answers none is pinned in cmd/lightstack, where it is decided).
func servedEngine(t *testing.T, entry string) *gin.Engine {
	t.Helper()
	rel, err := apiversion.Select(entry)
	if err != nil {
		t.Fatal(err)
	}
	_, engine := policyEngine(t, rel)
	engine.NoRoute(middleware.NotFoundHandler())
	return engine
}

// polHeaders authenticate a request as polU in polP holding roles.
func polHeaders(roles string) map[string]string {
	return map[string]string{"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": roles}
}

// assertNotRouted: the answer is Lightstack's not-found envelope, as for any unrouted path
// (middleware.NotFoundHandler).
func assertNotRouted(t *testing.T, what string, code int, body string) {
	t.Helper()
	assertCinderFault(t, what, code, body, http.StatusNotFound, "itemNotFound", "Resource could not be found.")
}

func TestCinderRemovedRoutes(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	// The removed routes, each with a body its handler would have accepted, sent as an administrator
	// so no rule stands between the request and the route.
	removed := []struct{ method, path, body string }{
		{http.MethodPatch, "/volumes/" + polVol, `{"volume": {"name": "spec039-patched"}}`},
		{http.MethodPatch, "/snapshots/" + polSnap, `{"snapshot": {"name": "spec039-patched"}}`},
		{http.MethodGet, "/quota-sets/" + polP, ""},
		{http.MethodGet, "/quota-sets/" + polP + "/defaults", ""},
		{http.MethodPut, "/quota-sets/" + polP, `{"quota_set": {"volumes": 20}}`},
		{http.MethodDelete, "/quota-sets/" + polP, ""},
	}
	kept := []string{"/os-quota-sets/" + polP, "/os-quota-sets/" + polP + "/defaults"}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, prefix := range []string{"/v3", "/v3/" + polP} {
			for _, r := range removed {
				seedPolicyFixtures(t)
				code, body := doReq(engine, r.method, prefix+r.path, r.body, polHeaders("admin"))
				assertNotRouted(t, entry+" "+r.method+" "+prefix+r.path, code, body)
			}
			for _, path := range kept {
				seedPolicyFixtures(t)
				if code, body := doReq(engine, http.MethodGet, prefix+path, "", polHeaders("admin")); code != http.StatusOK {
					t.Errorf("%s GET %s: %d %s; want 200 (upstream's spelling stays)", entry, prefix+path, code, body)
				}
			}
		}
	}
}
