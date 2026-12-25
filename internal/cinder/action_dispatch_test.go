package cinder

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// SPEC-039 US5, FR-013a, R7 (contracts/block-storage-api.md *Action routes*): the four Block Storage
// action routes read the body's key before anything else, as upstream's wsgi dispatcher does
// (api/openstack/wsgi.py action_peek_json, _process_stack): a body that is not JSON or whose length
// is not 1 answers "Malformed request body", a length-1 value without keys 404, an empty body upstream's
// None and a key the route does not serve "There is no such action: <key>. …" — for an id that does
// not exist (before the lookup) and for a reader (before the policy), under both entries.

// noSuchAction is upstream's answer for an action key a route does not serve (wsgi.py:862-865).
func noSuchAction(key string) string {
	return "There is no such action: " + key + ". Verify the request body and Content-Type header and try again."
}

// twoKeyBody is a body naming one of path's actions, with its valid arguments, and one more key: a
// dispatcher that reads the first key it knows would serve it.
func twoKeyBody(t *testing.T, path string) string {
	t.Helper()
	body := map[string]any{"os-nonsense": map[string]any{}}
	if keys := slices.Sorted(maps.Keys(cinderActions[path])); len(keys) > 0 {
		if err := json.Unmarshal([]byte(cinderActionBodies[keys[0]]), &body); err != nil {
			t.Fatal(err)
		}
	} else {
		body["os-other"] = map[string]any{}
	}
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestCinderActionDispatch(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	const malformed = "Malformed request body"
	routes := []struct {
		path, fixture string
		scoped        bool
	}{
		{"/v3/volumes/:id/action", polVol, true},
		{"/v3/snapshots/:id/action", polSnap, true},
		{"/v3/types/:id/action", polType, true},
		{"/v3/backups/:id/action", polBack, false}, // Lightstack serves no project-scoped backup route
	}
	callers := []struct {
		name, roles string
		gone        bool
	}{
		{"an administrator, unknown id", "admin", true}, // before the lookup
		{"a reader", "reader", false},                   // before the policy
	}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, r := range routes {
			bodies := []struct {
				name, body     string
				status         int
				fault, message string
			}{
				{"two keys", twoKeyBody(t, r.path), http.StatusBadRequest, "badRequest", malformed},
				{"no key", `{}`, http.StatusBadRequest, "badRequest", malformed},      // upstream: len(decoded) != 1 (wsgi.py:575-577)
				{"not JSON", `{"os-`, http.StatusBadRequest, "badRequest", malformed}, // upstream: "cannot understand JSON" (wsgi.py:569-572)
				{"unknown key", `{"os-nonsense": {}}`, http.StatusBadRequest, "badRequest", noSuchAction("os-nonsense")},
				// upstream: no body, no Content-Type, no action peeked — KeyError(None) (wsgi.py:724-731, 989-992)
				{"empty", ``, http.StatusBadRequest, "badRequest", noSuchAction("None")},
				// upstream: list(decoded.keys()) raises AttributeError, answered 404 (wsgi.py:579, 860-861)
				{"one-element array", `["os-nonsense"]`, http.StatusNotFound, "itemNotFound", "The resource could not be found."},
				// upstream: len(None) raises TypeError, answered 404 (wsgi.py:575, 860-861)
				{"null", `null`, http.StatusNotFound, "itemNotFound", "The resource could not be found."},
			}
			prefixes := []string{"/v3"}
			if r.scoped {
				prefixes = append(prefixes, "/v3/"+polP)
			}
			for _, prefix := range prefixes {
				for _, c := range callers {
					id := r.fixture
					if c.gone {
						id = polGone
					}
					url := strings.Replace(strings.Replace(r.path, "/v3", prefix, 1), ":id", id, 1)
					for _, b := range bodies {
						seedPolicyFixtures(t)
						code, body := doReq(engine, http.MethodPost, url, b.body, polHeaders(c.roles))
						what := entry + " POST " + url + " " + b.name + " as " + c.name
						// Upstream's exact envelope: Lightstack's own "unknown action" is in no answer.
						assertCinderFault(t, what, code, body, b.status, b.fault, b.message)
					}
				}
			}
		}
	}
}

// TestCinderActionDispatchPrivateTypeAccess: the two-key body that once reached a private type's
// admin-only addProjectAccess as a reader (FR-013a) is refused before the handler, and the single key
// is refused by its rule; the type's access list is unchanged either way.
func TestCinderActionDispatchPrivateTypeAccess(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	engine := servedEngine(t, apiversion.Actual)
	ctx := context.Background()
	add := `{"addProjectAccess": {"project": "` + polP + `"}}`
	bodies := []struct {
		name, body string
		assert     func(what string, code int, body string)
	}{
		{"two keys", `{"addProjectAccess": {"project": "` + polP + `"}, "removeProjectAccess": {"project": "` + polP + `"}}`,
			func(what string, code int, body string) {
				assertCinderFault(t, what, code, body, http.StatusBadRequest, "badRequest", "Malformed request body")
			}},
		{"addProjectAccess", add, func(what string, code int, body string) {
			assertCinderForbidden(t, what, code, body, "volume_extension:volume_type_access:addProjectAccess")
		}},
	}
	for _, prefix := range []string{"/v3", "/v3/" + polP} {
		for _, b := range bodies {
			seedPolicyFixtures(t)
			if _, err := testPool.Exec(ctx, "UPDATE volume_types SET is_public = false WHERE id = $1", polType); err != nil {
				t.Fatal(err)
			}
			url := prefix + "/types/" + polType + "/action"
			code, body := doReq(engine, http.MethodPost, url, b.body, polHeaders("reader"))
			b.assert("POST "+url+" "+b.name+" as a reader", code, body)
			var granted int
			if err := testPool.QueryRow(ctx, "SELECT COUNT(*) FROM volume_type_access WHERE volume_type_id = $1", polType).Scan(&granted); err != nil {
				t.Fatal(err)
			}
			if granted != 0 {
				t.Errorf("POST %s %s as a reader: the private type's access list holds %d projects; want it unchanged (none)", url, b.name, granted)
			}
		}
	}
}
