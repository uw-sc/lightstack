package cinder

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/gin-gonic/gin"
)

// SPEC-039 US6, FR-014, R8 (contracts/block-storage-api.md *Snapshot metadata*): snapshot metadata
// create (POST …/metadata), replace-all (PUT …/metadata) and key update (PUT …/metadata/{key}) check
// the body as Gazpacho's schema does (cinder/api/schemas/snapshot_metadata.py, jsonschema 4.26.0's
// first error), flat and project-scoped, under both values: 400 badRequest with upstream's message,
// values as sent in JSON with Python's separators, keys as Python's repr, and nothing stored. The
// check runs before the lookup and the policy (cinder/api/validation's schema decorator wraps the
// controller method).

// snapshotMetadataRefusal is one body the schema refuses, and upstream's message for it.
type snapshotMetadataRefusal struct{ body, message string }

// snapshotMetadataRefusals are the refusals both routes share, for the body's member: metadata for
// create, meta for the key update.
func snapshotMetadataRefusals(member string) []snapshotMetadataRefusal {
	long := strings.Repeat("k", 256)
	field := "Invalid input for field/attribute "
	return []snapshotMetadataRefusal{
		{`{"` + member + `": `, "Malformed request body"},
		{`[]`, "[] is not of type 'object'"},
		{`{}`, "'" + member + "' is a required property"},
		{`{"` + member + `": null}`, field + member + ". Value: null. null is not of type 'object'"},
		{`{"` + member + `": []}`, field + member + ". Value: []. [] is not of type 'object'"},
		{`{"` + member + `": {"a/b": "x"}}`,
			field + member + `. Value: {"a/b": "x"}. 'a/b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`},
		// '@' lies between '9' and '_': the class's "-" is a literal, not a range.
		{`{"` + member + `": {"a@b": "x"}}`,
			field + member + `. Value: {"a@b": "x"}. 'a@b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`},
		// Sent without spaces, shown with Python's separators.
		{`{"` + member + `":{"a/b":"x"}}`,
			field + member + `. Value: {"a/b": "x"}. 'a/b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`},
		// Several: named sorted, with "do"; the value as sent, in its order.
		{`{"` + member + `": {"b/2": "x", "a/1": "y"}}`,
			field + member + `. Value: {"b/2": "x", "a/1": "y"}. 'a/1', 'b/2' do not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`},
		// A 256-character key: the database's column refused it with a 500 before.
		{`{"` + member + `": {"` + long + `": "x"}}`,
			field + member + `. Value: {"` + long + `": "x"}. '` + long + `' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`},
		{`{"` + member + `": {"k": 1}}`, field + "k. Value: 1. 1 is not of type 'string'"},
		{`{"` + member + `": {"k": null}}`, field + "k. Value: null. null is not of type 'string'"},
		// Several values refused: the first in the body's order.
		{`{"` + member + `": {"z": 2, "k": 1}}`, field + "z. Value: 2. 2 is not of type 'string'"},
		// patternProperties before additionalProperties: the value's error comes first.
		{`{"` + member + `": {"a/b": "x", "k": 1}}`, field + "k. Value: 1. 1 is not of type 'string'"},
		{`{"` + member + `": {"k": "` + long + `"}}`, field + "k. Value: " + long + `. "` + long + `" is too long`},
	}
}

func TestCinderSnapshotMetadataSchema(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	// The key update's member holds exactly one property (minProperties, maxProperties: 1), and that
	// property is the URI's key, checked after the schema (api/v3/snapshot_metadata.py:61-67).
	put := append(snapshotMetadataRefusals("meta"),
		snapshotMetadataRefusal{`{"meta": {}}`, "Invalid input for field/attribute meta. Value: {}. {} should be non-empty"},
		snapshotMetadataRefusal{`{"meta": {"a": "1", "b": "2"}}`,
			`Invalid input for field/attribute meta. Value: {"a": "1", "b": "2"}. {"a": "1", "b": "2"} has too many properties`},
		snapshotMetadataRefusal{`{"meta": {"x": "1"}}`, "Request body and URI mismatch"},
		snapshotMetadataRefusal{`{"meta": {"x": 1}}`, "Invalid input for field/attribute x. Value: 1. 1 is not of type 'string'"},
	)
	routes := []struct {
		method, suffix string
		rows           []snapshotMetadataRefusal
	}{
		{http.MethodPost, "/metadata", snapshotMetadataRefusals("metadata")},
		{http.MethodPut, "/metadata", snapshotMetadataRefusals("metadata")},
		{http.MethodPut, "/metadata/k", put},
	}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, prefix := range []string{"/v3", "/v3/" + polP} {
			for _, route := range routes {
				path := prefix + "/snapshots/" + polSnap + route.suffix
				for _, r := range route.rows {
					seedPolicyFixtures(t)
					what := entry + " " + route.method + " " + path + " " + r.body
					code, body := doReq(engine, route.method, path, r.body, polHeaders("member"))
					assertCinderFault(t, what, code, body, http.StatusBadRequest, "badRequest", r.message)
					if got, want := storedSnapshotMetadata(t, polSnap), map[string]string{"k": "v"}; !maps.Equal(got, want) {
						t.Errorf("%s: the snapshot's metadata is %v afterwards; want %v, unchanged", what, got, want)
					}
				}
			}
		}
	}
}

// The body is checked before the lookup and the policy: a refused body answers 400 for a snapshot
// that does not exist and for a caller the policy refuses; the URI mismatch too.
func TestCinderSnapshotMetadataCheckedFirst(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	seedPolicyFixtures(t)
	const missing = "03900000-0000-4000-8000-0000000000ff"
	bad := map[string]string{"POST /metadata": `{"metadata": []}`, "PUT /metadata": `{"metadata": []}`, "PUT /metadata/k": `{"meta": {"x": "1"}}`}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, prefix := range []string{"/v3", "/v3/" + polP} {
			for route, body := range bad {
				method, suffix, _ := strings.Cut(route, " ")
				for _, target := range []struct{ snapshot, role string }{{missing, "member"}, {polSnap, "reader"}} {
					path := prefix + "/snapshots/" + target.snapshot + suffix
					code, resp := doReq(engine, method, path, body, polHeaders(target.role))
					if code != http.StatusBadRequest {
						t.Errorf("%s %s %s as %s %s: %d %s; want 400, the body checked first", entry, method, path, target.role, body, code, resp)
					}
				}
			}
		}
	}
}

// snapshotMetadataWrite sends body to the snapshot's metadata route and returns the metadata the
// answer carries, failing unless it is 200.
func snapshotMetadataWrite(t *testing.T, engine *gin.Engine, what, method, path, body string) map[string]string {
	t.Helper()
	code, resp := doReq(engine, method, path, body, polHeaders("member"))
	if code != http.StatusOK {
		t.Fatalf("%s: %d %s; want 200", what, code, resp)
	}
	var got struct {
		Metadata map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(resp), &got); err != nil {
		t.Fatalf("%s: answer %s: %v", what, resp, err)
	}
	return got.Metadata
}

// POST …/metadata merges (delete=False): keys the body names are set, the others kept; the answer is
// the snapshot's whole metadata afterwards (api/v3/snapshot_metadata.py:49-59, volume/api.py:1400-1416).
// PUT …/metadata replaces (update_all, delete=True). A top-level "type" key is one more key the body
// may carry: upstream's schema lists `'type': 'object'` among the properties, which makes jsonschema
// fail with a 500 on such a body; Lightstack ignores it as any other extra key (additionalProperties).
func TestCinderSnapshotMetadataWrites(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	cases := []struct {
		name, method, body string
		want               map[string]string
	}{
		{"merge a new key", http.MethodPost, `{"metadata": {"k2": "v2"}}`, map[string]string{"k": "v", "k2": "v2"}},
		{"merge an existing key", http.MethodPost, `{"metadata": {"k": "v3"}}`, map[string]string{"k": "v3"}},
		{"merge nothing", http.MethodPost, `{"metadata": {}}`, map[string]string{"k": "v"}},
		{"merge with type", http.MethodPost, `{"metadata": {"k2": "v2"}, "type": "x"}`, map[string]string{"k": "v", "k2": "v2"}},
		{"replace", http.MethodPut, `{"metadata": {"k2": "v2"}}`, map[string]string{"k2": "v2"}},
		{"replace a kept key", http.MethodPut, `{"metadata": {"k": "v3", "k2": "v2"}}`, map[string]string{"k": "v3", "k2": "v2"}},
		{"replace with nothing", http.MethodPut, `{"metadata": {}}`, map[string]string{}},
		{"replace with type", http.MethodPut, `{"metadata": {"k2": "v2"}, "type": "x"}`, map[string]string{"k2": "v2"}},
	}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, prefix := range []string{"/v3", "/v3/" + polP} {
			path := prefix + "/snapshots/" + polSnap + "/metadata"
			for _, c := range cases {
				seedPolicyFixtures(t)
				what := entry + " " + c.method + " " + path + " " + c.name
				if got := snapshotMetadataWrite(t, engine, what, c.method, path, c.body); !maps.Equal(got, c.want) {
					t.Errorf("%s: answered %v; want %v", what, got, c.want)
				}
				if got := storedSnapshotMetadata(t, polSnap); !maps.Equal(got, c.want) {
					t.Errorf("%s: stored %v; want %v", what, got, c.want)
				}
			}
		}
	}
}

// storedSnapshotMetadata reads a snapshot's metadata from the database.
func storedSnapshotMetadata(t *testing.T, snapshotID string) map[string]string {
	t.Helper()
	rows, err := testPool.Query(context.Background(),
		"SELECT meta_key, meta_value FROM snapshot_metadata WHERE snapshot_id = $1", snapshotID)
	if err != nil {
		t.Fatalf("read snapshot %s's metadata: %v", snapshotID, err)
	}
	defer rows.Close()
	stored := map[string]string{}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			t.Fatalf("read snapshot %s's metadata: %v", snapshotID, err)
		}
		stored[key] = value
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read snapshot %s's metadata: %v", snapshotID, err)
	}
	return stored
}

// A single key as upstream answers it (api/v3/snapshot_metadata.py show, delete): a key the snapshot
// does not hold is 404 "Snapshot <id> has no metadata with key <key>." (exception.py:361-363), and a
// delete answers 200. The delete looks the key up after volume:get_snapshot and
// volume:get_snapshot_metadata and before volume:delete_snapshot_metadata, so a reader asking to
// delete a missing key learns it is missing under both values.
func TestCinderSnapshotMetadataKey(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	missing := "Snapshot " + polSnap + " has no metadata with key missing."
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, prefix := range []string{"/v3", "/v3/" + polP} {
			path := prefix + "/snapshots/" + polSnap + "/metadata/"
			for _, r := range []struct{ method, role string }{
				{http.MethodGet, "reader"}, {http.MethodDelete, "member"}, {http.MethodDelete, "reader"},
			} {
				seedPolicyFixtures(t)
				what := entry + " " + r.role + " " + r.method + " " + path + "missing"
				code, body := doReq(engine, r.method, path+"missing", "", polHeaders(r.role))
				assertCinderFault(t, what, code, body, http.StatusNotFound, "itemNotFound", missing)
			}

			seedPolicyFixtures(t)
			what := entry + " DELETE " + path + "k"
			if code, body := doReq(engine, http.MethodDelete, path+"k", "", polHeaders("member")); code != http.StatusOK {
				t.Errorf("%s = %d %s; want 200", what, code, body)
			}
			if got := storedSnapshotMetadata(t, polSnap); len(got) != 0 {
				t.Errorf("%s: stored %v afterwards; want the key gone", what, got)
			}
		}
	}
}
