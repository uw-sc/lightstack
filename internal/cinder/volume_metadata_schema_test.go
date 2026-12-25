package cinder

import (
	"context"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// Review SRC-3, SRC-20: volume metadata — the create's `metadata`, POST …/metadata and
// PUT …/metadata/{key} — is checked as upstream's schemas check it (api/schemas/volumes.py create's
// metadata_allows_null, api/schemas/volume_metadata.py create and update; parameter_types.extra_specs),
// first error first, before the lookup and the policy: keys matching ^[a-zA-Z0-9-_:. /]{1,255}$, values
// strings of at most 255 characters, the key update's meta exactly one key, the URI's. A long key was a
// 500 (the meta_key column), a bad key was stored.

const volumeMetadataKeyRegex = `'^[a-zA-Z0-9-_:. /]{1,255}$'`

// volumeMetadataRefusals are the refusals of a volume metadata body's member, metadata or meta, both
// routes share.
func volumeMetadataRefusals(member string) []snapshotMetadataRefusal {
	long := strings.Repeat("k", 256)
	field := "Invalid input for field/attribute "
	return []snapshotMetadataRefusal{
		{`[]`, "[] is not of type 'object'"},
		{`{}`, "'" + member + "' is a required property"},
		{`{"` + member + `": null}`, field + member + ". Value: null. null is not of type 'object'"},
		{`{"` + member + `": {"a@b": "x"}}`,
			field + member + `. Value: {"a@b": "x"}. 'a@b' does not match any of the regexes: ` + volumeMetadataKeyRegex},
		{`{"` + member + `": {"": "x"}}`,
			field + member + `. Value: {"": "x"}. '' does not match any of the regexes: ` + volumeMetadataKeyRegex},
		{`{"` + member + `": {"` + long + `": "x"}}`,
			field + member + `. Value: {"` + long + `": "x"}. '` + long + `' does not match any of the regexes: ` + volumeMetadataKeyRegex},
		{`{"` + member + `": {"k": 1}}`, field + "k. Value: 1. 1 is not of type 'string'"},
		{`{"` + member + `": {"k": "` + long + `"}}`, field + "k. Value: " + long + `. "` + long + `" is too long`},
	}
}

func TestCinderVolumeMetadataSchema(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	put := append(volumeMetadataRefusals("meta"),
		snapshotMetadataRefusal{`{"meta": {}}`, "Invalid input for field/attribute meta. Value: {}. {} should be non-empty"},
		snapshotMetadataRefusal{`{"meta": {"k": "1", "b": "2"}}`,
			`Invalid input for field/attribute meta. Value: {"k": "1", "b": "2"}. {"k": "1", "b": "2"} has too many properties`},
		snapshotMetadataRefusal{`{"meta": {"x": "1"}}`, "Request body and URI mismatch"},
	)
	routes := []struct {
		method, suffix string
		rows           []snapshotMetadataRefusal
	}{
		{http.MethodPost, "/metadata", volumeMetadataRefusals("metadata")},
		{http.MethodPut, "/metadata/k", put},
	}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, route := range routes {
			for _, volume := range []string{polVol, polGone} { // the body is checked before the lookup
				path := "/v3/volumes/" + volume + route.suffix
				for _, r := range route.rows {
					seedPolicyFixtures(t)
					what := entry + " " + route.method + " " + path + " " + r.body
					code, body := doReq(engine, route.method, path, r.body, polHeaders("member"))
					assertCinderFault(t, what, code, body, http.StatusBadRequest, "badRequest", r.message)
				}
			}
		}
	}

	// "/" is a key character for a volume, unlike for a snapshot.
	seedPolicyFixtures(t)
	engine := servedEngine(t, apiversion.Actual)
	path := "/v3/volumes/" + polVol + "/metadata"
	if got, want := snapshotMetadataWrite(t, engine, "POST a key with a slash", http.MethodPost, path, `{"metadata": {"a/b": "x"}}`),
		map[string]string{"k": "v", "a/b": "x"}; !maps.Equal(got, want) {
		t.Errorf("POST a key with a slash: answered %v; want %v", got, want)
	}
}

func TestCinderVolumeCreateMetadataSchema(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	engine := servedEngine(t, apiversion.Actual)
	long := strings.Repeat("k", 256)
	field := "Invalid input for field/attribute "
	for _, r := range []snapshotMetadataRefusal{
		{`{"volume": {"size": 1, "metadata": []}}`, field + "metadata. Value: []. [] is not of type 'object', 'null'"},
		{`{"volume": {"size": 1, "metadata": {"a*b": "x"}}}`,
			field + `metadata. Value: {"a*b": "x"}. 'a*b' does not match any of the regexes: ` + volumeMetadataKeyRegex},
		{`{"volume": {"size": 1, "metadata": {"` + long + `": "x"}}}`,
			field + `metadata. Value: {"` + long + `": "x"}. '` + long + `' does not match any of the regexes: ` + volumeMetadataKeyRegex},
		{`{"volume": {"size": 1, "metadata": {"k": "` + long + `"}}}`, field + "k. Value: " + long + `. "` + long + `" is too long`},
		// metadata comes before size among the schema's properties.
		{`{"volume": {"size": 0, "metadata": {"k": 1}}}`, field + "k. Value: 1. 1 is not of type 'string'"},
	} {
		code, body := doReq(engine, http.MethodPost, "/v3/volumes", r.body, polHeaders("member"))
		assertCinderFault(t, "create "+r.body, code, body, http.StatusBadRequest, "badRequest", r.message)
	}
	var stored int
	if err := testPool.QueryRow(context.Background(),
		"SELECT COUNT(*) FROM volumes WHERE project_id = $1 AND status = 'creating'", polP).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("the refused creates left %d creating volumes (%v); want none", stored, err)
	}

	// Null metadata is no metadata.
	code, body := doReq(engine, http.MethodPost, "/v3/volumes", `{"volume": {"size": 1, "metadata": null}}`, polHeaders("member"))
	if code != http.StatusAccepted || !strings.Contains(body, `"metadata":{}`) {
		t.Errorf("create with null metadata: %d %s; want 202 with metadata {}", code, body)
	}
	if code == http.StatusAccepted {
		t.Cleanup(func() {
			_, _ = testPool.Exec(context.Background(), "DELETE FROM volumes WHERE id = $1", createdVolumeID(t, body))
		})
	}
}
