package cinder

import (
	"context"
	"maps"
	"net/http"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// POST …/volumes/{id}/metadata merges (create, delete=False): the body's keys are set, the volume's
// others kept, and the answer is the volume's whole metadata afterwards (api/v3/volume_metadata.py:76-82,
// volume/api.py create_volume_metadata).
func TestCinderVolumeMetadataCreateMerges(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	cases := []struct {
		name, body string
		want       map[string]string
	}{
		{"a new key", `{"metadata": {"k2": "v2"}}`, map[string]string{"k": "v", "k2": "v2"}},
		{"an existing key", `{"metadata": {"k": "v3"}}`, map[string]string{"k": "v3"}},
		{"nothing", `{"metadata": {}}`, map[string]string{"k": "v"}},
	}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, prefix := range []string{"/v3", "/v3/" + polP} {
			path := prefix + "/volumes/" + polVol + "/metadata"
			for _, c := range cases {
				seedPolicyFixtures(t)
				what := entry + " POST " + path + " " + c.name
				if got := snapshotMetadataWrite(t, engine, what, http.MethodPost, path, c.body); !maps.Equal(got, c.want) {
					t.Errorf("%s: answered %v; want %v", what, got, c.want)
				}
				stored, err := volumeMetadataRows(context.Background(), testPool, []string{polVol})
				if err != nil {
					t.Fatalf("%s: read the volume's metadata: %v", what, err)
				}
				if got := stored[polVol]; !maps.Equal(got, c.want) {
					t.Errorf("%s: stored %v; want %v", what, got, c.want)
				}
			}
		}
	}
}

// DELETE …/volumes/{id}/metadata/{key} in upstream's order (api/v3/volume_metadata.py delete):
// volume:get and volume:get_volume_metadata, then the key — VolumeMetadataNotFound when the volume
// does not hold it — and only then volume:delete_volume_metadata; 200 with no body.
func TestCinderVolumeMetadataKeyDelete(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	path := "/v3/volumes/" + polVol + "/metadata/"
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		seedPolicyFixtures(t)
		code, raw := doReq(engine, http.MethodDelete, path+"absent", "", polHeaders("reader"))
		assertCinderFault(t, entry+" a reader deleting an absent key", code, raw, http.StatusNotFound, "itemNotFound",
			"Volume "+polVol+" has no metadata with key absent.")
		code, raw = doReq(engine, http.MethodGet, path+"absent", "", polHeaders("reader"))
		assertCinderFault(t, entry+" reading an absent key", code, raw, http.StatusNotFound, "itemNotFound",
			"Volume "+polVol+" has no metadata with key absent.")
		if code, raw := doReq(engine, http.MethodDelete, path+"k", "", polHeaders("member,reader")); code != http.StatusOK || raw != "" {
			t.Errorf("%s: deleting a held key: %d %q; want 200 with no body", entry, code, raw)
		}
		stored, err := volumeMetadataRows(context.Background(), testPool, []string{polVol})
		if err != nil {
			t.Fatalf("read the volume's metadata: %v", err)
		}
		if _, held := stored[polVol]["k"]; held {
			t.Errorf("%s: the key is still held after its delete", entry)
		}
	}
}
