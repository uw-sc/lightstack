package cinder

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// A type named by a volume create or an os-retype is resolved by id or name, upstream's
// VolumeType.get_by_name_or_id: a create under the caller's context, so a private type not granted to
// its project is one it cannot find (api/v3/volumes.py create), a retype under an elevated one, so any
// type is found (volume/api.py retype). Neither creates a type: that is volume_extension:type_create,
// an administrator's. A name that matches nothing answers VolumeTypeNotFoundByName, an id
// VolumeTypeNotFound (exception.py:366-372).
func TestCinderVolumeTypeResolution(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	typeCount := func(t *testing.T, name string) int {
		t.Helper()
		var n int
		if err := testPool.QueryRow(context.Background(), "SELECT COUNT(*) FROM volume_types WHERE name = $1", name).Scan(&n); err != nil {
			t.Fatalf("count types: %v", err)
		}
		return n
	}
	volumeType := func(t *testing.T, id string) string {
		t.Helper()
		var got string
		if err := testPool.QueryRow(context.Background(), "SELECT volume_type FROM volumes WHERE id = $1", id).Scan(&got); err != nil {
			t.Fatalf("read volume_type: %v", err)
		}
		return got
	}
	byName := func(name string) string { return "Volume type with name " + name + " could not be found." }
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		member := polHeaders("member,reader")

		// os-retype: an unknown name or id is refused and creates nothing.
		seedPrivateTypes(t)
		retype := "/v3/volumes/" + polVol + "/action"
		code, raw := doReq(engine, http.MethodPost, retype, `{"os-retype": {"new_type": "spec039-no-such-type"}}`, member)
		assertCinderFault(t, entry+" retype to an unknown name", code, raw, http.StatusNotFound, "itemNotFound", byName("spec039-no-such-type"))
		if n := typeCount(t, "spec039-no-such-type"); n != 0 {
			t.Errorf("%s: retype to an unknown name created %d types; want none", entry, n)
		}
		code, raw = doReq(engine, http.MethodPost, retype, `{"os-retype": {"new_type": "`+polGone+`"}}`, member)
		typeNotFound(t, entry+" retype to an unknown id", code, raw, polGone)
		// Elevated: a member retypes onto a private type not granted to its project, by name or id, and
		// the volume reads back the type's name.
		for _, ref := range []string{"spec039-hidden", hiddenType} {
			seedPrivateTypes(t)
			if code, raw := doReq(engine, http.MethodPost, retype, `{"os-retype": {"new_type": "`+ref+`"}}`, member); code != http.StatusAccepted {
				t.Errorf("%s retype to the hidden type by %q: %d %s; want 202", entry, ref, code, raw)
			} else if got := volumeType(t, polVol); got != "spec039-hidden" {
				t.Errorf("%s retype by %q: volume_type %q; want spec039-hidden", entry, ref, got)
			}
		}

		// Volume create: the caller's own view of the types.
		seedPrivateTypes(t)
		for _, tt := range []struct {
			name, ref string
			status    int
			message   string // the refusal; empty for 202
			stored    string // volume_type read back
		}{
			{"an unknown name", "spec039-no-such-type", http.StatusNotFound, byName("spec039-no-such-type"), ""},
			{"an unknown id", polGone, http.StatusNotFound, "Volume type " + polGone + " could not be found.", ""},
			{"a private type not granted, by name", "spec039-hidden", http.StatusNotFound, byName("spec039-hidden"), ""},
			{"a private type not granted, by id", hiddenType, http.StatusNotFound, "Volume type " + hiddenType + " could not be found.", ""},
			{"a granted private type, by id", grantedType, http.StatusAccepted, "", "spec039-granted"},
			{"a public type, by name", "spec039-type", http.StatusAccepted, "", "spec039-type"},
			{"the default type", defaultVolumeType, http.StatusAccepted, "", defaultVolumeType},
		} {
			code, raw := doReq(engine, http.MethodPost, "/v3/volumes", `{"volume": {"size": 1, "volume_type": "`+tt.ref+`"}}`, member)
			what := entry + " create with " + tt.name
			if tt.message != "" {
				assertCinderFault(t, what, code, raw, tt.status, "itemNotFound", tt.message)
				continue
			}
			var created struct {
				Volume struct {
					ID         string `json:"id"`
					VolumeType string `json:"volume_type"`
				} `json:"volume"`
			}
			if code != tt.status || json.Unmarshal([]byte(raw), &created) != nil || created.Volume.VolumeType != tt.stored {
				t.Errorf("%s: %d %s; want %d with volume_type %q", what, code, raw, tt.status, tt.stored)
				continue
			}
			if got := volumeType(t, created.Volume.ID); got != tt.stored {
				t.Errorf("%s: stored volume_type %q; want %q", what, got, tt.stored)
			}
		}
	}
}
