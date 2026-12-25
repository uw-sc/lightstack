package cinder

import (
	"net/http"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// A volume that is not there and a volume the caller may not see answer alike: upstream's
// VolumeNotFound, "Volume <id> could not be found." (exception.py), naming the volume as the request
// named it — volume:get's refusal is turned into it (volume/api.py:599-605). The answer never tells a
// refused caller that a volume exists, nor what its id is when it was named by name.
func TestCinderVolumeNotFoundText(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	missing := func(ref string) string { return "Volume " + ref + " could not be found." }
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, r := range []struct{ method, path, body, ref string }{
			{http.MethodGet, "/v3/volumes/" + polGone, "", polGone},
			{http.MethodPut, "/v3/volumes/" + polGone, `{"volume": {"name": "n"}}`, polGone},
			{http.MethodDelete, "/v3/volumes/" + polGone, "", polGone},
			{http.MethodPost, "/v3/volumes/" + polGone + "/action", `{"os-reset_status": {"status": "error"}}`, polGone},
			{http.MethodGet, "/v3/volumes/" + polGone + "/metadata", "", polGone},
			{http.MethodDelete, "/v3/volumes/" + polGone + "/metadata/k", "", polGone},
			{http.MethodPost, "/v3/snapshots", `{"snapshot": {"volume_id": "` + polGone + `"}}`, polGone},
			{http.MethodPost, "/v3/backups", `{"backup": {"volume_id": "` + polGone + `"}}`, polGone},
			{http.MethodPost, "/v3/os-volume-transfer", `{"transfer": {"volume_id": "` + polGone + `"}}`, polGone},
			{http.MethodPost, "/v3/os-snapshot-manage", `{"snapshot": {"volume_id": "` + polGone + `", "ref": {}}}`, polGone},
			{http.MethodPost, "/v3/backups/" + polBack + "/restore", `{"restore": {"volume_id": "` + polGone + `"}}`, polGone},
		} {
			seedPolicyFixtures(t)
			code, raw := doReq(engine, r.method, r.path, r.body, polHeaders("admin"))
			assertCinderFault(t, entry+" "+r.method+" "+r.path+" "+r.body, code, raw, http.StatusNotFound, "itemNotFound", missing(r.ref))
		}
	}

	// volume:get refused, the volume named by name: the answer names the name, not the volume's id.
	seedPolicyFixtures(t)
	code, raw := doReq(servedEngine(t, apiversion.Actual), http.MethodGet, "/v3/volumes/spec039-vol", "", polHeaders("spec039-other"))
	assertCinderFault(t, "a caller refused volume:get, by name", code, raw, http.StatusNotFound, "itemNotFound", missing("spec039-vol"))
}

// Review SRC-22: a snapshot, backup, group, transfer or QoS spec that is not there answers upstream's
// NotFound naming the id the request named (exception.py SnapshotNotFound, BackupNotFound, GroupNotFound,
// TransferNotFound, QoSSpecsNotFound) — an id that is not a UUID too.
func TestCinderNotFoundTexts(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	engine := servedEngine(t, apiversion.Actual)
	for _, ref := range []string{polGone, "not-a-uuid"} {
		snapshot := "Snapshot " + ref + " could not be found."
		backup := "Backup " + ref + " could not be found."
		group := "Group " + ref + " could not be found."
		transfer := "Transfer " + ref + " could not be found."
		qos := "No such QoS spec " + ref + "."
		for _, r := range []struct{ method, path, body, message string }{
			{http.MethodGet, "/v3/snapshots/" + ref, "", snapshot},
			{http.MethodPut, "/v3/snapshots/" + ref, `{"snapshot": {"name": "n"}}`, snapshot},
			{http.MethodDelete, "/v3/snapshots/" + ref, "", snapshot},
			{http.MethodPost, "/v3/snapshots/" + ref + "/action", `{"os-reset_status": {"status": "error"}}`, snapshot},
			{http.MethodGet, "/v3/snapshots/" + ref + "/metadata", "", snapshot},
			{http.MethodPost, "/v3/snapshots/" + ref + "/metadata", `{"metadata": {"k": "v"}}`, snapshot},
			{http.MethodPut, "/v3/snapshots/" + ref + "/metadata", `{"metadata": {"k": "v"}}`, snapshot},
			{http.MethodGet, "/v3/snapshots/" + ref + "/metadata/k", "", snapshot},
			{http.MethodPut, "/v3/snapshots/" + ref + "/metadata/k", `{"meta": {"k": "v"}}`, snapshot},
			{http.MethodDelete, "/v3/snapshots/" + ref + "/metadata/k", "", snapshot},
			{http.MethodGet, "/v3/backups/" + ref, "", backup},
			{http.MethodDelete, "/v3/backups/" + ref, "", backup},
			{http.MethodPost, "/v3/backups/" + ref + "/restore", `{"restore": {}}`, backup},
			{http.MethodGet, "/v3/groups/" + ref, "", group},
			{http.MethodPut, "/v3/groups/" + ref, `{"group": {"name": "n"}}`, group},
			{http.MethodDelete, "/v3/groups/" + ref, "", group},
			{http.MethodGet, "/v3/os-volume-transfer/" + ref, "", transfer},
			{http.MethodDelete, "/v3/os-volume-transfer/" + ref, "", transfer},
			{http.MethodPost, "/v3/os-volume-transfer/" + ref + "/accept", `{"accept": {"auth_key": "k"}}`, transfer},
			{http.MethodGet, "/v3/qos-specs/" + ref, "", qos},
			{http.MethodPut, "/v3/qos-specs/" + ref, `{"qos_specs": {"k": "v"}}`, qos},
			{http.MethodDelete, "/v3/qos-specs/" + ref, "", qos},
		} {
			code, raw := doReq(engine, r.method, r.path, r.body, polHeaders("admin"))
			assertCinderFault(t, r.method+" "+r.path+" "+r.body, code, raw, http.StatusNotFound, "itemNotFound", r.message)
		}
	}
}

// An id in a form other than the canonical one a row holds — urn:uuid:, braces — names nothing: 404,
// on PostgreSQL too, whose uuid input refuses the urn form (a 500 when it was bound as sent). SQLite's
// TEXT ids show no RED for it.
func TestCinderNonCanonicalIDsNameNothing(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	engine := servedEngine(t, apiversion.Actual)
	for _, form := range []func(string) string{
		func(id string) string { return "urn:uuid:" + id },
		func(id string) string { return "{" + id + "}" },
	} {
		for _, r := range []struct{ path, message string }{
			{"/v3/volumes/" + form(polVol) + "/metadata", "Volume " + form(polVol) + " could not be found."},
			{"/v3/snapshots/" + form(polSnap), "Snapshot " + form(polSnap) + " could not be found."},
			{"/v3/backups/" + form(polBack), "Backup " + form(polBack) + " could not be found."},
			{"/v3/groups/" + form(polGroup), "Group " + form(polGroup) + " could not be found."},
			{"/v3/os-volume-transfer/" + form(polXfer), "Transfer " + form(polXfer) + " could not be found."},
			{"/v3/qos-specs/" + form(polQoS), "No such QoS spec " + form(polQoS) + "."},
			{"/v3/types/" + form(polType), "Volume type " + form(polType) + " could not be found."},
		} {
			seedPolicyFixtures(t)
			code, raw := doReq(engine, http.MethodGet, r.path, "", polHeaders("admin"))
			assertCinderFault(t, "GET "+r.path, code, raw, http.StatusNotFound, "itemNotFound", r.message)
		}
	}
}
