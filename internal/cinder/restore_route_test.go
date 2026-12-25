package cinder

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/database/dbtest"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
)

// SPEC-039 US5, FR-013 (contracts/block-storage-api.md *Backup restore*): a backup is restored at
// upstream's POST /v3/backups/{id}/restore, answering upstream's restore_summary
// (api/views/backups.py), under backup:restore checked after the backup lookup; the restore action
// key leaves …/action, which answers it as any key it does not serve.

func TestCinderBackupRestoreRoute(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	restorePath := "/v3/backups/" + polBack + "/restore"
	// Upstream's volume_name is the restored volume's: the target's own name, or the one requested.
	restores := []struct {
		name, body, volumeID, volumeName string
	}{
		{"onto a volume", `{"restore": {"volume_id": "` + polVol + `"}}`, polVol, "spec039-vol"},
		{"into a new volume", `{"restore": {"name": "spec039-restored"}}`, "", "spec039-restored"},
		{"into a new volume, unnamed", `{"restore": {}}`, "", "restore_backup_" + polBack}, // backup/api.py restore
	}
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, r := range restores {
			seedPolicyFixtures(t)
			code, body := doReq(engine, http.MethodPost, restorePath, r.body, polHeaders("member"))
			what := entry + " POST " + restorePath + " " + r.name
			var got map[string]map[string]string
			if code != http.StatusAccepted || json.Unmarshal([]byte(body), &got) != nil {
				t.Errorf("%s: %d %s; want 202 {\"restore\": {\"backup_id\", \"volume_id\", \"volume_name\"}}", what, code, body)
				continue
			}
			restore := got["restore"]
			if len(got) != 1 || len(restore) != 3 || restore["backup_id"] != polBack || restore["volume_id"] == "" ||
				(r.volumeID != "" && restore["volume_id"] != r.volumeID) || restore["volume_name"] != r.volumeName {
				t.Errorf("%s: %s; want {\"restore\": {\"backup_id\": %q, \"volume_id\": %q, \"volume_name\": %q}} (a new id when empty)",
					what, body, polBack, r.volumeID, r.volumeName)
			}
		}

		// backup:restore: member under actual, member or owner under previous.
		seedPolicyFixtures(t)
		code, body := doReq(engine, http.MethodPost, restorePath, restores[0].body, polHeaders("reader"))
		if entry == apiversion.Actual {
			assertCinderForbidden(t, entry+" restore as a reader", code, body, "backup:restore")
		} else if code != http.StatusAccepted {
			t.Errorf("%s restore as a reader: %d %s; want 202 (the deprecated default, owner)", entry, code, body)
		}

		seedPolicyFixtures(t)
		code, body = doReq(engine, http.MethodPost, "/v3/backups/"+polBack+"/action", restores[0].body, polHeaders("member"))
		assertCinderFault(t, entry+" the restore key on …/action", code, body, http.StatusBadRequest, "badRequest", noSuchAction("restore"))

		// The restore schema allows name and volume_id only (api/schemas/backups.py restore,
		// additionalProperties: False): refused with upstream's message, the value as sent, and
		// nothing created.
		seedPolicyFixtures(t)
		code, body = doReq(engine, http.MethodPost, restorePath,
			`{"restore": {"name": "spec039-restored", "force": true}}`, polHeaders("member"))
		assertCinderFault(t, entry+" restore with an unknown key", code, body, http.StatusBadRequest, "badRequest",
			`Invalid input for field/attribute restore. Value: {"name": "spec039-restored", "force": true}. Additional properties are not allowed ('force' was unexpected)`)
		var created int
		if err := testPool.QueryRow(context.Background(),
			"SELECT COUNT(*) FROM volumes WHERE project_id = $1 AND name = 'spec039-restored'", polP).Scan(&created); err != nil {
			t.Fatal(err)
		} else if created != 0 {
			t.Errorf("%s restore with an unknown key: %d volumes created; want none", entry, created)
		}
	}
}

// TestCinderBackupRestoreSchema: the restore body is refused as upstream's schema refuses it
// (api/schemas/backups.py restore; jsonschema 4.26.0's first error), before the backup lookup and
// the policy, values and unexpected keys quoted as sent, in JSON; nothing is created.
func TestCinderBackupRestoreSchema(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	long := strings.Repeat("n", 256)
	rows := []struct{ body, message string }{
		{`{"restore": `, "Malformed request body"},
		{``, "Malformed request body"},
		{`[]`, "[] is not of type 'object'"},
		{`null`, "null is not of type 'object'"},
		{`{"restore": 1}`, "Invalid input for field/attribute restore. Value: 1. 1 is not of type 'object', 'null'"},
		{`{"restore": {"name": 1}}`, "Invalid input for field/attribute name. Value: 1. 1 is not of type 'string', 'null'"},
		{`{"restore": {"name": "` + long + `"}}`, "Invalid input for field/attribute name. Value: " + long + `. "` + long + `" is too long`},
		{`{"restore": {"volume_id": "abc"}}`, `Invalid input for field/attribute volume_id. Value: abc. "abc" is not valid under any of the given schemas`},
		{`{"restore": {"volume_id": 5}}`, "Invalid input for field/attribute volume_id. Value: 5. 5 is not valid under any of the given schemas"},
		// properties before additionalProperties
		{`{"restore": {"x": 1, "volume_id": "abc"}}`, `Invalid input for field/attribute volume_id. Value: abc. "abc" is not valid under any of the given schemas`},
		{`{"restore": {"x": 1, "a": 2}}`, `Invalid input for field/attribute restore. Value: {"x": 1, "a": 2}. Additional properties are not allowed ('a', 'x' were unexpected)`},
		{`{}`, "'restore' is a required property"},
		{`{"a": 1}`, "'restore' is a required property"}, // required before additionalProperties
		{`{"restore": {}, "z": 1}`, `Additional properties are not allowed ('z' was unexpected)`},
	}
	engine := servedEngine(t, apiversion.Actual)
	for _, backup := range []string{polBack, polGone} { // the backup, and one that does not exist
		for _, r := range rows {
			seedPolicyFixtures(t)
			path := "/v3/backups/" + backup + "/restore"
			code, body := doReq(engine, http.MethodPost, path, r.body, polHeaders("reader"))
			assertCinderFault(t, "POST "+path+" "+r.body, code, body, http.StatusBadRequest, "badRequest", r.message)
			var volumes int
			if err := testPool.QueryRow(context.Background(), "SELECT COUNT(*) FROM volumes WHERE project_id = $1", polP).Scan(&volumes); err != nil {
				t.Fatal(err)
			} else if volumes != 2 { // the seeded spec039-vol and spec039-xvol
				t.Errorf("POST %s %s: the project holds %d volumes; want the 2 seeded, nothing created", path, r.body, volumes)
			}
		}
	}
}

// A restore is refused in upstream's order (backup/api.py restore): the backup must be available, the
// target volume one the caller can see — VolumeNotFound otherwise, another project's included —
// available, and at least the backup's size. A failed target lookup is a 500, never a 404.
func TestCinderBackupRestoreChecks(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	seedQuotaProject(t)
	foreign := seedSizedVolume(t, quotaOtherProject, 5)
	restorePath := "/v3/backups/" + polBack + "/restore"
	onto := func(volume string) string { return `{"restore": {"volume_id": "` + volume + `"}}` }
	for _, entry := range apiversion.Names() {
		engine := servedEngine(t, entry)
		for _, tt := range []struct {
			name, setup, body string
			status            int
			fault, message    string
		}{
			{"a backup in error", "UPDATE volume_backups SET status = 'error' WHERE id = '" + polBack + "'", onto(polVol),
				http.StatusBadRequest, "badRequest", "Invalid backup: Backup status must be available"},
			{"a backup in error, into a new volume", "UPDATE volume_backups SET status = 'error' WHERE id = '" + polBack + "'", `{"restore": {}}`,
				http.StatusBadRequest, "badRequest", "Invalid backup: Backup status must be available"},
			{"an unknown volume", "", onto(polGone), http.StatusNotFound, "itemNotFound", "Volume " + polGone + " could not be found."},
			{"another project's volume", "", onto(foreign), http.StatusNotFound, "itemNotFound", "Volume " + foreign + " could not be found."},
			{"a volume in use", "UPDATE volumes SET status = 'in-use' WHERE id = '" + polVol + "'", onto(polVol),
				http.StatusBadRequest, "badRequest", "Invalid volume: Volume to be restored to must be available"},
			{"a volume awaiting transfer", "", onto(polXVol),
				http.StatusBadRequest, "badRequest", "Invalid volume: Volume to be restored to must be available"},
			{"a volume too small", "UPDATE volume_backups SET size_gb = 2 WHERE id = '" + polBack + "'", onto(polVol),
				http.StatusBadRequest, "badRequest", "Invalid volume: volume size 1 is too small to restore backup of size 2."},
		} {
			seedPolicyFixtures(t)
			if tt.setup != "" {
				if _, err := testPool.Exec(context.Background(), tt.setup); err != nil {
					t.Fatalf("%s: %v", tt.name, err)
				}
			}
			code, body := doReq(engine, http.MethodPost, restorePath, tt.body, polHeaders("member,reader"))
			assertCinderFault(t, entry+" restore onto "+tt.name, code, body, tt.status, tt.fault, tt.message)
		}
	}

	seedPolicyFixtures(t)
	r := cinderRouter(NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName)))
	release := dbtest.Unavailable(t, testPool, "volumes")
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	code, body := doReqCtx(ctx, r, http.MethodPost, restorePath, onto(polVol), polHeaders("member,reader"))
	if code != http.StatusInternalServerError {
		t.Errorf("restore with volumes unavailable = %d %s; want 500", code, body)
	}
}
