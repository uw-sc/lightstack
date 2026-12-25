package cinder

import (
	"net/http"
	"testing"
)

// Review SRC-23: os-reset_status takes a status upstream knows, in any case, and stores it lowercased
// (api/contrib/admin_actions.py _reset_status; the schema's formats volume_status, snapshot_status in
// api/validation/validators.py). A body the schema refuses is refused before the lookup, as upstream's
// schema decorator runs before the controller method; the volume's refusals of deleting and of in-use
// without an attachment come after the rule.

const (
	volumeStatusList = "('creating', 'available', 'deleting', 'error', 'error_deleting', 'error_managing', " +
		"'managing', 'attaching', 'in-use', 'detaching', 'maintenance', 'restoring-backup', 'error_restoring', " +
		"'reserved', 'awaiting-transfer', 'backing-up', 'error_backing-up', 'error_extending', 'downloading', " +
		"'uploading', 'retyping', 'extending')"
	snapshotStatusList = "('error', 'available', 'creating', 'deleting', 'deleted', 'updating', 'error_deleting', " +
		"'unmanaging', 'backing-up', 'restoring')"
)

func TestVolumeResetStatusChecksTheStatus(t *testing.T) {
	requireDB(t)
	project := cinderProject(t, nil)
	r := newCinderTestRouter()
	admin := cinderAuthHdr(project, seededUserID)
	volume := seedAvailableVolume(t, project)
	path := "/v3/volumes/" + volume + "/action"

	for _, c := range []struct{ what, body, message string }{
		{"an unknown status", `{"os-reset_status": {"status": "garbage"}}`,
			"Volume status: garbage is invalid, valid statuses are: " + volumeStatusList + "."},
		{"no status", `{"os-reset_status": {}}`,
			"Must specify 'status', 'attach_status' or 'migration_status' for update."},
		{"a null status", `{"os-reset_status": {"status": null}}`,
			"Must specify 'status', 'attach_status' or 'migration_status' for update."},
		{"a number", `{"os-reset_status": {"status": 5}}`,
			"Invalid input for field/attribute status. Value: 5. 5 is not of type 'string', 'null'"},
		{"not an object", `{"os-reset_status": "error"}`,
			"Invalid input for field/attribute os-reset_status. Value: error. \"error\" is not of type 'object'"},
		{"an unknown key", `{"os-reset_status": {"status": "error", "colour": "red"}}`,
			"Invalid input for field/attribute os-reset_status. Value: {\"status\": \"error\", \"colour\": \"red\"}. " +
				"Additional properties are not allowed ('colour' was unexpected)"},
		{"an unknown attach status", `{"os-reset_status": {"attach_status": "attaching"}}`,
			"Volume attach status: attaching is invalid, valid statuses are: ['attached', 'detached']."},
		{"a numeric attach status", `{"os-reset_status": {"attach_status": 5}}`,
			"Invalid input for field/attribute attach_status. Value: 5. 5 is not of type 'string', 'null'"},
		{"an unknown migration status", `{"os-reset_status": {"status": "error", "migration_status": "bogus"}}`,
			"Volume migration status: bogus is invalid, valid statuses are: " +
				"('migrating', 'error', 'success', 'completing', 'none', 'starting')."},
		{"a null attach status alone", `{"os-reset_status": {"attach_status": null}}`,
			"Must specify 'status', 'attach_status' or 'migration_status' for update."},
		{"deleting", `{"os-reset_status": {"status": "Deleting"}}`, "Cannot reset-state to deleting"},
		{"in-use without an attachment", `{"os-reset_status": {"status": "in-use"}}`,
			"Cannot reset-state to in-use because volume does not have any attachments."},
	} {
		code, body := doReq(r, http.MethodPost, path, c.body, admin)
		assertCinderFault(t, "reset to "+c.what, code, body, http.StatusBadRequest, "badRequest", c.message)
	}
	if status := rowStatus(t, "volumes", volume); status != "available" {
		t.Errorf("after the refused resets the volume is %q; want available", status)
	}

	// A body the schema refuses is refused before the lookup: a volume that is not there.
	code, body := doReq(r, http.MethodPost, "/v3/volumes/"+polGone+"/action", `{"os-reset_status": {"status": "garbage"}}`, admin)
	assertCinderFault(t, "an unknown status for a missing volume", code, body, http.StatusBadRequest, "badRequest",
		"Volume status: garbage is invalid, valid statuses are: "+volumeStatusList+".")

	// attach_status and migration_status are checked as upstream checks them and change nothing:
	// Lightstack keeps no attach or migration status of a volume.
	for _, body := range []string{
		`{"os-reset_status": {"attach_status": "Detached"}}`,
		`{"os-reset_status": {"migration_status": "none"}}`,
	} {
		if code, resp := doReq(r, http.MethodPost, path, body, admin); code != http.StatusAccepted {
			t.Errorf("reset %s = %d %s; want 202", body, code, resp)
		}
		if status := rowStatus(t, "volumes", volume); status != "available" {
			t.Errorf("after reset %s the volume is %q; want available, unchanged", body, status)
		}
	}

	if code, body := doReq(r, http.MethodPost, path, `{"os-reset_status": {"status": "Error"}}`, admin); code != http.StatusAccepted {
		t.Fatalf("reset to Error = %d %s; want 202", code, body)
	}
	if status := rowStatus(t, "volumes", volume); status != "error" {
		t.Errorf("after a reset to Error the volume is %q; want error, lowercased", status)
	}
}

func TestSnapshotResetStatusChecksTheStatus(t *testing.T) {
	requireDB(t)
	project := cinderProject(t, nil)
	r := newCinderTestRouter()
	admin := cinderAuthHdr(project, seededUserID)
	snapshot := seedSnapshot(t, project, seedAvailableVolume(t, project), 1)
	path := "/v3/snapshots/" + snapshot + "/action"

	for _, c := range []struct{ what, body, message string }{
		{"an unknown status", `{"os-reset_status": {"status": "garbage"}}`,
			"Snapshot status: garbage is invalid, valid statuses are: " + snapshotStatusList + "."},
		{"an empty status", `{"os-reset_status": {"status": ""}}`,
			"Snapshot status:  is invalid, valid statuses are: " + snapshotStatusList + "."},
		{"no status", `{"os-reset_status": {}}`,
			"Invalid input for field/attribute os-reset_status. Value: {}. 'status' is a required property"},
		{"a null status", `{"os-reset_status": {"status": null}}`,
			"Invalid input for field/attribute status. Value: null. null is not of type 'string'"},
		{"not an object", `{"os-reset_status": []}`,
			"Invalid input for field/attribute os-reset_status. Value: []. [] is not of type 'object'"},
		{"an unknown key", `{"os-reset_status": {"status": "error", "attach_status": "detached"}}`,
			"Invalid input for field/attribute os-reset_status. Value: {\"status\": \"error\", \"attach_status\": \"detached\"}. " +
				"Additional properties are not allowed ('attach_status' was unexpected)"},
	} {
		code, body := doReq(r, http.MethodPost, path, c.body, admin)
		assertCinderFault(t, "reset to "+c.what, code, body, http.StatusBadRequest, "badRequest", c.message)
	}

	code, body := doReq(r, http.MethodPost, "/v3/snapshots/"+polGone+"/action", `{"os-reset_status": {"status": "garbage"}}`, admin)
	assertCinderFault(t, "an unknown status for a missing snapshot", code, body, http.StatusBadRequest, "badRequest",
		"Snapshot status: garbage is invalid, valid statuses are: "+snapshotStatusList+".")

	if code, body := doReq(r, http.MethodPost, path, `{"os-reset_status": {"status": "ERROR"}}`, admin); code != http.StatusAccepted {
		t.Fatalf("reset to ERROR = %d %s; want 202", code, body)
	}
	if status := rowStatus(t, "snapshots", snapshot); status != "error" {
		t.Errorf("after a reset to ERROR the snapshot is %q; want error, lowercased", status)
	}
}
