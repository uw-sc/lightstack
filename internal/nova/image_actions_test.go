package nova

import (
	"context"
	"fmt"
	"net/http"
	"testing"
)

// TestCreateBackupKeepsRotationBackups: createBackup keeps the newest `rotation` backups of its type
// for the server and deletes the rest, as upstream's compute manager does (manager.py
// _rotate_backups): rotation given as an integer, a string of digits (create_backup.py's
// non_negative_integer) or an integral number, and 0 deleting every backup of the type, the new one
// included.
func TestCreateBackupKeepsRotationBackups(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	for _, tc := range []struct {
		rotation string
		want     int
	}{
		{"1", 1}, {`"2"`, 2}, {"2.0", 2}, {"0", 0},
	} {
		seedNovaPolicyFixtures(t)
		backupType := "spec039-rotation-" + tc.rotation
		t.Cleanup(func() {
			_, _ = testPool.Exec(context.Background(),
				`DELETE FROM images WHERE id IN (SELECT image_id FROM image_tags WHERE tag = $1)`, "backup_type:"+backupType)
		})
		for i := range 3 {
			code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action",
				fmt.Sprintf(`{"createBackup": {"name": "spec039-b%d", "backup_type": %q, "rotation": %s}}`, i, backupType, tc.rotation),
				novaHeaders(polP, "member"))
			if code != http.StatusAccepted {
				t.Fatalf("createBackup %d with rotation %s: %d %s; want 202", i, tc.rotation, code, body)
			}
		}
		var kept int
		if err := testPool.QueryRow(t.Context(),
			`SELECT COUNT(*) FROM images i JOIN image_tags t ON t.image_id = i.id WHERE t.tag = $1`,
			"backup_type:"+backupType).Scan(&kept); err != nil {
			t.Fatalf("counting the backups: %v", err)
		}
		if kept != tc.want {
			t.Errorf("three backups with rotation %s keep %d; want %d", tc.rotation, kept, tc.want)
		}
	}
}

// TestCreateImageStoresItsMetadata: createImage's metadata becomes the new image's properties, as
// upstream's snapshot carries it (compute/api.py snapshot → _create_image's properties), read back
// from the image row.
func TestCreateImageStoresItsMetadata(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	seedNovaPolicyFixtures(t)
	const name = "spec039-snapshot-metadata"
	t.Cleanup(func() { _, _ = testPool.Exec(context.Background(), "DELETE FROM images WHERE name = $1", name) })
	code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action",
		`{"createImage": {"name": "`+name+`", "metadata": {"purpose": "test", "tier": "gold"}}}`, novaHeaders(polP, "member"))
	if code != http.StatusAccepted {
		t.Fatalf("createImage: %d %s; want 202", code, body)
	}
	var properties map[string]string
	if err := testPool.QueryRow(t.Context(), "SELECT properties FROM images WHERE name = $1", name).Scan(&properties); err != nil {
		t.Fatalf("reading the image's properties: %v", err)
	}
	if properties["purpose"] != "test" || properties["tier"] != "gold" || len(properties) != 2 {
		t.Errorf("the image's properties are %v; want purpose=test and tier=gold", properties)
	}
}
