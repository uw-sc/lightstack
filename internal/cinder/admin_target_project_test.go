package cinder

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/google/uuid"
)

// An administrator reaches any project's volume, snapshot, backup, group, transfer and QoS spec by id
// (CLAUDE.md *Project Isolation*; upstream's admin_or_owner and admin_api rules, and cinder db/api.py's
// project_only, which filters by project for a non-administrator only), and what the request then
// writes is the row it was authorized on — never a write filtered to the administrator's own project
// that finds nothing. What a request adds is the caller's, as upstream's: a snapshot, backup or
// restored volume of another project's volume is created in the administrator's own project
// (volume/api.py _create_snapshot, backup/api.py create and restore use context.project_id), a
// transfer offers the volume's project's volume (transfer/api.py create, source_project_id).
func TestCinderAdminActsOnAnotherProjectsResource(t *testing.T) {
	requireDB(t)
	scalar := func(t *testing.T, query, id string) string {
		t.Helper()
		var got string
		if err := testPool.QueryRow(context.Background(), query, id).Scan(&got); err != nil {
			return "gone"
		}
		return got
	}
	// The placeholders a row's path and body name, in the order the read-back id is chosen: the first
	// one the path names, else the first one the body names.
	placeholders := []string{"{vol}", "{snap}", "{backup}", "{group}", "{xfer}", "{qos}"}
	for _, entry := range apiversion.Names() {
		for _, tt := range []struct {
			name, method, path, body string
			status                   int
			query, want              string // read back from the row named by the request's id
		}{
			{"volume os-reset_status", http.MethodPost, "/v3/volumes/{vol}/action", `{"os-reset_status": {"status": "error"}}`,
				http.StatusAccepted, "SELECT status FROM volumes WHERE id = $1", "error"},
			{"volume os-extend", http.MethodPost, "/v3/volumes/{vol}/action", `{"os-extend": {"new_size": 2}}`,
				http.StatusAccepted, "SELECT CAST(size_gb AS TEXT) FROM volumes WHERE id = $1", "2"},
			{"volume os-set_bootable", http.MethodPost, "/v3/volumes/{vol}/action", `{"os-set_bootable": {"bootable": true}}`,
				http.StatusOK, "SELECT CASE WHEN bootable THEN 'yes' ELSE 'no' END FROM volumes WHERE id = $1", "yes"},
			{"volume os-retype", http.MethodPost, "/v3/volumes/{vol}/action", `{"os-retype": {"new_type": "spec039-admin-type"}}`,
				http.StatusAccepted, "SELECT volume_type FROM volumes WHERE id = $1", "spec039-admin-type"},
			{"volume os-unmanage", http.MethodPost, "/v3/volumes/{vol}/action", `{"os-unmanage": {}}`,
				http.StatusAccepted, "SELECT status FROM volumes WHERE id = $1", "gone"},
			{"volume metadata create", http.MethodPost, "/v3/volumes/{vol}/metadata", `{"metadata": {"k": "v"}}`,
				http.StatusOK, "SELECT meta_value FROM volume_metadata WHERE volume_id = $1 AND meta_key = 'k'", "v"},
			{"volume metadata key show", http.MethodGet, "/v3/volumes/{vol}/metadata/k", "",
				http.StatusOK, "SELECT meta_value FROM volume_metadata WHERE volume_id = $1 AND meta_key = 'k'", "v"},
			{"volume metadata key update", http.MethodPut, "/v3/volumes/{vol}/metadata/k", `{"meta": {"k": "v2"}}`,
				http.StatusOK, "SELECT meta_value FROM volume_metadata WHERE volume_id = $1 AND meta_key = 'k'", "v2"},
			{"volume metadata key delete", http.MethodDelete, "/v3/volumes/{vol}/metadata/k", "",
				http.StatusOK, "SELECT meta_value FROM volume_metadata WHERE volume_id = $1 AND meta_key = 'k'", "gone"},
			{"volume update", http.MethodPut, "/v3/volumes/{vol}", `{"volume": {"name": "spec039-renamed"}}`,
				http.StatusOK, "SELECT name FROM volumes WHERE id = $1", "spec039-renamed"},
			{"snapshot create", http.MethodPost, "/v3/snapshots", `{"snapshot": {"volume_id": "{vol}"}}`,
				http.StatusAccepted, "SELECT CAST(COUNT(*) AS TEXT) FROM snapshots WHERE volume_id = $1 AND project_id = '" + quotaProject + "'", "1"},
			{"snapshot show", http.MethodGet, "/v3/snapshots/{snap}", "",
				http.StatusOK, "SELECT status FROM snapshots WHERE id = $1", "available"},
			{"snapshot delete", http.MethodDelete, "/v3/snapshots/{snap}", "",
				http.StatusAccepted, "SELECT status FROM snapshots WHERE id = $1", "gone"},
			{"snapshot metadata create", http.MethodPost, "/v3/snapshots/{snap}/metadata", `{"metadata": {"k2": "v2"}}`,
				http.StatusOK, "SELECT meta_value FROM snapshot_metadata WHERE snapshot_id = $1 AND meta_key = 'k2'", "v2"},
			{"snapshot metadata replace", http.MethodPut, "/v3/snapshots/{snap}/metadata", `{"metadata": {"k3": "v3"}}`,
				http.StatusOK, "SELECT meta_value FROM snapshot_metadata WHERE snapshot_id = $1 AND meta_key = 'k3'", "v3"},
			{"snapshot metadata key update", http.MethodPut, "/v3/snapshots/{snap}/metadata/k", `{"meta": {"k": "v2"}}`,
				http.StatusOK, "SELECT meta_value FROM snapshot_metadata WHERE snapshot_id = $1 AND meta_key = 'k'", "v2"},
			{"snapshot metadata key delete", http.MethodDelete, "/v3/snapshots/{snap}/metadata/k", "",
				http.StatusOK, "SELECT meta_value FROM snapshot_metadata WHERE snapshot_id = $1 AND meta_key = 'k'", "gone"},
			{"snapshot update", http.MethodPut, "/v3/snapshots/{snap}", `{"snapshot": {"name": "spec039-renamed"}}`,
				http.StatusOK, "SELECT name FROM snapshots WHERE id = $1", "spec039-renamed"},
			{"snapshot os-reset_status", http.MethodPost, "/v3/snapshots/{snap}/action", `{"os-reset_status": {"status": "error"}}`,
				http.StatusAccepted, "SELECT status FROM snapshots WHERE id = $1", "error"},
			{"snapshot manage", http.MethodPost, "/v3/os-snapshot-manage", `{"snapshot": {"volume_id": "{vol}", "ref": {"source-name": "s"}}}`,
				http.StatusAccepted, "SELECT CAST(COUNT(*) AS TEXT) FROM snapshots WHERE volume_id = $1 AND project_id = '" + quotaProject + "'", "1"},
			{"backup create", http.MethodPost, "/v3/backups", `{"backup": {"volume_id": "{vol}"}}`,
				http.StatusAccepted, "SELECT CAST(COUNT(*) AS TEXT) FROM volume_backups WHERE volume_id = $1 AND project_id = '" + quotaProject + "'", "1"},
			{"backup show", http.MethodGet, "/v3/backups/{backup}", "",
				http.StatusOK, "SELECT status FROM volume_backups WHERE id = $1", "available"},
			{"backup restore onto its volume", http.MethodPost, "/v3/backups/{backup}/restore", `{"restore": {"volume_id": "{vol}"}}`,
				http.StatusAccepted, "SELECT status FROM volume_backups WHERE id = $1", "available"},
			{"backup restore into a new volume", http.MethodPost, "/v3/backups/{backup}/restore", `{"restore": {}}`,
				http.StatusAccepted, "SELECT project_id FROM volumes WHERE name = 'restore_backup_' || $1", quotaProject},
			{"backup delete", http.MethodDelete, "/v3/backups/{backup}", "",
				http.StatusAccepted, "SELECT status FROM volume_backups WHERE id = $1", "gone"},
			{"group show", http.MethodGet, "/v3/groups/{group}", "",
				http.StatusOK, "SELECT name FROM volume_groups WHERE id = $1", "spec039-admin-group"},
			{"group update", http.MethodPut, "/v3/groups/{group}", `{"group": {"name": "spec039-renamed"}}`,
				http.StatusOK, "SELECT name FROM volume_groups WHERE id = $1", "spec039-renamed"},
			{"group delete", http.MethodDelete, "/v3/groups/{group}", "",
				http.StatusAccepted, "SELECT name FROM volume_groups WHERE id = $1", "gone"},
			{"transfer create", http.MethodPost, "/v3/os-volume-transfer", `{"transfer": {"volume_id": "{vol}"}}`,
				http.StatusAccepted, "SELECT source_project_id FROM volume_transfers WHERE volume_id = $1", quotaOtherProject},
			{"transfer show", http.MethodGet, "/v3/os-volume-transfer/{xfer}", "",
				http.StatusOK, "SELECT name FROM volume_transfers WHERE id = $1", "spec039-admin-xfer"},
			{"transfer delete", http.MethodDelete, "/v3/os-volume-transfer/{xfer}", "",
				http.StatusAccepted, "SELECT name FROM volume_transfers WHERE id = $1", "gone"},
			{"QoS spec show", http.MethodGet, "/v3/qos-specs/{qos}", "",
				http.StatusOK, "SELECT name FROM qos_specs WHERE id = $1", "spec039-admin-qos"},
			{"QoS spec update", http.MethodPut, "/v3/qos-specs/{qos}", `{"qos_specs": {"iops": "10"}}`,
				http.StatusOK, "SELECT name FROM qos_specs WHERE id = $1", "spec039-admin-qos"},
			{"QoS spec delete", http.MethodDelete, "/v3/qos-specs/{qos}", "",
				http.StatusAccepted, "SELECT name FROM qos_specs WHERE id = $1", "gone"},
		} {
			t.Run(entry+"/"+tt.name, func(t *testing.T) {
				ids := seedAnotherProjectsResources(t)
				path, body, id := tt.path, tt.body, ""
				for _, placeholder := range placeholders {
					if strings.Contains(path, placeholder) && id == "" {
						id = ids[placeholder]
					}
					path = strings.ReplaceAll(path, placeholder, ids[placeholder])
				}
				for _, placeholder := range placeholders {
					if strings.Contains(body, placeholder) && id == "" {
						id = ids[placeholder]
					}
					body = strings.ReplaceAll(body, placeholder, ids[placeholder])
				}
				w := serveReq(context.Background(), servedEngine(t, entry), tt.method, path, body, map[string]string{
					"X-Test-Project": quotaProject, "X-Test-User": seededUserID, "X-Test-Roles": "admin",
				})
				if w.Code != tt.status {
					t.Fatalf("an administrator of another project: %d %s; want %d", w.Code, w.Body.String(), tt.status)
				}
				if got := scalar(t, tt.query, id); got != tt.want {
					t.Errorf("read back %q; want %q", got, tt.want)
				}
			})
		}
	}
}

// seedAnotherProjectsResources seeds one resource of each family in quotaOtherProject, and a
// public type for retype, returning their ids by placeholder. Everything is removed at the end.
func seedAnotherProjectsResources(t *testing.T) map[string]string {
	t.Helper()
	ctx := context.Background()
	seedQuotaProject(t)
	ids := map[string]string{"{vol}": seedSizedVolume(t, quotaOtherProject, 1)}
	ids["{snap}"] = seedSnapshot(t, quotaOtherProject, ids["{vol}"], 1)
	xferVol := seedSizedVolume(t, quotaOtherProject, 1)
	for _, m := range []struct{ table, owner, id string }{
		{"volume_metadata", "volume_id", ids["{vol}"]}, {"snapshot_metadata", "snapshot_id", ids["{snap}"]},
	} {
		if _, err := testPool.Exec(ctx, "INSERT INTO "+m.table+" ("+m.owner+", meta_key, meta_value) VALUES ($1, 'k', 'v')", m.id); err != nil {
			t.Fatalf("seed %s: %v", m.table, err)
		}
	}
	for placeholder, seed := range map[string]string{
		"{backup}": `INSERT INTO volume_backups (id, project_id, volume_id, name, status, size_gb)
			VALUES ($1, '` + quotaOtherProject + `', '` + ids["{vol}"] + `', 'spec039-admin', 'available', 1)`,
		"{group}": `INSERT INTO volume_groups (id, project_id, name, status, group_type)
			VALUES ($1, '` + quotaOtherProject + `', 'spec039-admin-group', 'available', 'default')`,
		"{xfer}": `INSERT INTO volume_transfers (id, volume_id, name, source_project_id, auth_key)
			VALUES ($1, '` + xferVol + `', 'spec039-admin-xfer', '` + quotaOtherProject + `', 'spec039-key')`,
		"{qos}": `INSERT INTO qos_specs (id, name, project_id) VALUES ($1, 'spec039-admin-qos', '` + quotaOtherProject + `')`,
	} {
		ids[placeholder] = uuid.NewString()
		if _, err := testPool.Exec(ctx, seed, ids[placeholder]); err != nil {
			t.Fatalf("seed %s: %v", placeholder, err)
		}
	}
	if _, err := testPool.Exec(ctx,
		"INSERT INTO volume_types (id, name, is_public) VALUES ($1, 'spec039-admin-type', true)", uuid.NewString()); err != nil {
		t.Fatalf("seed a type: %v", err)
	}
	t.Cleanup(func() {
		for _, s := range []string{
			"DELETE FROM volume_transfers WHERE source_project_id = ANY($1)",
			"DELETE FROM volume_groups WHERE project_id = ANY($1)",
			"DELETE FROM qos_specs WHERE project_id = ANY($1)",
		} {
			_, _ = testPool.Exec(context.Background(), s, []string{quotaProject, quotaOtherProject})
		}
		_, _ = testPool.Exec(context.Background(), "DELETE FROM volume_types WHERE name = 'spec039-admin-type'")
	})
	return ids
}
