package cinder_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	contract "github.com/cobaltcore-dev/lightstack/test/contract"
	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/extensions/backups"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/v3/snapshots"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/v3/volumes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SPEC-039 US5 (FR-012, FR-013, R7; contracts/block-storage-api.md), against the server's selected
// release: a backup is restored at upstream's POST /v3/backups/{id}/restore, the restore key leaves
// …/action, the Lightstack-only PATCH and quota-sets paths answer the not-found envelope, a volume is
// updated at upstream's project-scoped PUT, an action body is read before anything else (FR-013a), and
// both version documents name 3.71.

// rawRequest sends method path (relative to the server root) with the client's token and returns the
// status and body.
func rawRequest(t *testing.T, client *gophercloud.ServiceClient, method, path, body string) (int, []byte) {
	t.Helper()
	root := strings.TrimSuffix(client.Endpoint, "/")
	root = root[:strings.LastIndex(root, "/v3")]
	req, err := http.NewRequest(method, root+path, bytes.NewReader([]byte(body)))
	require.NoError(t, err)
	req.Header.Set("X-Auth-Token", client.TokenID)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, out
}

// assertFault: the answer is the status with Block Storage's fault object and message.
func assertFault(t *testing.T, what string, code int, body []byte, status int, fault, message string) {
	t.Helper()
	want, err := json.Marshal(map[string]map[string]any{fault: {"code": status, "message": message}})
	require.NoError(t, err)
	assert.Equal(t, status, code, "%s: %s", what, body)
	assert.JSONEq(t, string(want), string(body), what)
}

func TestCinderReleasePaths_Contract(t *testing.T) {
	contract.SkipIfLightstackNotRunning(t)
	admin := contract.SetupBlockStorageV3Client(t)
	projectID := contract.GetProjectIDFromToken(t, admin)

	vol, err := volumes.Create(admin, volumes.CreateOpts{Size: 1, Name: "release-paths-" + uuid.NewString()[:8]}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = volumes.Delete(admin, vol.ID, volumes.DeleteOpts{}).ExtractErr() })
	snap, err := snapshots.Create(admin, snapshots.CreateOpts{VolumeID: vol.ID, Name: "release-paths"}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = snapshots.Delete(admin, snap.ID).ExtractErr() })
	backup, err := backups.Create(admin, backups.CreateOpts{VolumeID: vol.ID, Name: "release-paths"}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = backups.Delete(admin, backup.ID).ExtractErr() })

	t.Run("restore onto a volume", func(t *testing.T) {
		restore, err := backups.RestoreFromBackup(admin, backup.ID, backups.RestoreOpts{VolumeID: vol.ID}).Extract()
		require.NoError(t, err)
		assert.Equal(t, backups.Restore{BackupID: backup.ID, VolumeID: vol.ID, VolumeName: vol.Name}, *restore)
	})

	t.Run("restore into a new volume", func(t *testing.T) {
		restore, err := backups.RestoreFromBackup(admin, backup.ID, backups.RestoreOpts{}).Extract()
		require.NoError(t, err)
		t.Cleanup(func() { _ = volumes.Delete(admin, restore.VolumeID, volumes.DeleteOpts{}).ExtractErr() })
		assert.Equal(t, backup.ID, restore.BackupID)
		assert.Equal(t, "restore_backup_"+backup.ID, restore.VolumeName, "upstream's name for an unnamed restore")
		created, err := volumes.Get(admin, restore.VolumeID).Extract()
		require.NoError(t, err)
		assert.Equal(t, restore.VolumeName, created.Name)
	})

	t.Run("restore refuses an unknown key", func(t *testing.T) {
		code, body := rawRequest(t, admin, http.MethodPost, "/v3/backups/"+backup.ID+"/restore",
			`{"restore": {"volume_id": "`+vol.ID+`", "force": true}}`)
		assertFault(t, "restore with an unknown key", code, body, http.StatusBadRequest, "badRequest",
			`Invalid input for field/attribute restore. Value: {"volume_id": "`+vol.ID+`", "force": true}. Additional properties are not allowed ('force' was unexpected)`)
	})

	t.Run("the restore key on …/action", func(t *testing.T) {
		code, body := rawRequest(t, admin, http.MethodPost, "/v3/backups/"+backup.ID+"/action",
			`{"restore": {"volume_id": "`+vol.ID+`"}}`)
		assertFault(t, "restore through …/action", code, body, http.StatusBadRequest, "badRequest",
			"There is no such action: restore. Verify the request body and Content-Type header and try again.")
	})

	// FR-013a: upstream's dispatcher reads the body before any lookup or policy, after oslo's
	// sizelimit (114688 bytes) has refused an oversize Content-Length.
	t.Run("the action dispatcher", func(t *testing.T) {
		const malformed = "Malformed request body"
		const notFound = "The resource could not be found."
		oneKey := `{"os-detach": {}}`
		bodies := []struct {
			name, body     string
			status         int
			fault, message string
		}{
			{"a two-element array", `["os-detach", "os-force_detach"]`, http.StatusBadRequest, "badRequest", malformed},
			{"two keys", `{"os-detach": {}, "os-force_detach": {}}`, http.StatusBadRequest, "badRequest", malformed},
			{"no key", `{}`, http.StatusBadRequest, "badRequest", malformed},
			{"not JSON", `{"os-`, http.StatusBadRequest, "badRequest", malformed},
			{"a one-character string", `"x"`, http.StatusNotFound, "itemNotFound", notFound},
			{"null", `null`, http.StatusNotFound, "itemNotFound", notFound},
			{"an unknown key", `{"os-nonsense": {}}`, http.StatusBadRequest, "badRequest",
				"There is no such action: os-nonsense. Verify the request body and Content-Type header and try again."},
			// Sent with its Content-Length: oslo refuses it before reading the body, its %s unfilled.
			{"one byte over the limit", oneKey + strings.Repeat(" ", 114689-len(oneKey)), http.StatusRequestEntityTooLarge,
				"requestEntityTooLarge", "Request is too large. Larger than max_request_body_size (%s)."},
		}
		for _, b := range bodies {
			code, body := rawRequest(t, admin, http.MethodPost, "/v3/volumes/"+vol.ID+"/action", b.body)
			assertFault(t, "volume action, "+b.name, code, body, b.status, b.fault, b.message)
		}
	})

	t.Run("removed paths answer 404", func(t *testing.T) {
		removed := []struct{ method, path, body string }{
			{http.MethodPatch, "/volumes/" + vol.ID, `{"volume": {"name": "patched"}}`},
			{http.MethodPatch, "/snapshots/" + snap.ID, `{"snapshot": {"name": "patched"}}`},
			{http.MethodGet, "/quota-sets/" + projectID, ""},
			{http.MethodGet, "/quota-sets/" + projectID + "/defaults", ""},
			{http.MethodPut, "/quota-sets/" + projectID, `{"quota_set": {"volumes": 20}}`},
			{http.MethodDelete, "/quota-sets/" + projectID, ""},
			{http.MethodPatch, "/types/" + uuid.NewString(), `{}`}, // a method a served path does not route: no 405
		}
		for _, prefix := range []string{"/v3", "/v3/" + projectID} {
			for _, r := range removed {
				code, body := rawRequest(t, admin, r.method, prefix+r.path, r.body)
				assertFault(t, r.method+" "+prefix+r.path, code, body, http.StatusNotFound, "itemNotFound", "Resource could not be found.")
			}
		}
		got, err := volumes.Get(admin, vol.ID).Extract()
		require.NoError(t, err)
		assert.Equal(t, vol.Name, got.Name, "the refused PATCH changed nothing")
	})

	t.Run("project-scoped volume update", func(t *testing.T) {
		code, body := rawRequest(t, admin, http.MethodPut, "/v3/"+projectID+"/volumes/"+vol.ID,
			`{"volume": {"description": "updated in project scope"}}`)
		require.Equal(t, http.StatusOK, code, "PUT /v3/{project_id}/volumes/{id}: %s", body)
		got, err := volumes.Get(admin, vol.ID).Extract()
		require.NoError(t, err)
		assert.Equal(t, "updated in project scope", got.Description)
	})

	// Gazpacho's snapshot-metadata schema (FR-014). The quota usage overflow (FR-015) is not checked
	// here: it needs a project's usage near 2^31, which a contract run cannot build; the in-process
	// test covers it (internal/cinder/quota_overflow_test.go, T081).
	t.Run("snapshot metadata refuses a bad key", func(t *testing.T) {
		code, body := rawRequest(t, admin, http.MethodPost, "/v3/snapshots/"+snap.ID+"/metadata",
			`{"metadata": {"a/b": "x"}}`)
		assertFault(t, "snapshot metadata key with a slash", code, body, http.StatusBadRequest, "badRequest",
			`Invalid input for field/attribute metadata. Value: {"a/b": "x"}. 'a/b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'`)
		got, err := snapshots.Get(admin, snap.ID).Extract()
		require.NoError(t, err)
		assert.NotContains(t, got.Metadata, "a/b", "the refused key was stored")
	})

	t.Run("version documents", func(t *testing.T) {
		code, body := rawRequest(t, admin, http.MethodGet, "/", "")
		require.Less(t, code, 400, "GET /: %s", body)
		var root struct{ Versions []map[string]any }
		require.NoError(t, json.Unmarshal(body, &root))
		require.Len(t, root.Versions, 1)
		code, body = rawRequest(t, admin, http.MethodGet, "/v3", "")
		require.Equal(t, http.StatusOK, code, "GET /v3: %s", body)
		var v3 struct{ Version map[string]any }
		require.NoError(t, json.Unmarshal(body, &v3))
		for what, doc := range map[string]map[string]any{"GET /": root.Versions[0], "GET /v3": v3.Version} {
			assert.Equal(t, "v3.0", doc["id"], what)
			assert.Equal(t, "3.71", doc["version"], what)
			assert.Equal(t, "3.0", doc["min_version"], what)
			assert.Equal(t, "2023-08-31T00:00:00Z", doc["updated"], what)
		}
	})
}
