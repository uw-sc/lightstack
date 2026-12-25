package cinder

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/database/dbtest"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/google/uuid"
)

// These tests drive the defensive error branches — the ones that log and answer 500/503
// when a query fails — by making a table unavailable under the request (dbtest.Unavailable
// renames it away on SQLite, locks it on PostgreSQL). They assert the handler surfaces the
// failure rather than proceeding on a zero value.

// CreateSnapshot's volume lookup failing (not merely ErrNoRows) answers 500.
func TestCreateSnapshotVolumeLookupError(t *testing.T) {
	requireDB(t)
	project := cinderProject(t, nil)
	volume := seedAvailableVolume(t, project)
	r := cinderRouter(NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName)))
	release := dbtest.Unavailable(t, testPool, "volumes")
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	code, body := doReqCtx(ctx, r, http.MethodPost, "/v3/snapshots",
		fmt.Sprintf(`{"snapshot":{"volume_id":%q,"name":"s"}}`, volume), cinderAuthHdr(project, seededUserID))
	if code != http.StatusInternalServerError {
		t.Errorf("snapshot create with volumes unavailable = %d %s; want 500", code, body)
	}
}

// ManageSnapshot's volume lookup failing answers 500.
func TestManageSnapshotVolumeLookupError(t *testing.T) {
	requireDB(t)
	project := cinderProject(t, nil)
	volume := seedAvailableVolume(t, project)
	r := cinderRouter(NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName)))
	release := dbtest.Unavailable(t, testPool, "volumes")
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	code, body := doReqCtx(ctx, r, http.MethodPost, "/v3/os-snapshot-manage",
		fmt.Sprintf(`{"snapshot":{"volume_id":%q,"ref":{"source-name":"s"}}}`, volume), cinderAuthHdr(project, seededUserID))
	if code != http.StatusInternalServerError {
		t.Errorf("manage snapshot with volumes unavailable = %d %s; want 500", code, body)
	}
}

// DeleteSnapshot's lookup failing (not merely ErrNoRows) answers 500, rather than
// proceeding to delete a backing with an empty volume id.
func TestDeleteSnapshotLookupError(t *testing.T) {
	requireDB(t)
	r := cinderRouter(NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName)))
	release := dbtest.Unavailable(t, testPool, "snapshots")
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	code, body := doReqCtx(ctx, r, http.MethodDelete, "/v3/snapshots/"+uuid.NewString(), "", cinderAuthHdr(seededProjectID, seededUserID))
	if code != http.StatusInternalServerError {
		t.Errorf("delete snapshot with snapshots unavailable = %d %s; want 500", code, body)
	}
}

// The reservation sweep logs and continues when its UPDATEs cannot run; it must not panic,
// and it must leave rows untouched.
func TestSweepContinuesWhenTablesAreUnavailable(t *testing.T) {
	requireDB(t)
	ctx := context.Background()
	project := cinderProject(t, nil)
	id := uuid.NewString()
	if _, err := testPool.Exec(ctx,
		`INSERT INTO volumes (id, name, project_id, user_id, size_gb, status, reserved_by)
		 VALUES ($1, 'spec028-sweepfail', $2, $3, 1, 'creating', $4)`, id, project, seededUserID, testNodeName); err != nil {
		t.Fatalf("seed: %v", err)
	}
	svc, _ := backingRouter(t, &fakeBacking{}, testNodeName)

	// Lock parent before child, matching the cascade order (snapshots.volume_id cascades
	// from volumes): every package shares one Postgres test database, so a concurrent
	// delete cascading through these foreign keys from another package always reaches
	// volumes before snapshots. Taking the locks the same way keeps our two locks and that
	// cascade from forming a cross-package cycle Postgres cannot see. Release in reverse.
	releaseVol := dbtest.Unavailable(t, testPool, "volumes")
	releaseSnap := dbtest.Unavailable(t, testPool, "snapshots")
	sweepCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	svc.SweepInterruptedReservations(sweepCtx) // must not panic despite both queries failing
	cancel()
	releaseSnap()
	releaseVol()

	if status, _, _, _, _ := reservedVolume(t, id); status != "creating" {
		t.Errorf("volume status = %q after a failed sweep; want it untouched at creating", status)
	}
}

// The by-id lookups of the metadata routes, snapshot actions and backup delete (ownRow) answer 500 when
// the lookup fails, never the 404 of a resource that is not there; a non-UUID id is still 404.
func TestOwnRowLookupError(t *testing.T) {
	requireDB(t)
	r := cinderRouter(NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName)))
	for _, tt := range []struct{ table, method, path string }{
		{"volumes", http.MethodGet, "/v3/volumes/" + uuid.NewString() + "/metadata"},
		{"snapshots", http.MethodGet, "/v3/snapshots/" + uuid.NewString() + "/metadata"},
		{"volume_backups", http.MethodDelete, "/v3/backups/" + uuid.NewString()},
	} {
		func() {
			release := dbtest.Unavailable(t, testPool, tt.table)
			defer release()
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			if code, body := doReqCtx(ctx, r, tt.method, tt.path, "", cinderAuthHdr(seededProjectID, seededUserID)); code != http.StatusInternalServerError {
				t.Errorf("%s %s with %s unavailable = %d %s; want 500", tt.method, tt.path, tt.table, code, body)
			}
		}()
	}
	if code, body := doReq(r, http.MethodGet, "/v3/snapshots/not-a-uuid/metadata", "", cinderAuthHdr(seededProjectID, seededUserID)); code != http.StatusNotFound {
		t.Errorf("snapshot metadata of a non-UUID id = %d %s; want 404", code, body)
	}
}

// DeleteGroup's and DeleteVolumeTransfer's lookups failing (not merely finding nothing) answer 500,
// not the 404 of a group or transfer that is not there.
func TestDeleteGroupAndTransferLookupErrors(t *testing.T) {
	requireDB(t)
	r := cinderRouter(NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName)))
	for _, tt := range []struct{ table, path string }{
		{"volume_groups", "/v3/groups/" + uuid.NewString()},
		{"volume_transfers", "/v3/os-volume-transfer/" + uuid.NewString()},
	} {
		func() {
			release := dbtest.Unavailable(t, testPool, tt.table)
			defer release()
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			code, body := doReqCtx(ctx, r, http.MethodDelete, tt.path, "", cinderAuthHdr(seededProjectID, seededUserID))
			if code != http.StatusInternalServerError {
				t.Errorf("DELETE %s with %s unavailable = %d %s; want 500", tt.path, tt.table, code, body)
			}
		}()
	}
}

// A transfer or group named by something that is not a UUID is one that does not exist: 404, on
// PostgreSQL too, where the uuid-typed lookup would otherwise fail with 22P02 (SQLite's TEXT ids show
// no RED for it).
func TestMalformedTransferAndGroupIDs(t *testing.T) {
	requireDB(t)
	r := cinderRouter(NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName)))
	for _, tt := range []struct{ method, path, body, message string }{
		{http.MethodGet, "/v3/os-volume-transfer/not-a-uuid", "", "Transfer not-a-uuid could not be found."},
		{http.MethodDelete, "/v3/os-volume-transfer/not-a-uuid", "", "Transfer not-a-uuid could not be found."},
		{http.MethodGet, "/v3/groups/not-a-uuid", "", "Group not-a-uuid could not be found."},
		{http.MethodPut, "/v3/groups/not-a-uuid", `{"group": {"name": "n"}}`, "Group not-a-uuid could not be found."},
		{http.MethodDelete, "/v3/groups/not-a-uuid", "", "Group not-a-uuid could not be found."},
		{http.MethodPut, "/v3/snapshots/not-a-uuid", `{"snapshot": {"name": "n"}}`, "Snapshot not-a-uuid could not be found."},
		{http.MethodGet, "/v3/qos-specs/not-a-uuid", "", "No such QoS spec not-a-uuid."},
	} {
		code, body := doReq(r, tt.method, tt.path, tt.body, cinderAuthHdr(seededProjectID, seededUserID))
		assertCinderFault(t, tt.method+" "+tt.path, code, body, http.StatusNotFound, "itemNotFound", tt.message)
	}
}
