package cinder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/cobaltcore-dev/lightstack/internal/database/dbtest"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/cobaltcore-dev/lightstack/pkg/paths"
	"github.com/cobaltcore-dev/lightstack/pkg/storage"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// At start, the creates a stopped owner on this node was running go to error (FR-033,
// research R13). Their backing is left in place, as upstream's cleanup leaves it: deleting
// the errored volume or snapshot reclaims it. A live owner's create — a second process
// sharing the node name — is left alone, as are another node's rows, a
// pre-reservation-owner (NULL) row, and anything no longer creating. The stopped owner is
// then forgotten.
func TestSweepInterruptedReservations(t *testing.T) {
	requireDB(t)
	project := cinderProject(t, nil)
	ctx := context.Background()
	node := "sweep-" + uuid.NewString()[:8]

	// Two owners on this node — one stopped (heartbeat long stale), one still heartbeating —
	// and a live owner on another node, whose rows are that node's to sweep.
	stopped, alive := uuid.NewString(), uuid.NewString()
	registerOwner(t, stopped, node, time.Now().Add(-time.Hour))
	registerOwner(t, alive, node, time.Now())
	otherOwner := uuid.NewString()
	registerOwner(t, otherOwner, node+"-other", time.Now())

	seed := func(status, reservedBy string, reservedOwner any) string {
		id := uuid.NewString()
		if _, err := testPool.Exec(ctx,
			`INSERT INTO volumes (id, name, project_id, user_id, size_gb, status, reserved_by, reserved_owner)
			 VALUES ($1, 'spec028-sweep', $2, $3, 1, $4, $5, $6)`,
			id, project, seededUserID, status, reservedBy, reservedOwner); err != nil {
			t.Fatalf("seed a volume: %v", err)
		}
		return id
	}
	own := seed("creating", node, stopped) // set to error
	live := seed("creating", node, alive)  // left alone: its owner is heartbeating
	otherNode := seed("creating", node+"-other", otherOwner)
	legacy := seed("creating", node, nil) // pre-migration: NULL owner, left alone
	ownDone := seed("available", node, stopped)
	snapshot := uuid.NewString()
	if _, err := testPool.Exec(ctx,
		`INSERT INTO snapshots (id, name, volume_id, project_id, size_gb, status, reserved_by, reserved_owner)
		 VALUES ($1, 'spec028-sweep', $2, $3, 1, 'creating', $4, $5)`, snapshot, ownDone, project, node, stopped); err != nil {
		t.Fatalf("seed a snapshot: %v", err)
	}

	fake := &fakeBacking{}
	svc, _ := backingRouter(t, fake, node)
	svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)

	for id, want := range map[string]string{
		own: "error", live: "creating",
		otherNode: "creating", legacy: "creating", ownDone: "available",
	} {
		if status, _, _, _, _ := reservedVolume(t, id); status != want {
			t.Errorf("volume %s is %q after the sweep; want %q", id, status, want)
		}
	}
	var snapStatus string
	if err := testPool.QueryRow(ctx, `SELECT status FROM snapshots WHERE id = $1`, snapshot).Scan(&snapStatus); err != nil || snapStatus != "error" {
		t.Errorf("snapshot is %q (%v) after the sweep; want error", snapStatus, err)
	}
	if deleted, deletedSnapshots := fake.calls(&fake.deleted), fake.calls(&fake.deletedSnapshots); len(deleted)+len(deletedSnapshots) > 0 {
		t.Errorf("the sweep deleted backings %v and snapshot backings %v; want none — deleting the errored resource reclaims it",
			deleted, deletedSnapshots)
	}
	// The stopped owner is forgotten; the live one and the other node's are kept.
	if ownerExists(t, stopped) {
		t.Errorf("the stopped owner %s was not pruned", stopped)
	}
	if !ownerExists(t, alive) || !ownerExists(t, otherOwner) {
		t.Errorf("a live or other-node owner was pruned")
	}
}

// TestSweepReclaimsAnOwnerThatGoesStaleBetweenPasses covers a restart within the stale
// window: the first pass leaves a crashed owner's create alone because its heartbeat has not
// yet expired, and a later pass sets it to error once it does. This is why the sweep re-runs
// (reservation.Owner.RunSweeps), not only at startup.
func TestSweepReclaimsAnOwnerThatGoesStaleBetweenPasses(t *testing.T) {
	requireDB(t)
	project := cinderProject(t, nil)
	ctx := context.Background()
	node := "stale-" + uuid.NewString()[:8]
	owner := uuid.NewString()
	registerOwner(t, owner, node, time.Now()) // fresh: looks alive

	vol := uuid.NewString()
	if _, err := testPool.Exec(ctx,
		`INSERT INTO volumes (id, name, project_id, user_id, size_gb, status, reserved_by, reserved_owner)
		 VALUES ($1, 'spec028-stale', $2, $3, 1, 'creating', $4, $5)`, vol, project, seededUserID, node, owner); err != nil {
		t.Fatalf("seed: %v", err)
	}
	fake := &fakeBacking{}
	svc, _ := backingRouter(t, fake, node)

	// First pass: the owner's heartbeat is fresh, so the create is left alone.
	svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)
	if status, _, _, _, _ := reservedVolume(t, vol); status != "creating" {
		t.Fatalf("volume is %q after the first pass; want it left creating (owner still live)", status)
	}
	if slices.Contains(fake.calls(&fake.deleted), vol) {
		t.Fatalf("the live owner's backing was reclaimed on the first pass")
	}

	// The owner's heartbeat expires — it crashed and sends no more.
	if _, err := testPool.Exec(ctx,
		`UPDATE reservation_owners SET last_heartbeat = $1 WHERE owner_id = $2`,
		time.Now().Add(-2*reservation.StaleAfter), owner); err != nil {
		t.Fatalf("expire the heartbeat: %v", err)
	}

	// A later pass sets it to error, and leaves its backing for the delete of the errored volume.
	svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)
	if status, _, _, _, _ := reservedVolume(t, vol); status != "error" {
		t.Errorf("volume is %q after the owner went stale; want error", status)
	}
	if slices.Contains(fake.calls(&fake.deleted), vol) {
		t.Errorf("the later pass deleted the stale owner's backing; want it left for the delete of the errored volume")
	}
}

// TestSweepLeavesALiveOwnersCreateAlone covers two processes overlapping on one node: while
// one process is creating a volume, a second process on the same node starts and sweeps.
// The create is live — its owner is heartbeating — so the sweep must leave it creating,
// and the create still succeeds.
func TestSweepLeavesALiveOwnersCreateAlone(t *testing.T) {
	requireDB(t)
	project := cinderProject(t, nil)
	node := "overlap-" + uuid.NewString()[:8]

	fake := &fakeBacking{}
	first, r := backingRouter(t, fake, node)
	if err := first.owner.Register(context.Background()); err != nil {
		t.Fatalf("register the first owner: %v", err)
	}
	t.Cleanup(func() { deleteOwner(first.owner.ID) })

	// A second process sharing the node, mid-startup: its sweep runs while the first's
	// create is under way (the row is creating, reserved by the first's live owner).
	secondFake := &fakeBacking{}
	second, _ := backingRouter(t, secondFake, node)
	var sweptStatus, createdID string
	fake.during = func(id string) {
		createdID = id
		second.owner.Sweep(context.Background(), second.SweepInterruptedReservations)
		sweptStatus, _, _, _, _ = reservedVolume(t, id)
	}

	code, body := doReq(r, http.MethodPost, "/v3/volumes", volumeCreateBody("spec028-overlap", ""), cinderAuthHdr(project, seededUserID))
	if code != http.StatusAccepted {
		t.Fatalf("create = %d %s; want 202", code, body)
	}
	if sweptStatus != "creating" {
		t.Errorf("while the create was live the second process's sweep moved it to %q; want it left creating", sweptStatus)
	}
	if slices.Contains(secondFake.calls(&secondFake.deleted), createdID) {
		t.Errorf("the second process's sweep reclaimed the first's live backing %s", createdID)
	}
	if status, _, _, _, _ := reservedVolume(t, createdID); status != "available" {
		t.Errorf("the create finished %q; want available (the sweep must not have disturbed it)", status)
	}
}

// TestSweepKeepsALapsedSiblingsBacking covers a live process whose heartbeat lapses while it
// creates a volume: a second process on the same node cannot tell it from a stopped one, so
// its sweep sets the create to error — but, as upstream's cleanup does, it leaves the backing
// alone. The create fails and keeps its backing for the errored row, and deleting that volume
// reclaims it.
func TestSweepKeepsALapsedSiblingsBacking(t *testing.T) {
	requireDB(t)
	ctx := context.Background()
	project := cinderProject(t, nil)
	node := "lapsed-" + uuid.NewString()[:8]
	fake := &fakeBacking{}
	first, r := backingRouter(t, fake, node)
	secondFake := &fakeBacking{}
	second, _ := backingRouter(t, secondFake, node)
	for _, svc := range []*Service{first, second} {
		if err := svc.owner.Register(ctx); err != nil {
			t.Fatalf("register an owner: %v", err)
		}
		t.Cleanup(func() { deleteOwner(svc.owner.ID) })
	}

	var created, sweptStatus string
	fake.during = func(id string) {
		created = id
		if _, err := testPool.Exec(ctx,
			`UPDATE reservation_owners SET last_heartbeat = $1 WHERE owner_id = $2`,
			time.Now().Add(-2*reservation.StaleAfter), first.owner.ID); err != nil {
			t.Errorf("expire the heartbeat: %v", err)
		}
		second.owner.Sweep(ctx, second.SweepInterruptedReservations)
		sweptStatus, _, _, _, _ = reservedVolume(t, id)
	}
	hdr := cinderAuthHdr(project, seededUserID)
	code, body := doReq(r, http.MethodPost, "/v3/volumes", volumeCreateBody("spec028-lapsed", ""), hdr)
	if code < 500 {
		t.Errorf("create = %d %s; want a failure (its row went to error while it was built)", code, body)
	}
	if sweptStatus != "error" {
		t.Errorf("the second process's sweep left the lapsed create %q; want error", sweptStatus)
	}
	if slices.Contains(secondFake.calls(&secondFake.deleted), created) || slices.Contains(fake.calls(&fake.deleted), created) {
		t.Fatalf("the backing of the lapsed create %s was deleted; want it kept for the errored row", created)
	}
	if !slices.Contains(fake.calls(&fake.created), created) {
		t.Errorf("the backing of the lapsed create %s was not built", created)
	}

	// Deleting the errored volume reclaims the backing.
	if code, body := doReq(r, http.MethodDelete, "/v3/volumes/"+created, "", hdr); code/100 != 2 {
		t.Fatalf("delete the errored volume = %d %s; want success", code, body)
	}
	if !slices.Contains(fake.calls(&fake.deleted), created) {
		t.Errorf("deleting the errored volume did not reclaim its backing")
	}
}

// TestSweepNeverReclaimsItsOwnCreates covers a missed heartbeat: while this process creates a
// volume or a snapshot, its own heartbeat lapses past the stale window — a database outage, a
// paused process, a clock step — and its own periodic sweep runs. The process running the
// sweep is alive, so its create is left creating and finishes with its backing, and its
// registration survives the prune.
func TestSweepNeverReclaimsItsOwnCreates(t *testing.T) {
	requireDB(t)
	for _, tc := range []struct {
		kind, table, path string
		body              func(t *testing.T, project string) string
	}{
		{"volume", "volumes", "/v3/volumes", func(_ *testing.T, _ string) string {
			return volumeCreateBody("spec028-self", "")
		}},
		{"snapshot", "snapshots", "/v3/snapshots", func(t *testing.T, project string) string {
			return fmt.Sprintf(`{"snapshot":{"volume_id":%q,"name":"spec028-self"}}`, seedAvailableVolume(t, project))
		}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			ctx := context.Background()
			project := cinderProject(t, nil)
			fake := &fakeBacking{}
			svc, r := backingRouter(t, fake, "self-"+uuid.NewString()[:8])
			if err := svc.owner.Register(ctx); err != nil {
				t.Fatalf("register the owner: %v", err)
			}
			t.Cleanup(func() { deleteOwner(svc.owner.ID) })

			var created, sweptStatus string
			fake.during = func(id string) {
				created = id
				if _, err := testPool.Exec(ctx,
					`UPDATE reservation_owners SET last_heartbeat = $1 WHERE owner_id = $2`,
					time.Now().Add(-2*reservation.StaleAfter), svc.owner.ID); err != nil {
					t.Errorf("expire the heartbeat: %v", err)
				}
				svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)
				if err := testPool.QueryRow(ctx, `SELECT status FROM `+tc.table+` WHERE id = $1`, id).Scan(&sweptStatus); err != nil {
					t.Errorf("read the %s after the sweep: %v", tc.kind, err)
				}
			}

			code, body := doReq(r, http.MethodPost, tc.path, tc.body(t, project), cinderAuthHdr(project, seededUserID))
			if code != http.StatusAccepted {
				t.Errorf("%s create = %d %s; want 202", tc.kind, code, body)
			}
			if sweptStatus != "creating" {
				t.Errorf("this process's own sweep moved its live %s to %q; want it left creating", tc.kind, sweptStatus)
			}
			if slices.Contains(fake.calls(&fake.deleted), created) || slices.Contains(fake.calls(&fake.deletedSnapshots), created) {
				t.Errorf("this process's own sweep reclaimed the backing of its live %s %s", tc.kind, created)
			}
			var final string
			if err := testPool.QueryRow(ctx, `SELECT status FROM `+tc.table+` WHERE id = $1`, created).Scan(&final); err != nil || final != "available" {
				t.Errorf("the %s finished %q (%v); want available", tc.kind, final, err)
			}
			if !ownerExists(t, svc.owner.ID) {
				t.Errorf("this process's own sweep pruned its registration")
			}
		})
	}
}

// TestHeartbeatRestoresADeletedRegistration covers recovery from a missed heartbeat: this
// process's heartbeat lapses, a second process on the same node takes it for stopped and
// deletes its registration, and this process's next beat registers it again — so a create it
// starts afterwards is protected from the second process's sweep once more.
func TestHeartbeatRestoresADeletedRegistration(t *testing.T) {
	requireDB(t)
	ctx := context.Background()
	project := cinderProject(t, nil)
	node := "rereg-" + uuid.NewString()[:8]
	fake := &fakeBacking{}
	first, r := backingRouter(t, fake, node)
	second, _ := backingRouter(t, &fakeBacking{}, node)
	for _, svc := range []*Service{first, second} {
		if err := svc.owner.Register(ctx); err != nil {
			t.Fatalf("register an owner: %v", err)
		}
		t.Cleanup(func() { deleteOwner(svc.owner.ID) })
	}

	// The first process's heartbeat lapses, and the second's sweep deletes its registration.
	if _, err := testPool.Exec(ctx,
		`UPDATE reservation_owners SET last_heartbeat = $1 WHERE owner_id = $2`,
		time.Now().Add(-2*reservation.StaleAfter), first.owner.ID); err != nil {
		t.Fatalf("expire the heartbeat: %v", err)
	}
	second.owner.Sweep(ctx, second.SweepInterruptedReservations)
	if ownerExists(t, first.owner.ID) {
		t.Fatalf("the second process's sweep kept the stale registration; this test needs it deleted")
	}

	// The first process's next beat registers it again.
	first.owner.Beat(ctx)
	if !ownerExists(t, first.owner.ID) {
		t.Fatalf("the heartbeat did not restore the deleted registration")
	}

	// A create the first process starts afterwards is protected again: the second process's
	// sweep, running while it is under way, leaves it alone.
	var created, sweptStatus string
	fake.during = func(id string) {
		created = id
		second.owner.Sweep(ctx, second.SweepInterruptedReservations)
		sweptStatus, _, _, _, _ = reservedVolume(t, id)
	}
	code, body := doReq(r, http.MethodPost, "/v3/volumes", volumeCreateBody("spec028-rereg", ""), cinderAuthHdr(project, seededUserID))
	if code != http.StatusAccepted {
		t.Errorf("create after the re-registration = %d %s; want 202", code, body)
	}
	if sweptStatus != "creating" {
		t.Errorf("the second process's sweep moved the create to %q; want it left creating", sweptStatus)
	}
	if status, _, _, _, _ := reservedVolume(t, created); status != "available" {
		t.Errorf("the create finished %q; want available", status)
	}
}

// SPEC-039 US6, FR-015a, R16 (constitution Article II, the reservation exception's fourth limit): a
// create whose own undo failed leaves its row creating under this process's reservation. This
// process's next sweep completes the removal — the row, compare-and-set on creating and this
// process's reservation, then the backing — and never touches a row a request still holds, nor one
// that left creating meanwhile.

// leftoverKind is a resource whose create reserves a row: volumes, or snapshots of a volume.
type leftoverKind struct {
	table string // also the quota resource that counts it
	// abandon is the create's undo; deleted the fake backing's record of what was removed.
	abandon func(svc *Service, ctx context.Context, volumeID, id string)
	deleted func(f *fakeBacking) []string
}

var leftoverKinds = []leftoverKind{
	{"volumes",
		func(svc *Service, ctx context.Context, _, id string) { svc.abandonVolume(ctx, id) },
		func(f *fakeBacking) []string { return f.calls(&f.deleted) }},
	{"snapshots",
		func(svc *Service, ctx context.Context, volumeID, id string) { svc.abandonSnapshot(ctx, volumeID, id) },
		func(f *fakeBacking) []string { return f.calls(&f.deletedSnapshots) }},
}

// reservedRow seeds a 1 GiB row of kind in status, reserved by svc's own process as its create
// reserves one; a snapshot is of volumeID.
func reservedRow(t *testing.T, svc *Service, kind leftoverKind, project, volumeID, status string) string {
	t.Helper()
	id := uuid.NewString()
	query := `INSERT INTO volumes (id, name, project_id, user_id, size_gb, status, reserved_by, reserved_owner)
		 VALUES ($1, 'spec039-leftover', $2, $3, 1, $4, $5, $6)`
	args := []any{id, project, seededUserID, status, svc.owner.Node, svc.owner.ID}
	if kind.table == "snapshots" {
		query = `INSERT INTO snapshots (id, name, project_id, volume_id, size_gb, status, reserved_by, reserved_owner)
		 VALUES ($1, 'spec039-leftover', $2, $3, 1, $4, $5, $6)`
		args[2] = volumeID
	}
	if _, err := testPool.Exec(context.Background(), query, args...); err != nil {
		t.Fatalf("seed a %s row: %v", kind.table, err)
	}
	return id
}

// rowStatus is a row's status, or "" when it is gone.
func rowStatus(t *testing.T, table, id string) string {
	t.Helper()
	var status string
	err := testPool.QueryRow(context.Background(), "SELECT status FROM "+table+" WHERE id = $1", id).Scan(&status)
	if errors.Is(err, database.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatalf("read %s %s: %v", table, id, err)
	}
	return status
}

// lockWaitPool is a handle on the test database whose statements give up on a row lock another
// transaction holds: on SQLite the test pool itself, after the busy timeout (database.LockWait); on
// PostgreSQL a pool of its own with a short lock_timeout, standing in for a lock held past any wait.
func lockWaitPool(t *testing.T) database.DB {
	t.Helper()
	if testPool.Backend() != database.Postgres {
		return testPool
	}
	u, err := url.Parse(dbtest.URL())
	if err != nil {
		t.Fatalf("parse the test database URL: %v", err)
	}
	q := u.Query()
	q.Set("lock_timeout", "200")
	u.RawQuery = q.Encode()
	db, err := database.Open(context.Background(), u.String(), database.Options{})
	if err != nil {
		t.Fatalf("open the test database with a lock_timeout: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

// holdRowLock takes the write lock on a row of table — on SQLite the whole database's — in an open
// transaction on the test pool, and returns its release.
func holdRowLock(t *testing.T, table, id string) (release func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := testPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	var status string
	if err := tx.QueryRow(ctx, "SELECT status FROM "+table+" WHERE id = $1 FOR UPDATE", id).Scan(&status); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("lock %s %s: %v", table, id, err)
	}
	return func() { _ = tx.Rollback(context.Background()) }
}

// count is how often id appears in ids.
func count(ids []string, id string) int {
	n := 0
	for _, x := range ids {
		if x == id {
			n++
		}
	}
	return n
}

// An undo that cannot remove its row — another transaction holds the row's lock past the wait —
// leaves it creating. This process's next sweep removes it and its backing, and the project's usage
// no longer counts it; a row an administrator reset to error, and a finalised one, are left with
// their backing.
func TestSweepCompletesAFailedUndo(t *testing.T) {
	requireDB(t)
	for _, kind := range leftoverKinds {
		t.Run(kind.table, func(t *testing.T) {
			ctx := context.Background()
			project := cinderProject(t, nil)
			fake := &fakeBacking{}
			svc, _ := backingRouter(t, fake, "undo-"+uuid.NewString()[:8])
			svc.pool = lockWaitPool(t)
			volumeID := ""
			if kind.table == "snapshots" {
				volumeID = seedAvailableVolume(t, project)
			}
			leftover := reservedRow(t, svc, kind, project, volumeID, "creating")
			reset := reservedRow(t, svc, kind, project, volumeID, "error") // an administrator's os-reset_status
			finalised := reservedRow(t, svc, kind, project, volumeID, "available")

			release := holdRowLock(t, kind.table, leftover)
			kind.abandon(svc, ctx, volumeID, leftover)
			release()
			if status := rowStatus(t, kind.table, leftover); status != "creating" {
				t.Fatalf("after an undo that could not remove its row, the row is %q; want creating (the case under test)", status)
			}
			before, err := cinderQuotaUsage(ctx, testPool, project)
			if err != nil {
				t.Fatal(err)
			}
			removed := count(kind.deleted(fake), leftover)

			svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)

			if status := rowStatus(t, kind.table, leftover); status != "" {
				t.Errorf("the leftover row is %q after this process's sweep; want it removed", status)
			}
			if n := count(kind.deleted(fake), leftover); n != removed+1 {
				t.Errorf("the sweep removed the leftover's backing %d times; want once", n-removed)
			}
			after, err := cinderQuotaUsage(ctx, testPool, project)
			if err != nil {
				t.Fatal(err)
			}
			for _, resource := range []string{kind.table, "gigabytes"} {
				if after[resource] != before[resource]-1 {
					t.Errorf("%s usage is %d after the sweep; want %d, the leftover no longer counted", resource, after[resource], before[resource]-1)
				}
			}
			for id, want := range map[string]string{reset: "error", finalised: "available"} {
				if status := rowStatus(t, kind.table, id); status != want {
					t.Errorf("the %s row is %q after the sweep; want it left %s", want, status, want)
				}
				if slices.Contains(kind.deleted(fake), id) {
					t.Errorf("the sweep removed the backing of the %s row; want it kept", want)
				}
			}
		})
	}
}

// A row a request of this process holds is never swept, whatever its status says; once the hold is
// released, the next sweep removes it.
func TestSweepLeavesAHeldCreate(t *testing.T) {
	requireDB(t)
	for _, kind := range leftoverKinds {
		t.Run(kind.table, func(t *testing.T) {
			ctx := context.Background()
			project := cinderProject(t, nil)
			fake := &fakeBacking{}
			svc, _ := backingRouter(t, fake, "held-"+uuid.NewString()[:8])
			volumeID := ""
			if kind.table == "snapshots" {
				volumeID = seedAvailableVolume(t, project)
			}
			held := reservedRow(t, svc, kind, project, volumeID, "creating")

			release := svc.creates.Hold(held)
			svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)
			if status := rowStatus(t, kind.table, held); status != "creating" {
				t.Errorf("the held row is %q after the sweep; want it left creating", status)
			}
			if slices.Contains(kind.deleted(fake), held) {
				t.Errorf("the sweep removed the backing of a held row")
			}

			release()
			svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)
			if status := rowStatus(t, kind.table, held); status != "" {
				t.Errorf("the row is %q after its hold was released and the sweep ran; want it removed", status)
			}
		})
	}
}

// The constitution's stub-and-real gate: with the real local backing, the sweep removes a leftover
// volume's row and its file.
func TestSweepRemovesALeftoverLocalVolume(t *testing.T) {
	requireDB(t)
	base := paths.Base()
	paths.SetBase(t.TempDir())
	t.Cleanup(func() { paths.SetBase(base) })
	project := cinderProject(t, nil)
	svc, _ := backingRouter(t, &fakeBacking{}, "local-"+uuid.NewString()[:8])
	svc.cephClient = storage.NewCephClient("local", "", "")
	leftover := reservedRow(t, svc, leftoverKinds[0], project, "", "creating")
	file := storage.LocalVolumePath(leftover)
	if err := os.WriteFile(file, []byte("a leftover backing"), 0o600); err != nil {
		t.Fatalf("write the leftover's backing under %s: %v", storage.LocalVolumeDir(), err)
	}

	svc.owner.Sweep(context.Background(), svc.SweepInterruptedReservations)

	if status := rowStatus(t, "volumes", leftover); status != "" {
		t.Errorf("the leftover volume is %q after the sweep; want it removed", status)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("the leftover's file %s survives the sweep (%v); want it removed", file, err)
	}
}

// createdThroughAPI creates a row of kind through the API as project's administrator — a snapshot of
// volumeID — and returns its id.
func createdThroughAPI(t *testing.T, r *gin.Engine, kind leftoverKind, project, volumeID string) string {
	t.Helper()
	member, body := "volume", volumeCreateBody("spec039-finished", "")
	if kind.table == "snapshots" {
		member, body = "snapshot", fmt.Sprintf(`{"snapshot":{"volume_id":%q}}`, volumeID)
	}
	code, resp := doReq(r, http.MethodPost, "/v3/"+kind.table, body, cinderAuthHdr(project, seededUserID))
	if code != http.StatusAccepted {
		t.Fatalf("create a %s = %d %s; want 202", member, code, resp)
	}
	var out map[string]struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(resp), &out); err != nil || out[member].ID == "" {
		t.Fatalf("no %s id in %s (%v)", member, resp, err)
	}
	return out[member].ID
}

// reservationOf is a row's reserved_by and reserved_owner.
func reservationOf(t *testing.T, table, id string) (by, owner *string) {
	t.Helper()
	if err := testPool.QueryRow(context.Background(),
		"SELECT reserved_by, reserved_owner FROM "+table+" WHERE id = $1", id).Scan(&by, &owner); err != nil {
		t.Fatalf("read the reservation of %s %s: %v", table, id, err)
	}
	return by, owner
}

// Review SRC-1: a create that finished releases its reservation, as the image upload's finalise does.
// The row is no create's any more, so no sweep — of this process or a successor — may take it for one.
func TestFinishedCreateReleasesItsReservation(t *testing.T) {
	requireDB(t)
	for _, kind := range leftoverKinds {
		t.Run(kind.table, func(t *testing.T) {
			project := cinderProject(t, nil)
			_, r := backingRouter(t, &fakeBacking{}, "done-"+uuid.NewString()[:8])
			volumeID := ""
			if kind.table == "snapshots" {
				volumeID = seedAvailableVolume(t, project)
			}
			id := createdThroughAPI(t, r, kind, project, volumeID)
			if by, owner := reservationOf(t, kind.table, id); by != nil || owner != nil {
				t.Errorf("the finished create still holds its reservation (reserved_by %v, reserved_owner %v); want both NULL",
					deref(by), deref(owner))
			}
		})
	}
}

// Review SRC-1: an administrator's os-reset_status disarms the cleanup of the row it resets, as
// upstream's _reset_status destroys the row's cleanup worker (api/contrib/admin_actions.py). A row reset
// to creating — a finished one, or a leftover whose undo failed — is kept by this process's next sweep,
// with its backing.
func TestSweepLeavesARowResetToCreating(t *testing.T) {
	requireDB(t)
	for _, kind := range leftoverKinds {
		t.Run(kind.table, func(t *testing.T) {
			ctx := context.Background()
			project := cinderProject(t, nil)
			fake := &fakeBacking{}
			svc, r := backingRouter(t, fake, "reset-"+uuid.NewString()[:8])
			volumeID := ""
			if kind.table == "snapshots" {
				volumeID = seedAvailableVolume(t, project)
			}
			rows := map[string]string{
				"finished": createdThroughAPI(t, r, kind, project, volumeID),
				"leftover": reservedRow(t, svc, kind, project, volumeID, "creating"),
			}
			for what, id := range rows {
				code, body := doReq(r, http.MethodPost, "/v3/"+kind.table+"/"+id+"/action",
					`{"os-reset_status":{"status":"creating"}}`, cinderAuthHdr(project, seededUserID))
				if code != http.StatusAccepted {
					t.Fatalf("reset the %s row to creating = %d %s; want 202", what, code, body)
				}
				if by, owner := reservationOf(t, kind.table, id); by != nil || owner != nil {
					t.Errorf("the reset %s row still holds a reservation (reserved_by %v, reserved_owner %v); want both NULL",
						what, deref(by), deref(owner))
				}
			}

			svc.owner.Sweep(ctx, svc.SweepInterruptedReservations)

			for what, id := range rows {
				if status := rowStatus(t, kind.table, id); status != "creating" {
					t.Errorf("the %s row reset to creating is %q after the sweep; want it kept creating", what, status)
				}
				if slices.Contains(kind.deleted(fake), id) {
					t.Errorf("the sweep removed the backing of the %s row reset to creating; want it kept", what)
				}
			}
		})
	}
}

// deref is *s, or "<nil>".
func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}
