package cinder

import (
	"context"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/rs/zerolog/log"
)

// SweepInterruptedReservations finishes off the creates a stopped process on this node was
// running (FR-033, research R13). main runs it in the reservation owner's passes: at startup,
// before the listeners open, and then periodically (reservation.Owner.Sweep, RunSweeps).
//
// A volume or snapshot still in creating whose owner has stopped — its heartbeat in
// reservation_owners has gone stale — has no create left to complete it: it goes to error,
// as upstream's volume service does with the resources it was working on
// (cinder/volume/manager.py, _do_cleanup). Like upstream, the sweep leaves the backing where
// it is, and deleting the errored volume or snapshot reclaims it. A stale heartbeat cannot
// tell a stopped owner from a live one that only missed beats — a database outage, a paused
// process — and may still be building that backing; such a create fails when it finds its row
// in error, and keeps the backing for that row (abandonVolume, abandonSnapshot).
//
// A create whose owner is still heartbeating is left alone, so a second process sharing
// this node name — a rolling update's surged pod, a second stub replica, a manually started
// second daemon — never sweeps a live sibling's in-flight create. Rows reserved by another
// node, or written before reservations carried an owner (reserved_owner NULL), are left
// alone too: another node's are its own to sweep, and a NULL owner's liveness cannot be
// told, so the row is kept rather than risk failing a live create.
//
// This process's own creates are never set to error, whatever its heartbeat says: the process
// running the sweep is alive, so a missed beat — a database outage, a paused process, a clock
// step — must not fail its own in-flight creates. One that no request of it holds any more is a
// create whose own undo failed — a database outage, a row lock held past the lock wait — and the
// sweep completes that undo (removeLeftoverCreates), the correction the reservation exception's
// fourth limit requires of the process that still runs (constitution, Article II; SPEC-039
// FR-015a). A stopped process's leftovers are a successor's, as above.
func (svc *Service) SweepInterruptedReservations(ctx context.Context) {
	now := time.Now()
	staleCutoff := reservation.StaleCutoff(now)
	snapshots := svc.sweepKind(ctx, "snapshot",
		`UPDATE snapshots SET status = 'error'
		 WHERE status = 'creating' AND reserved_by = $1 AND reserved_owner IS NOT NULL AND reserved_owner <> $3
		   AND reserved_owner NOT IN (SELECT owner_id FROM reservation_owners WHERE last_heartbeat > $2)`,
		staleCutoff, svc.owner.ID)
	volumes := svc.sweepKind(ctx, "volume",
		`UPDATE volumes SET status = 'error', updated_at = $2
		 WHERE status = 'creating' AND reserved_by = $1 AND reserved_owner IS NOT NULL AND reserved_owner <> $4
		   AND reserved_owner NOT IN (SELECT owner_id FROM reservation_owners WHERE last_heartbeat > $3)`,
		now, staleCutoff, svc.owner.ID)
	if volumes+snapshots > 0 {
		log.Info().Int64("volumes", volumes).Int64("snapshots", snapshots).Str("node", svc.owner.Node).
			Msg("reservation sweep: interrupted block-storage creates set to error")
	}
	svc.removeLeftoverCreates(ctx)
}

// removeLeftoverCreates completes the undo of this process's creates that no request of it holds.
// A create holds its row from before the reservation until it returns, after its undo, so a row
// read here and not held when checked is one whose request has ended with the row still creating.
// The undo is the create's own (abandonVolume, abandonSnapshot): compare-and-set on creating — the
// id is the row's key and its reservation never changes — so a row an administrator reset meanwhile
// keeps its backing, and otherwise the row and then whatever backing is left are removed.
func (svc *Service) removeLeftoverCreates(ctx context.Context) {
	for _, l := range svc.ownLeftovers(ctx, "volume",
		`SELECT id, '' FROM volumes WHERE status = 'creating' AND reserved_by = $1 AND reserved_owner = $2`) {
		svc.abandonVolume(ctx, l.id)
	}
	for _, l := range svc.ownLeftovers(ctx, "snapshot",
		`SELECT id, volume_id FROM snapshots WHERE status = 'creating' AND reserved_by = $1 AND reserved_owner = $2`) {
		svc.abandonSnapshot(ctx, l.volumeID, l.id)
	}
}

// leftoverCreate is a row this process reserved and left creating: its id and, for a snapshot, its
// volume's.
type leftoverCreate struct{ id, volumeID string }

// ownLeftovers runs query, bound to this node and process, and returns the rows no request holds.
// A failure is logged and yields none; kind names the resource in the log lines.
func (svc *Service) ownLeftovers(ctx context.Context, kind, query string) []leftoverCreate {
	leftovers, err := svc.unheldRows(ctx, query)
	if err != nil {
		log.Error().Err(err).Msgf("reservation sweep: reading this process's leftover %s creates failed", kind)
		return nil
	}
	if len(leftovers) > 0 {
		log.Info().Int("count", len(leftovers)).Msgf("reservation sweep: completing the undo of this process's leftover %s creates", kind)
	}
	return leftovers
}

// unheldRows runs query, bound to this node and process, and returns the rows it reads that no request
// holds.
func (svc *Service) unheldRows(ctx context.Context, query string) ([]leftoverCreate, error) {
	rows, err := svc.pool.Query(ctx, query, svc.owner.Node, svc.owner.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var leftovers []leftoverCreate
	for rows.Next() {
		var l leftoverCreate
		if err := rows.Scan(&l.id, &l.volumeID); err != nil {
			return nil, err
		}
		if !svc.creates.Held(l.id) {
			leftovers = append(leftovers, l)
		}
	}
	return leftovers, rows.Err()
}

// sweepKind runs one sweep statement, bound to this node's name and args, and returns how many
// rows it set to error. A failure is logged and does not stop the sweep; kind names the
// resource in the log line.
func (svc *Service) sweepKind(ctx context.Context, kind, query string, args ...any) int64 {
	tag, err := svc.pool.Exec(ctx, query, append([]any{svc.owner.Node}, args...)...)
	if err != nil {
		log.Error().Err(err).Str("node", svc.owner.Node).Msgf("reservation sweep: sweeping interrupted %s creates failed", kind)
		return 0
	}
	return tag.RowsAffected()
}
