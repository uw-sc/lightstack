package glance

import (
	"context"
	"slices"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/rs/zerolog/log"
)

// SweepInterruptedWrites sets the images a stopped process on this node left mid-write — an
// upload in saving, a web-download import in importing — to killed, upstream's status for an
// image whose data upload failed, and clears their claim (SPEC-038 FR-020, research R12). main runs
// it in the reservation owner's passes: at startup, before the listeners open, and then every stale
// window (reservation.Owner.Sweep, RunSweeps).
//
// It leaves the stored data where it is: deleting the killed image reclaims it, as for any image,
// which is the reservation exception's fourth limit as written (constitution, Article II). killed is
// terminal, so a writer that had only missed its heartbeats and is still writing can never meet a
// second writer on the same image; its own finalise then matches no row, and its undo leaves the
// image killed.
//
// A claim whose owner is still heartbeating is left alone, so a second process sharing this node
// never corrects a live sibling's write; so are other nodes' claims, which are theirs to correct.
// This process's own claims are never killed, whatever its heartbeat says. One that no request of
// it holds any more is an undo whose reset failed — a database outage, a lock held past the lock
// wait — and goes back to queued, the state that undo meant (returnLeftoverClaims).
func (svc *Service) SweepInterruptedWrites(ctx context.Context) {
	killed, err := svc.queryIDs(ctx, `
		UPDATE images SET status = 'killed', reserved_by = NULL, reserved_owner = NULL, updated_at = $1
		 WHERE status IN ('saving', 'importing') AND reserved_by = $2
		   AND reserved_owner IS NOT NULL AND reserved_owner <> $3
		   AND reserved_owner NOT IN (SELECT owner_id FROM reservation_owners WHERE last_heartbeat > $4)
		 RETURNING id`,
		time.Now(), svc.owner.Node, svc.owner.ID, reservation.StaleCutoff(time.Now()))
	if err != nil {
		log.Error().Err(err).Str("node", svc.owner.Node).Msg("reservation sweep: sweeping interrupted image writes failed")
	} else if len(killed) > 0 {
		svc.evictImages(ctx, killed)
		log.Info().Strs("images", killed).Str("node", svc.owner.Node).
			Msg("reservation sweep: images a stopped process left mid-write set to killed")
	}
	svc.returnLeftoverClaims(ctx)
}

// returnLeftoverClaims returns to queued this process's claims that no request of it holds. A
// request holds its image from before the claim until it returns, after its undo, so a claim read
// here and not held when checked is one whose request has ended and whose last write is done; the
// reset is compare-and-set on the claim all the same, so an image that request finished stays as it
// is. The data is left alone: the undo already deleted it, and the next write replaces whatever a
// failed delete left, while deleting it here could race that write.
func (svc *Service) returnLeftoverClaims(ctx context.Context) {
	claims, err := svc.queryIDs(ctx,
		`SELECT id FROM images WHERE status IN ('saving', 'importing') AND reserved_by = $1 AND reserved_owner = $2`,
		svc.owner.Node, svc.owner.ID)
	if err != nil {
		log.Error().Err(err).Msg("reservation sweep: reading this process's image claims failed")
		return
	}
	if claims = slices.DeleteFunc(claims, svc.inFlight.holds); len(claims) == 0 {
		return
	}
	returned, err := svc.queryIDs(ctx,
		`UPDATE images SET status = 'queued', reserved_by = NULL, reserved_owner = NULL, updated_at = $1
		 WHERE id = ANY($2) AND status IN ('saving', 'importing') AND reserved_owner = $3
		 RETURNING id`,
		time.Now(), claims, svc.owner.ID)
	if err != nil {
		log.Error().Err(err).Strs("images", claims).Msg("reservation sweep: returning failed undos to queued failed")
		return
	}
	svc.evictImages(ctx, returned)
	log.Info().Strs("images", returned).Msg("reservation sweep: images whose undo failed returned to queued")
}

// queryIDs runs a statement that returns one id per row — a SELECT, or a write with RETURNING id —
// and collects them.
func (svc *Service) queryIDs(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := svc.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// evictImages is evictImage for each of ids.
func (svc *Service) evictImages(ctx context.Context, ids []string) {
	for _, id := range ids {
		svc.evictImage(ctx, id)
	}
}
