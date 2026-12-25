package cinder

import (
	"errors"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// ownerOrAdmin is the condition under which a request reaches a project's row by id: the caller's own
// project's ($2), or any project's for an administrator ($3) — upstream's project_only, which filters
// by project for a non-administrator only (cinder/db/api.py), behind admin_or_owner rules. reachArgs
// binds both after the id ($1).
var ownerOrAdmin = common.OwnerOrAdmin("project_id", "$2", "$3")

// reachArgs are a by-id lookup's arguments: the id, the caller's project, and whether the caller is an
// administrator.
func reachArgs(c *gin.Context, id string) []any {
	return []any{id, c.GetString("project_id"), common.HasRole(c, common.RoleAdmin)}
}

// isID reports whether ref is a UUID in the canonical form an id column holds, the only form that names
// a row. A ref uuid.Parse accepts in another form — urn:uuid:, braces — names nothing, as upstream's
// string id columns match only the form a row was created with: bound as sent it would fail
// PostgreSQL's uuid input (a 500), and bound canonical it would leave the handler's later statements
// binding the form it was sent in.
func isID(ref string) bool {
	parsed, err := uuid.Parse(ref)
	return err == nil && parsed.String() == ref
}

// scanReachable reads the one row query selects — its placeholders as reachArgs binds them — into
// dest. An id that is not one (isID) names nothing, and a row the query does not find answers
// notFound; a failed lookup is logged and answers 500. It reports whether dest holds the row.
func (svc *Service) scanReachable(c *gin.Context, query, id string, notFound *common.OpenStackError, dest ...any) bool {
	if !isID(id) {
		common.SendError(c, notFound)
		return false
	}
	err := svc.pool.QueryRow(c.Request.Context(), query, reachArgs(c, id)...).Scan(dest...)
	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, notFound)
		return false
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "lookup").Str("id", id).Str("query", query).Msg("failed to look up a row")
		common.SendError(c, common.NewInternalServerError("failed to look up "+notFound.Resource))
		return false
	}
	return true
}

// ownRow answers notFound unless id is a row of table the caller reaches (ownerOrAdmin): the lookup
// behind the metadata routes, the snapshot action, the group update and the backup, group and QoS spec
// deletes.
func (svc *Service) ownRow(c *gin.Context, table, id string, notFound *common.OpenStackError) bool {
	var one int
	return svc.scanReachable(c, "SELECT 1 FROM "+table+" WHERE id = $1 AND "+ownerOrAdmin, id, notFound, &one)
}

// volumeNotFound is upstream's VolumeNotFound for the volume a request named as ref (exception.py).
// A volume that is not there and one volume:get hides answer alike (volume/api.py:599-605), so ref is
// always the client's own reference, never an id the lookup resolved a name to.
func volumeNotFound(ref string) *common.OpenStackError {
	return common.NewNotFoundError("Volume " + ref)
}

// snapshotNotFound is upstream's SnapshotNotFound for the snapshot id a request named (exception.py).
func snapshotNotFound(id string) *common.OpenStackError {
	return common.NewNotFoundError("Snapshot " + id)
}

// backupNotFound is upstream's BackupNotFound for the backup id a request named (exception.py).
func backupNotFound(id string) *common.OpenStackError {
	return common.NewNotFoundError("Backup " + id)
}

// groupNotFound is upstream's GroupNotFound for the group id a request named (exception.py).
func groupNotFound(id string) *common.OpenStackError {
	return common.NewNotFoundError("Group " + id)
}

// transferNotFound is upstream's TransferNotFound for the transfer id a request named (exception.py).
func transferNotFound(id string) *common.OpenStackError {
	return common.NewNotFoundError("Transfer " + id)
}

// qosNotFound is upstream's QoSSpecsNotFound for the QoS spec id a request named (exception.py),
// worded as a sentence of its own.
func qosNotFound(id string) *common.OpenStackError {
	err := common.NewItemNotFoundError("No such QoS spec " + id + ".")
	err.Resource = "QoS spec " + id
	return err
}
