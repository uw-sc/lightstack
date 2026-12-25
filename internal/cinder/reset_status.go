package cinder

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// volumeStatuses is upstream's VolumeStatus.ALL, in its order (cinder/objects/fields.py).
var volumeStatuses = []string{
	"creating", "available", "deleting", "error", "error_deleting", "error_managing", "managing",
	"attaching", "in-use", "detaching", "maintenance", "restoring-backup", "error_restoring", "reserved",
	"awaiting-transfer", "backing-up", "error_backing-up", "error_extending", "downloading", "uploading",
	"retyping", "extending",
}

// snapshotStatuses is upstream's SnapshotStatus.ALL, in its order (cinder/objects/fields.py).
var snapshotStatuses = []string{
	"error", "available", "creating", "deleting", "deleted", "updating", "error_deleting", "unmanaging",
	"backing-up", "restoring",
}

// volumeAttachStatuses are the attach statuses upstream's reset schema accepts, in its order
// (api/validation/validators.py _validate_volume_attach_status).
var volumeAttachStatuses = []string{"attached", "detached"}

// volumeMigrationStatuses is upstream's VolumeMigrationStatus.ALL, in its order (cinder/objects/fields.py).
var volumeMigrationStatuses = []string{"migrating", "error", "success", "completing", "none", "starting"}

// readVolumeReset reads os-reset_status's value raw as upstream's schema reads it
// (api/schemas/admin_actions.py reset_status_volume; api/validation/validators.py), first error first:
// an object; one of status, attach_status and migration_status given (validate_volume_reset_body);
// each, in that order, a string or null naming one of its statuses in any case (volume_status,
// volume_attach_status, volume_migration_status); no other key. It returns the status lowercased, as
// upstream stores it, or "" when none was given.
//
// Lightstack keeps no attach or migration status of a volume: attach_status and migration_status are
// checked as upstream checks them, and change nothing.
func readVolumeReset(raw json.RawMessage) (string, *common.OpenStackError) {
	var reset map[string]json.RawMessage
	if json.Unmarshal(raw, &reset) != nil || reset == nil {
		return "", fieldRefusal("os-reset_status", raw, common.NotOfType(raw, "object"))
	}
	if !truthy(reset["status"]) && !truthy(reset["attach_status"]) && !truthy(reset["migration_status"]) {
		return "", common.NewBadRequestError("Must specify 'status', 'attach_status' or 'migration_status' for update.")
	}
	status, refusal := readResetField(reset, "status", "Volume status", pythonTuple(volumeStatuses), volumeStatuses)
	if refusal == nil {
		_, refusal = readResetField(reset, "attach_status", "Volume attach status",
			"["+common.PythonReprs(volumeAttachStatuses)+"]", volumeAttachStatuses)
	}
	if refusal == nil {
		_, refusal = readResetField(reset, "migration_status", "Volume migration status",
			pythonTuple(volumeMigrationStatuses), volumeMigrationStatuses)
	}
	if refusal != nil {
		return "", refusal
	}
	if extra := common.UnexpectedKeys(reset, "status", "attach_status", "migration_status"); len(extra) > 0 {
		return "", fieldRefusal("os-reset_status", raw, common.AdditionalProperties(extra))
	}
	return status, nil
}

// readResetField reads the volume reset's field: absent or null is "", else a string naming one of
// valid in any case, returned lowercased. A value of another type, or naming no status, is refused —
// the latter with upstream's InvalidParameterValue naming kind and valid as Python prints them.
func readResetField(reset map[string]json.RawMessage, field, kind, printed string, valid []string) (string, *common.OpenStackError) {
	raw, given := reset[field]
	if !given || isNull(raw) {
		return "", nil
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", fieldRefusal(field, raw, common.NotOfType(raw, "string", "null"))
	}
	if value != "" && !slices.Contains(valid, strings.ToLower(value)) {
		return "", statusRefusal(kind, value, printed)
	}
	return strings.ToLower(value), nil
}

// readSnapshotReset reads os-reset_status's value raw as upstream's schema reads it
// (api/schemas/admin_actions.py reset_status_snapshot), first error first: an object; status a string
// naming one of snapshotStatuses in any case (snapshot_status); status required; no other key. It
// returns the status lowercased, as upstream stores it.
func readSnapshotReset(raw json.RawMessage) (string, *common.OpenStackError) {
	var reset map[string]json.RawMessage
	if json.Unmarshal(raw, &reset) != nil || reset == nil {
		return "", fieldRefusal("os-reset_status", raw, common.NotOfType(raw, "object"))
	}
	statusRaw, given := reset["status"]
	var status string
	if given && (isNull(statusRaw) || json.Unmarshal(statusRaw, &status) != nil) {
		return "", fieldRefusal("status", statusRaw, common.NotOfType(statusRaw, "string"))
	}
	if given && !slices.Contains(snapshotStatuses, strings.ToLower(status)) {
		return "", statusRefusal("Snapshot status", status, pythonTuple(snapshotStatuses))
	}
	if !given {
		return "", fieldRefusal("os-reset_status", raw, "'status' is a required property")
	}
	if extra := common.UnexpectedKeys(reset, "status"); len(extra) > 0 {
		return "", fieldRefusal("os-reset_status", raw, common.AdditionalProperties(extra))
	}
	return strings.ToLower(status), nil
}

// statusRefusal is upstream's InvalidParameterValue for a status of kind ("Volume status", …) not among
// the valid ones, printed as Python prints their tuple or list (api/validation/validators.py).
func statusRefusal(kind, status, printed string) *common.OpenStackError {
	return common.NewBadRequestError(fmt.Sprintf("%s: %s is invalid, valid statuses are: %s.", kind, status, printed))
}

// pythonTuple is strs as Python prints a tuple of str.
func pythonTuple(strs []string) string { return "(" + common.PythonReprs(strs) + ")" }

// truthy reports whether raw, a JSON value or nothing, is true as Python reads the value it decodes
// to: given, and not null, false, 0, "", [] or {}.
func truthy(raw json.RawMessage) bool {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return false
	}
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case float64:
		return v != 0
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	return true
}

// resetVolumeStatus sets the volume's status to status, which readVolumeReset read — none when it is
// "" — once mayResetTo lets it. Like upstream's worker_destroy it releases the volume's reservation, so no sweep takes the
// reset row for an interrupted create (SweepInterruptedReservations).
func (svc *Service) resetVolumeStatus(c *gin.Context, volumeID, projectID, status string) {
	if !svc.mayResetTo(c, volumeID, status) {
		return
	}
	// No status — a reset of attach_status or migration_status alone — keeps the volume's.
	if _, err := svc.pool.Exec(c.Request.Context(), `
		UPDATE volumes SET status = COALESCE(NULLIF($1, ''), status), reserved_by = NULL, reserved_owner = NULL, updated_at = $2
		WHERE id = $3 AND project_id = $4`, status, time.Now(), volumeID, projectID); err != nil {
		log.Error().Err(err).Str("operation", "reset_volume_status").Str("volume_id", volumeID).Msg("failed to reset volume status")
		common.SendError(c, common.NewInternalServerError("failed to reset volume status"))
		return
	}
	c.Status(http.StatusAccepted)
}

// mayResetTo reports whether the volume may be reset to status as upstream's controller decides
// (admin_actions.py _reset_status), answering the request otherwise: never to deleting, and to in-use
// only while the volume has an attachment. Upstream names "error_deleting" "detaching" as one
// concatenated string, so of the three it means to refuse it refuses deleting alone; Lightstack
// refuses what upstream refuses.
func (svc *Service) mayResetTo(c *gin.Context, volumeID, status string) bool {
	switch status {
	case "deleting":
		common.SendError(c, common.NewBadRequestError("Cannot reset-state to "+status))
		return false
	case "in-use":
		var attached bool
		if err := svc.pool.QueryRow(c.Request.Context(),
			`SELECT EXISTS (SELECT 1 FROM volume_attachments WHERE volume_id = $1)`, volumeID).Scan(&attached); err != nil {
			log.Error().Err(err).Str("operation", "reset_volume_status").Str("volume_id", volumeID).Msg("failed to read the volume's attachments")
			common.SendError(c, common.NewInternalServerError("failed to reset volume status"))
			return false
		}
		if !attached {
			common.SendError(c, common.NewBadRequestError("Cannot reset-state to in-use because volume does not have any attachments."))
			return false
		}
	}
	return true
}
