package cinder

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// backupRow is a backup as its views render it.
type backupRow struct {
	ID, VolumeID         string
	Name, Description    *string
	Status               string
	SizeGB               int
	CreatedAt, UpdatedAt time.Time
}

// backupColumns are the columns backupRow.fields scans, in order.
const backupColumns = "id, volume_id, name, description, status, size_gb, created_at, updated_at"

func (b *backupRow) fields() []any {
	return []any{&b.ID, &b.VolumeID, &b.Name, &b.Description, &b.Status, &b.SizeGB, &b.CreatedAt, &b.UpdatedAt}
}

// view is the backup's body.
func (b backupRow) view() gin.H {
	return gin.H{
		"id":          b.ID,
		"volume_id":   b.VolumeID,
		"name":        b.Name,
		"description": b.Description,
		"status":      b.Status,
		"size":        b.SizeGB,
		"created_at":  apiTime(b.CreatedAt),
		"updated_at":  apiTime(b.UpdatedAt),
	}
}

// ListBackups lists all volume backups
func (svc *Service) ListBackups(c *gin.Context) {
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT "+backupColumns+" FROM volume_backups WHERE project_id = $1 ORDER BY created_at DESC",
		c.GetString("project_id"))
	if err != nil {
		log.Error().Err(err).Str("operation", "list_backups").Msg("failed to query backups")
		common.SendError(c, common.NewInternalServerError("failed to list backups"))
		return
	}
	defer rows.Close()

	backups := []gin.H{}
	for rows.Next() {
		var b backupRow
		if err := rows.Scan(b.fields()...); err != nil {
			log.Error().Err(err).Str("operation", "scan_backup").Msg("failed to scan backup row")
			common.SendError(c, common.NewInternalServerError("failed to read backup data"))
			return
		}
		backups = append(backups, b.view())
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"backups": backups})
}

// ListBackupsDetail lists all volume backups with full details
func (svc *Service) ListBackupsDetail(c *gin.Context) {
	// Same as ListBackups for now
	svc.ListBackups(c)
}

// createBackupRequest is a backup create body.
type createBackupRequest struct {
	Backup struct {
		VolumeID    string  `json:"volume_id" binding:"required"`
		Name        *string `json:"name"`
		Description *string `json:"description"`
	} `json:"backup" binding:"required"`
}

// CreateBackup creates a backup of a volume the caller reaches, any project's for an administrator.
// The backup is the caller's project's and counts against its quota, as upstream's (backup/api.py
// create: context.project_id).
func (svc *Service) CreateBackup(c *gin.Context) {
	var req createBackupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}
	ref := req.Backup.VolumeID
	var volumeSize int
	var status string
	if !svc.scanReachable(c, "SELECT size_gb, status FROM volumes WHERE id = $1 AND "+ownerOrAdmin,
		ref, volumeNotFound(ref), &volumeSize, &status,
	) || !svc.authorizeVolume(c, ref, ruleVolumeGet) || refuseAwaitingTransfer(c, ref, status) {
		return
	}
	// The volume's backing is not there yet (FR-036a); upstream refuses a backup of it.
	if status == "creating" {
		common.SendError(c, common.NewBadRequestError(
			`Invalid volume: Volume to be backed up must be available or in-use, but the current status is "creating".`))
		return
	}
	now := time.Now()
	backup := backupRow{
		ID: uuid.New().String(), VolumeID: ref, Name: req.Backup.Name, Description: req.Backup.Description,
		Status: "available", SizeGB: volumeSize, CreatedAt: now, UpdatedAt: now,
	}
	if err := svc.insertBackup(c.Request.Context(), backup, c.GetString("project_id")); err != nil {
		if !sendQuotaError(c, err) {
			log.Error().Err(err).Str("operation", "create_backup").Msg("failed to insert backup")
			common.SendError(c, common.NewInternalServerError("failed to create backup"))
		}
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"backup": backup.view()})
}

// insertBackup records backup in projectID. Backups consume their own count and their own gigabytes
// allowance (SPEC-025-followup FR-028a), checked in the transaction that writes the row, so a refusal
// leaves nothing behind.
func (svc *Service) insertBackup(ctx context.Context, backup backupRow, projectID string) error {
	return withCinderQuota(ctx, svc.pool, projectID,
		[]quotaWant{{"backups", 1}, {"backup_gigabytes", backup.SizeGB}},
		func(tx database.Tx) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO volume_backups (id, project_id, volume_id, name, description, status, size_gb, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
				backup.ID, projectID, backup.VolumeID, backup.Name, backup.Description, backup.Status, backup.SizeGB,
				backup.CreatedAt, backup.UpdatedAt)
			return err
		})
}

// lookupBackup reads the backup id the caller reaches, any project's for an administrator, a deleted
// project's included; otherwise it answers 404 — a name too, which cinderclient sends for show and
// delete with no list fallback (SPEC-031).
func (svc *Service) lookupBackup(c *gin.Context, id string) (backupRow, bool) {
	var b backupRow
	ok := svc.scanReachable(c, "SELECT "+backupColumns+" FROM volume_backups WHERE id = $1 AND "+ownerOrAdmin,
		id, backupNotFound(id), b.fields()...)
	return b, ok
}

// GetBackup retrieves a specific backup
func (svc *Service) GetBackup(c *gin.Context) {
	b, ok := svc.lookupBackup(c, c.Param("id"))
	if !ok || !svc.authorize(c) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"backup": b.view()})
}

// DeleteBackup deletes a backup
func (svc *Service) DeleteBackup(c *gin.Context) {
	backupID := c.Param("id")

	if !svc.ownRow(c, "volume_backups", backupID, backupNotFound(backupID)) || !svc.authorize(c, ruleBackupGet) {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM volume_backups WHERE id = $1",
		backupID,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "delete_backup").Msg("failed to delete backup")
		common.SendError(c, common.NewInternalServerError("failed to delete backup"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, backupNotFound(backupID))
		return
	}

	c.Status(http.StatusAccepted)
}

// RestoreBackup handles POST /v3/backups/:id/restore (api/contrib/backups.py restore): onto the
// body's volume, or into a new one named as asked, or restore_backup_<backup id>, refused in
// upstream's order (backup/api.py restore): the body, the backup and its rules, the backup available,
// then the target. It answers upstream's restore_summary.
func (svc *Service) RestoreBackup(c *gin.Context) {
	req, apiErr := readRestoreRequest(c)
	if apiErr != nil {
		common.SendError(c, apiErr)
		return
	}
	backup, ok := svc.lookupBackup(c, c.Param("id"))
	if !ok || !svc.authorize(c, ruleBackupGet) {
		return
	}
	if backup.Status != "available" {
		common.SendError(c, common.NewBadRequestError("Invalid backup: Backup status must be available"))
		return
	}

	volumeID, volumeName, ok := svc.restoreTarget(c, backup, req)
	if !ok {
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"restore": gin.H{
			"backup_id":   backup.ID,
			"volume_id":   volumeID,
			"volume_name": volumeName,
		},
	})
}

// restoreTarget is the volume a restore writes and its name: the body's volume, or a new one.
func (svc *Service) restoreTarget(c *gin.Context, backup backupRow, req restoreRequest) (string, *string, bool) {
	if req.volumeID != nil {
		return svc.existingRestoreTarget(c, backup, *req.volumeID)
	}
	return svc.newRestoreVolume(c, backup, req.name)
}

// existingRestoreTarget is the volume ref a restore overwrites and its name: one the caller reaches,
// any project's for an administrator (VolumeNotFound otherwise), available, and no smaller than the
// backup — upstream's checks and texts (backup/api.py restore).
func (svc *Service) existingRestoreTarget(c *gin.Context, backup backupRow, ref string) (string, *string, bool) {
	var (
		name   *string
		status string
		size   int
	)
	if !svc.scanReachable(c, "SELECT name, status, size_gb FROM volumes WHERE id = $1 AND "+ownerOrAdmin,
		ref, volumeNotFound(ref), &name, &status, &size) {
		return "", nil, false
	}
	switch {
	case status != "available":
		common.SendError(c, common.NewBadRequestError("Invalid volume: Volume to be restored to must be available"))
	case backup.SizeGB > size:
		common.SendError(c, common.NewBadRequestError(fmt.Sprintf(
			"Invalid volume: volume size %d is too small to restore backup of size %d.", size, backup.SizeGB)))
	default:
		return ref, name, true
	}
	return "", nil, false
}

// newRestoreVolume creates the volume a restore writes when the body names none: of the backup's
// size, named name or restore_backup_<backup id>, in the caller's project and counted against its
// quota, as upstream's volume_api.create under the caller's context.
func (svc *Service) newRestoreVolume(c *gin.Context, backup backupRow, name *string) (string, *string, bool) {
	volumeName := "restore_backup_" + backup.ID
	if name != nil {
		volumeName = *name
	}
	volumeID, err := svc.insertRestoreVolume(c.Request.Context(), c.GetString("project_id"), volumeName, backup.SizeGB)
	if err != nil {
		if !sendQuotaError(c, err) {
			log.Error().Err(err).Str("operation", "restore_backup").Msg("failed to create restored volume")
			common.SendError(c, common.NewInternalServerError("failed to restore backup"))
		}
		return "", nil, false
	}
	return volumeID, &volumeName, true
}

// insertRestoreVolume records an available volume named name of sizeGB in projectID and returns its
// id. One of the routes that add a volume to a project (SPEC-025-followup FR-019): it inserts directly
// rather than through provisionVolume, so it takes the quota itself.
func (svc *Service) insertRestoreVolume(ctx context.Context, projectID, name string, sizeGB int) (string, error) {
	volumeID := uuid.New().String()
	now := time.Now()
	return volumeID, withVolumeQuota(ctx, svc.pool, projectID, sizeGB, func(tx database.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO volumes (id, project_id, name, description, size_gb, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, volumeID, projectID, name, "auto-created_from_restore_from_backup", sizeGB, "available", now, now)
		return err
	})
}

// restoreRequest is a restore body's volume to restore onto and name for a new volume, each nil when
// absent or null.
type restoreRequest struct {
	volumeID *string
	name     *string
}

// fieldRefusal is Block Storage's 400 for a body error at field, whose value the client sent as raw:
// upstream's validator's message (cinder/api/validation/validators.py validate; common.FieldSchemaMessage).
func fieldRefusal(field string, raw json.RawMessage, message string) *common.OpenStackError {
	return common.NewBadRequestError(common.FieldSchemaMessage(field, raw, message))
}

// readRestoreRequest reads the restore body, refused as upstream's schema refuses it
// (api/schemas/backups.py restore), first error first: the body an object, restore an object or null
// (readRestoreMember); then restore required and no other key in the body.
func readRestoreRequest(c *gin.Context) (restoreRequest, *common.OpenStackError) {
	var req restoreRequest
	raw, err := c.GetRawData()
	if err != nil || !json.Valid(raw) {
		return req, common.NewBadRequestError("Malformed request body")
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(raw, &body) != nil || body == nil {
		return req, common.NewBadRequestError(common.NotOfType(raw, "object"))
	}
	if restoreRaw, ok := body["restore"]; ok && !isNull(restoreRaw) {
		var apiErr *common.OpenStackError
		if req, apiErr = readRestoreMember(restoreRaw); apiErr != nil {
			return req, apiErr
		}
	}
	if _, ok := body["restore"]; !ok {
		return req, common.NewBadRequestError("'restore' is a required property")
	}
	if extra := common.UnexpectedKeys(body, "restore"); len(extra) > 0 {
		return req, common.NewBadRequestError(common.AdditionalProperties(extra))
	}
	return req, nil
}

// readRestoreMember reads restore's value raw, not null: an object, its name a string or null of at
// most 255 characters, its volume_id a UUID or null, no other key.
func readRestoreMember(raw json.RawMessage) (restoreRequest, *common.OpenStackError) {
	var req restoreRequest
	var restore map[string]json.RawMessage
	if json.Unmarshal(raw, &restore) != nil {
		return req, fieldRefusal("restore", raw, common.NotOfType(raw, "object", "null"))
	}
	var apiErr *common.OpenStackError
	if req.name, apiErr = readRestoreName(restore["name"]); apiErr != nil {
		return req, apiErr
	}
	if req.volumeID, apiErr = readRestoreVolumeID(restore["volume_id"]); apiErr != nil {
		return req, apiErr
	}
	if extra := common.UnexpectedKeys(restore, "name", "volume_id"); len(extra) > 0 {
		return req, fieldRefusal("restore", raw, common.AdditionalProperties(extra))
	}
	return req, nil
}

// readRestoreName reads restore's name, raw: nil when absent or null, else a string of at most 255
// characters.
func readRestoreName(raw json.RawMessage) (*string, *common.OpenStackError) {
	if len(raw) == 0 || isNull(raw) {
		return nil, nil
	}
	var name string
	if json.Unmarshal(raw, &name) != nil {
		return nil, fieldRefusal("name", raw, common.NotOfType(raw, "string", "null"))
	}
	if utf8.RuneCountInString(name) > 255 {
		return nil, fieldRefusal("name", raw, common.OneLineJSON(raw)+" is too long")
	}
	return &name, nil
}

// readRestoreVolumeID reads restore's volume_id, raw: nil when absent or null, else a UUID — in any
// form upstream's uuid format accepts — returned canonical, the form it is bound in.
func readRestoreVolumeID(raw json.RawMessage) (*string, *common.OpenStackError) {
	if len(raw) == 0 || isNull(raw) {
		return nil, nil
	}
	var id string
	parsed, err := uuid.Nil, json.Unmarshal(raw, &id)
	if err == nil {
		parsed, err = uuid.Parse(id)
	}
	if err != nil {
		return nil, fieldRefusal("volume_id", raw, common.OneLineJSON(raw)+" is not valid under any of the given schemas")
	}
	canonical := parsed.String()
	return &canonical, nil
}

// isNull reports whether raw, a member's value, is JSON's null.
func isNull(raw json.RawMessage) bool { return string(raw) == "null" }
