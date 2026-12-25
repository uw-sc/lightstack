package nova

import (
	"errors"
	"net/http"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// ListMigrations handles GET /v2.1/os-migrations — the deployment-wide list.
//
// The route checks os_compute_api:os-migrations:index (a manager of the caller's project). The
// list reports every project's instance movements — server uuid, source and destination node,
// flavour changes — so anything beyond the caller's own project, named by ?project_id, takes
// …:index:all_projects as well, an administrator's (migrations.py, SPEC-023 FR-008e).
func (svc *Service) ListMigrations(c *gin.Context) {
	own := common.CallerTarget(c)
	project, named := c.GetQuery("project_id")
	if (!named || project != own.Projects[0]) && !svc.check(c, own, ruleMigrationsIndexAllProjects) {
		return
	}
	f, ok := migrationsFilter(project, named)
	if !ok {
		// A project that is no id has no servers; bound as given it would be a uuid cast
		// error, a 500.
		c.JSON(http.StatusOK, gin.H{"migrations": []map[string]any{}})
		return
	}
	svc.renderMigrations(c, "list_migrations", f.Where(), f.Args(), svc.enforcer.Allowed(c, ruleMigrationsIndexHost, own))
}

// migrationsFilter is the deployment-wide list's predicate: every migration, or those of the servers
// of the project the query names. It is false for a named project that is no id.
func migrationsFilter(project string, named bool) (*common.SQLFilter, bool) {
	f := &common.SQLFilter{}
	if !named {
		return f, true
	}
	id, err := uuid.Parse(project)
	if err != nil {
		return nil, false
	}
	f.Cond("server_uuid IN (SELECT id FROM instances WHERE project_id = " + f.Arg(id.String()) + ")")
	return f, true
}

// renderMigrations answers the server_migrations rows where selects, newest first, each rendered by
// scanMigration with includeHost; op names the operation in the log.
func (svc *Service) renderMigrations(c *gin.Context, op, where string, args []any, includeHost bool) {
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT "+migrationColumns+" FROM server_migrations"+where+" ORDER BY created_at DESC", args...)
	if err != nil {
		log.Error().Err(err).Str("operation", op).Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to list migrations"))
		return
	}
	defer rows.Close()

	migrations := []map[string]any{}
	for rows.Next() {
		migration, err := scanMigration(rows, includeHost)
		if err != nil {
			log.Error().Err(err).Str("operation", op).Msg("database error")
			common.SendError(c, common.NewInternalServerError("failed to list migrations"))
			return
		}
		migrations = append(migrations, migration)
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Str("operation", op).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to list migrations"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"migrations": migrations})
}

// migrationColumns are the server_migrations columns scanMigration reads, in its order.
const migrationColumns = `id, server_uuid, source_node, dest_node, old_flavor_id, new_flavor_id,
	status, migration_type, created_at, updated_at`

// scanMigration renders one server_migrations row (migrationColumns) as a migration
// (migrationRow.render).
func scanMigration(row database.Row, includeHost bool) (map[string]any, error) {
	var m migrationRow
	if err := row.Scan(&m.id, &m.serverUUID, &m.sourceNode, &m.destNode, &m.oldFlavorID, &m.newFlavorID,
		&m.status, &m.migrationType, &m.createdAt, &m.updatedAt); err != nil {
		return nil, err
	}
	return m.render(includeHost), nil
}

// migrationRow is one server_migrations row. Every column but the ids is nullable.
type migrationRow struct {
	id, serverUUID                              uuid.UUID
	oldFlavorID, newFlavorID                    *uuid.UUID
	sourceNode, destNode, status, migrationType *string
	createdAt, updatedAt                        *time.Time
}

// render is the migration as the API answers it, a NULL as null. Its host fields are present whatever
// includeHost says, and null unless it is set: upstream keeps the keys and leaves their values to the
// …:index:host rule (migrations.py:89-94, server_migrations.py:47-81). Lightstack records a
// migration's nodes only.
func (m migrationRow) render(includeHost bool) map[string]any {
	migration := map[string]any{
		"id":             m.id.String(),
		"server_uuid":    m.serverUUID.String(),
		"source_node":    nil,
		"dest_node":      nil,
		"status":         m.status,
		"migration_type": m.migrationType,
		"created_at":     migrationTime(m.createdAt),
		"updated_at":     migrationTime(m.updatedAt),
	}
	if includeHost {
		migration["source_node"], migration["dest_node"] = m.sourceNode, m.destNode
	}
	if m.oldFlavorID != nil {
		migration["old_instance_type_id"] = m.oldFlavorID.String()
	}
	if m.newFlavorID != nil {
		migration["new_instance_type_id"] = m.newFlavorID.String()
	}
	return migration
}

// migrationTime renders a migration's timestamp, null when the column is NULL.
func migrationTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Format(time.RFC3339)
}

// The per-server migration handlers below take the ordinary owner-or-administrator
// override, unlike the deployment-wide list above: these records belong to a
// server, and that server has an owner (SPEC-023 FR-008g).
//
// Before SPEC-023 none of the four carried ANY check — no project predicate and
// no role check — so any tenant could read, act on and delete another tenant's
// server migration records.
//
// ListServerMigrations handles GET /v2.1/servers/:id/migrations
func (svc *Service) ListServerMigrations(c *gin.Context) {
	serverID, owner, ok := svc.resolveServer(c, c.Param("id"))
	if !ok {
		return
	}
	svc.renderMigrations(c, "list_server_migrations", " WHERE server_uuid = $1", []any{serverID},
		svc.enforcer.Allowed(c, ruleServerMigrationsIndexHost, projectTarget(owner)))
}

// GetServerMigration handles GET /v2.1/:project_id/servers/:id/migrations/:migration_id
func (svc *Service) GetServerMigration(c *gin.Context) {
	serverID, _, ok := svc.resolveServer(c, c.Param("id"))
	if !ok {
		return
	}
	migrationID, ok := migrationParam(c)
	if !ok {
		return
	}
	// The route's rule is an administrator's, and upstream's show always includes the hosts
	// (server_migrations.py output, include_host=True).
	migration, err := scanMigration(svc.pool.QueryRow(c.Request.Context(),
		"SELECT "+migrationColumns+" FROM server_migrations WHERE id = $1 AND server_uuid = $2",
		migrationID, serverID), true)
	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, common.NewNotFoundError("migration"))
		return
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "get_server_migration").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to get migration"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"migration": migration})
}

// DeleteServerMigration handles DELETE /v2.1/:project_id/servers/:id/migrations/:migration_id
func (svc *Service) DeleteServerMigration(c *gin.Context) {
	serverID, ownerProject, ok := svc.resolveServer(c, c.Param("id"))
	if !ok {
		return
	}
	migrationID, ok := migrationParam(c)
	if !ok {
		return
	}

	// Delete (cancel) migration
	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM server_migrations WHERE id = $1 AND server_uuid = $2",
		migrationID, serverID,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "delete_server_migration").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to delete migration"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, common.NewNotFoundError("migration"))
		return
	}

	// Recorded against the owning project under upstream's name for an abort
	// (LIVE_MIGRATION_CANCEL), as ServerAction records its actions (SPEC-023 FR-007a).
	recordInstanceAction(c, svc.pool, serverID, ownerProject, "live_migration_cancel")
	c.Status(http.StatusNoContent)
}

// ServerMigrationAction handles POST /v2.1/:project_id/servers/:id/migrations/:migration_id/action
//
// The route has answered a body naming no action, several or an unknown one 400 before the server is
// looked up, as upstream's dispatcher does: the body names force_complete, the one key
// migrationActions serves, whose value is checked against its schema (null) before the lookup, whose
// rule is the lookup's check.
func (svc *Service) ServerMigrationAction(c *gin.Context) {
	if _, _, ok := checkedAction(c, migrationActionSchemas); !ok {
		return
	}
	serverID, ownerProject, ok := svc.resolveServer(c, c.Param("id"))
	if !ok {
		return
	}
	migrationID, ok := migrationParam(c)
	if !ok || !svc.completeMigration(c, migrationID, serverID) {
		return
	}
	recordInstanceAction(c, svc.pool, serverID, ownerProject, "live_migration_force_complete")
	c.Status(http.StatusAccepted)
}

// completeMigration marks the server's migration completed, reporting whether it did, having answered
// when not: 404 for a migration the server has not.
func (svc *Service) completeMigration(c *gin.Context, migrationID, serverID string) bool {
	result, err := svc.pool.Exec(c.Request.Context(), `
		UPDATE server_migrations
		SET status = $1, updated_at = $2
		WHERE id = $3 AND server_uuid = $4
	`, "completed", time.Now(), migrationID, serverID)
	switch {
	case err != nil:
		log.Error().Err(err).Str("operation", "force_complete_migration").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to complete migration"))
	case result.RowsAffected() == 0:
		common.SendError(c, common.NewNotFoundError("migration"))
	default:
		return true
	}
	return false
}

// migrationParam is a per-server migration route's :migration_id as the canonical form of the uuid it
// spells, which is what is bound (PostgreSQL's uuid input refuses the urn form google/uuid accepts);
// answered 404 when it is no uuid: no migration has it.
func migrationParam(c *gin.Context) (string, bool) {
	id, err := uuid.Parse(c.Param("migration_id"))
	if err != nil {
		common.SendError(c, common.NewNotFoundError("migration"))
		return "", false
	}
	return id.String(), true
}
