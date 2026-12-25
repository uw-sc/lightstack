package keystone

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/bcrypt"
)

// ListApplicationCredentials returns application credentials for a user
func (svc *Service) ListApplicationCredentials(c *gin.Context) {
	userID := c.Param("id")

	// The route's rule (self or admin) has passed; validate the id after it (#515).
	if denyIfMalformedID(c, "user", userID) {
		return
	}
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT id, user_id, project_id, name, description, expires_at, unrestricted, created_at
		FROM application_credentials
		WHERE user_id = $1
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_application_credentials").Str("user_id", userID).Msg("Failed to query application credentials")
		common.SendError(c, common.NewInternalServerError("failed to query application credentials"))
		return
	}
	defer rows.Close()

	credentials := []map[string]any{}
	for rows.Next() {
		var id, userIDVal, name string
		var projectID, description *string
		var expiresAt *time.Time
		var unrestricted bool
		var createdAt time.Time

		if err := rows.Scan(&id, &userIDVal, &projectID, &name, &description, &expiresAt, &unrestricted, &createdAt); err != nil {
			log.Warn().Err(err).Str("operation", "ListApplicationCredentials").Msg("failed to scan row")
			continue
		}

		credential := map[string]any{
			"id":           id,
			"user_id":      userIDVal,
			"name":         name,
			"unrestricted": unrestricted,
		}

		if projectID != nil {
			credential["project_id"] = *projectID
		}
		if description != nil {
			credential["description"] = *description
		}
		if expiresAt != nil {
			credential["expires_at"] = expiresAt.Format(time.RFC3339)
		}

		roles, err := svc.credentialRoles(c.Request.Context(), id)
		if err != nil {
			log.Error().Err(err).Str("application_credential_id", id).Msg("failed to read application credential roles")
			common.SendError(c, common.NewInternalServerError("failed to read application credential roles"))
			return
		}
		credential["roles"] = roles

		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(200, gin.H{"application_credentials": credentials})
}

// CreateApplicationCredential creates a new application credential
func (svc *Service) CreateApplicationCredential(c *gin.Context) {
	userID := c.Param("id")
	var req struct {
		ApplicationCredential struct {
			Name         string           `json:"name" binding:"required"`
			Description  string           `json:"description"`
			ProjectID    string           `json:"project_id"`
			ExpiresAt    string           `json:"expires_at"`
			Unrestricted bool             `json:"unrestricted"`
			Roles        []map[string]any `json:"roles"`
		} `json:"application_credential"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	// Upstream's order: the body, then the rule — the user is the caller: upstream's
	// create_application_credential has no administrator clause, since the 201 hands back the
	// plaintext secret and the roles are the caller's own — then the id (#515).
	if !svc.authorize(c, urlUser(c)) || denyIfMalformedID(c, "user", userID) {
		return
	}

	credID := uuid.New()
	now := time.Now()

	// Generate random secret
	secretBytes := make([]byte, 32)
	rand.Read(secretBytes)
	secret := base64.URLEncoding.EncodeToString(secretBytes)

	secretHash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		log.Error().Err(err).Str("operation", "create_application_credential").Str("user_id", userID).Msg("Failed to hash application credential secret")
		common.SendError(c, common.NewInternalServerError("failed to create application credential"))
		return
	}

	var projectID any
	if req.ApplicationCredential.ProjectID != "" {
		projectID = req.ApplicationCredential.ProjectID
	}

	var expiresAt any
	if req.ApplicationCredential.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, req.ApplicationCredential.ExpiresAt); err == nil {
			expiresAt = t
		}
	}

	// Resolve the roles BEFORE writing anything: an unresolvable role is the caller's error, and
	// nothing is written (SPEC-031).
	resolved, apiErr := svc.credentialRoleSet(c, req.ApplicationCredential.Roles)
	if apiErr != nil {
		common.SendError(c, apiErr)
		return
	}

	err = database.WithTx(c.Request.Context(), svc.pool, func(tx database.Tx) error {
		_, err := tx.Exec(c.Request.Context(), `
		INSERT INTO application_credentials (id, user_id, project_id, name, secret_hash, description, expires_at, unrestricted, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, credID, userID, projectID, req.ApplicationCredential.Name, string(secretHash), req.ApplicationCredential.Description, expiresAt, req.ApplicationCredential.Unrestricted, now)

		if err != nil {
			return err
		}
		for _, role := range resolved {
			if _, err := tx.Exec(c.Request.Context(), `
			INSERT INTO application_credential_roles (application_credential_id, role_id)
			VALUES ($1, $2)
		`, credID, role.id); err != nil {
				return err
			}
		}

		return nil
	})

	if err != nil {
		// application_credentials is UNIQUE(user_id, name); a duplicate name
		// is the caller's conflict, not a server fault — upstream answers
		// 409 (SPEC-031).
		if database.IsUniqueViolation(err) {
			common.SendError(c, common.NewConflictError("application credential already exists"))
			return
		}
		log.Error().Err(err).Str("operation", "create_application_credential").Str("user_id", userID).Msg("Failed to create application credential")
		common.SendError(c, common.NewInternalServerError("failed to create application credential"))
		return
	}

	credential := map[string]any{
		"id":           credID.String(),
		"user_id":      userID,
		"name":         req.ApplicationCredential.Name,
		"secret":       secret,
		"unrestricted": req.ApplicationCredential.Unrestricted,
	}

	if req.ApplicationCredential.ProjectID != "" {
		credential["project_id"] = req.ApplicationCredential.ProjectID
	}
	if req.ApplicationCredential.Description != "" {
		credential["description"] = req.ApplicationCredential.Description
	}
	if expiresAt != nil {
		credential["expires_at"] = expiresAt.(time.Time).Format(time.RFC3339)
	}

	// Upstream always includes the credential roles, which default to the
	// creator's token roles when the request omits them.
	responseRoles := []map[string]any{}
	for _, role := range resolved {
		responseRoles = append(responseRoles, map[string]any{
			"id":   role.id,
			"name": role.name,
		})
	}
	credential["roles"] = responseRoles

	c.JSON(201, gin.H{"application_credential": credential})
}

// resolvedRole is one role an application credential carries.
type resolvedRole struct{ id, name string }

// credentialRoleSet resolves the roles a new application credential carries, as upstream's
// _get_roles (users.py:704-736): the requested ones, or the creator's token roles when none are
// requested, each with the roles it implies, each held by the token, without duplicates.
func (svc *Service) credentialRoleSet(c *gin.Context, requested []map[string]any) ([]resolvedRole, *common.OpenStackError) {
	queue, queued := credentialRoleQueue(c, requested)
	var resolved []resolvedRole
	seen := map[string]bool{}
	for i := 0; i < len(queue); i++ {
		role, apiErr := svc.lookupCredentialRole(c, queue[i])
		if apiErr != nil {
			return nil, apiErr
		}
		if seen[role.id] {
			continue
		}
		seen[role.id] = true
		resolved = append(resolved, role)
		for _, implied := range common.ImpliedRoles([]string{role.name})[1:] {
			if !queued[implied] {
				queued[implied] = true
				queue = append(queue, map[string]any{"name": implied})
			}
		}
	}
	return resolved, nil
}

// credentialRoleQueue is where credentialRoleSet starts: the requested roles, or the creator's token
// roles when none are requested, and the names among them.
func credentialRoleQueue(c *gin.Context, requested []map[string]any) ([]map[string]any, map[string]bool) {
	queue := slices.Clone(requested)
	if len(queue) == 0 {
		for _, name := range c.GetStringSlice("roles") {
			queue = append(queue, map[string]any{"name": name})
		}
	}
	queued := map[string]bool{}
	for _, role := range queue {
		if name, _ := role["name"].(string); name != "" {
			queued[name] = true
		}
	}
	return queue, queued
}

// lookupCredentialRole resolves one role entry, by id or by name as upstream accepts both, and
// refuses a role the creator's token does not hold.
func (svc *Service) lookupCredentialRole(c *gin.Context, entry map[string]any) (resolvedRole, *common.OpenStackError) {
	var role resolvedRole
	query, value := "SELECT id::text, name FROM roles WHERE id = $1", entry["id"]
	if id, _ := value.(string); id == "" {
		query, value = "SELECT id::text, name FROM roles WHERE name = $1", entry["name"]
	}
	if v, _ := value.(string); v == "" {
		return role, common.NewBadRequestError("each role must have an id or name")
	}
	if err := svc.pool.QueryRow(c.Request.Context(), query, value).Scan(&role.id, &role.name); err != nil {
		return role, common.NewBadRequestError("application credential references a role that does not exist")
	}
	if !common.HasRole(c, role.name) {
		return role, common.NewBadRequestError("Cannot create an application credential with unassigned role")
	}
	return role, nil
}

// appCredentialOwner looks up the owner of an application credential and checks the route's rule on
// it, as upstream does: the URL user is replaced by the credential's, kept only when no credential
// matches (users.py:182-215). A missing credential is therefore checked on the URL's user: whoever
// the rule allows on that user gets its 404. It answers the request and returns false when it
// refuses.
func (svc *Service) appCredentialOwner(c *gin.Context, credID string) bool {
	return svc.authorizeOwned(c, "SELECT user_id FROM application_credentials WHERE id = $1",
		credID, c.Param("id"), "Application Credential")
}

// GetApplicationCredential returns a specific application credential
func (svc *Service) GetApplicationCredential(c *gin.Context) {
	credID := c.Param("cred_id")
	if !svc.appCredentialOwner(c, credID) {
		return
	}

	var id, userIDVal, name string
	var projectID, description *string
	var expiresAt *time.Time
	var unrestricted bool

	err := svc.pool.QueryRow(c.Request.Context(), `
		SELECT id, user_id, project_id, name, description, expires_at, unrestricted
		FROM application_credentials
		WHERE id = $1
	`, credID).Scan(&id, &userIDVal, &projectID, &name, &description, &expiresAt, &unrestricted)

	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, common.NewIdentityNotFoundError("Application Credential", credID))
		return
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "get_application_credential").Str("cred_id", credID).Msg("Failed to query application credential")
		common.SendError(c, common.NewInternalServerError("failed to query application credential"))
		return
	}

	credential := map[string]any{
		"id":           id,
		"user_id":      userIDVal,
		"name":         name,
		"unrestricted": unrestricted,
	}

	if projectID != nil {
		credential["project_id"] = *projectID
	}
	if description != nil {
		credential["description"] = *description
	}
	if expiresAt != nil {
		credential["expires_at"] = expiresAt.Format(time.RFC3339)
	}

	roles, err := svc.credentialRoles(c.Request.Context(), id)
	if err != nil {
		log.Error().Err(err).Str("application_credential_id", id).Msg("failed to read application credential roles")
		common.SendError(c, common.NewInternalServerError("failed to read application credential roles"))
		return
	}
	credential["roles"] = roles

	c.JSON(200, gin.H{"application_credential": credential})
}

// DeleteApplicationCredential deletes an application credential
func (svc *Service) DeleteApplicationCredential(c *gin.Context) {
	credID := c.Param("cred_id")
	if !svc.appCredentialOwner(c, credID) {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM application_credentials WHERE id = $1", credID)

	if err != nil {
		log.Error().Err(err).Str("operation", "delete_application_credential").Str("cred_id", credID).Msg("Failed to delete application credential")
		common.SendError(c, common.NewInternalServerError("failed to delete application credential"))
		return
	}

	if result.RowsAffected() == 0 {
		common.SendError(c, common.NewIdentityNotFoundError("Application Credential", credID))
		return
	}

	c.Status(204)
}

// credentialRoles returns the roles a credential carries, including an empty slice when there are none.
func (svc *Service) credentialRoles(ctx context.Context, id string) ([]map[string]any, error) {
	rows, err := svc.pool.Query(ctx, `
		SELECT r.id, r.name
		FROM application_credential_roles acr
		JOIN roles r ON acr.role_id = r.id
		WHERE acr.application_credential_id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := []map[string]any{}
	for rows.Next() {
		var roleID, roleName string
		if err := rows.Scan(&roleID, &roleName); err != nil {
			return nil, err
		}
		roles = append(roles, map[string]any{"id": roleID, "name": roleName})
	}
	return roles, rows.Err()
}
