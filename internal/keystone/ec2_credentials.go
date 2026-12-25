package keystone

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// ec2Blob is the JSON stored in credentials.blob for an EC2/S3 credential. The
// secret is stored recoverably (not hashed) because POST /v3/s3tokens must
// recompute the S3 HMAC signature from it — this is how OpenStack Keystone
// stores EC2 credentials (SPEC-014 plan Complexity Tracking).
type ec2Blob struct {
	Access   string `json:"access"`
	Secret   string `json:"secret"`
	UserID   string `json:"user_id"`
	TenantID string `json:"tenant_id"`
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ec2CredentialView renders an EC2 credential, its self link absolute on Identity's base URL as
// upstream's (users.py _add_self_referential_link).
func ec2CredentialView(c *gin.Context, userID, tenantID, access, secret string) gin.H {
	return gin.H{
		"user_id":   userID,
		"tenant_id": tenantID,
		"access":    access,
		"secret":    secret,
		"trust_id":  nil,
		"links": gin.H{
			"self": identityBaseURL(c) + "/v3/users/" + userID + "/credentials/OS-EC2/" + access,
		},
	}
}

// ec2CredentialID is the id upstream gives an EC2 credential and names in its 404: the SHA-256 of
// the access key (keystone/api/users.py _get_credential_id).
func ec2CredentialID(access string) string {
	sum := sha256.Sum256([]byte(access))
	return hex.EncodeToString(sum[:])
}

// ec2Credential is one stored EC2 credential, as the show and delete routes look it up.
type ec2Credential struct {
	userID    string
	projectID *string
	blob      string
}

// lookupEC2Credential finds the EC2 credential of an access key, whoever owns it, and checks the
// route's rule on its owner: upstream looks the credential up first (404 "Could not find credential:
// <sha256>.") and binds the rule to the credential's user, not the URL's (users.py:170-179); then the
// URL's user must exist (404, users.py get and delete). It answers the request and returns false when
// the credential is missing, the rule refuses or the URL's user is missing.
func (svc *Service) lookupEC2Credential(c *gin.Context, access string) (ec2Credential, bool) {
	cred, apiErr := svc.ec2CredentialByAccess(c.Request.Context(), access)
	if apiErr != nil {
		common.SendError(c, apiErr)
		return cred, false
	}
	if !svc.authorize(c, userTarget(cred.userID)) {
		return cred, false
	}
	userID := c.Param("id")
	return cred, !denyIfMalformedID(c, "user", userID) && !svc.rowExistsOr404(c, userExistsQuery, "user", userID)
}

// ec2CredentialByAccess reads the EC2 credential of an access key, whoever owns it: 404 "Could not
// find credential: <sha256>." when there is none.
func (svc *Service) ec2CredentialByAccess(ctx context.Context, access string) (ec2Credential, *common.OpenStackError) {
	var cred ec2Credential
	err := svc.pool.QueryRow(ctx,
		`SELECT user_id, project_id, blob FROM credentials WHERE access_key = $1 AND type = 'ec2'`,
		access).Scan(&cred.userID, &cred.projectID, &cred.blob)
	switch {
	case errors.Is(err, database.ErrNoRows):
		return cred, common.NewIdentityNotFoundError("credential", ec2CredentialID(access))
	case err != nil:
		log.Error().Err(err).Str("operation", "lookup_ec2_credential").Msg("failed to look up EC2 credential")
		return cred, common.NewInternalServerError("failed to look up EC2 credential")
	}
	return cred, nil
}

// CreateEC2Credential mints a long-lived, project-scoped S3 access/secret pair
// for a user (OpenStack EC2-credentials API; SPEC-014 FR-005).
// POST /v3/users/:id/credentials/OS-EC2. The route's rule (the user with member, or an
// administrator) comes first, then the user's existence (404), then the project's.
//
// tenant_id may name any existing project, as upstream's (users.py post: get_project alone, no role
// required); without one, the token's project. A credential for a project its user holds no role on
// authenticates nothing: /v3/s3tokens and /v3/ec2tokens refuse it (validateSignedRequest).
func (svc *Service) CreateEC2Credential(c *gin.Context) {
	userID := c.Param("id")
	if denyIfMalformedID(c, "user", userID) || svc.rowExistsOr404(c, userExistsQuery, "user", userID) {
		return
	}

	var req struct {
		TenantID string `json:"tenant_id"`
	}
	_ = c.ShouldBindJSON(&req)
	projectID := req.TenantID
	if projectID == "" {
		projectID = c.GetString("project_id")
	}
	if projectID == "" {
		common.SendError(c, common.NewBadRequestError("tenant_id is required"))
		return
	}
	// A client may pass the dash-free project id used in RGW-compatible token
	// responses. uuid.Parse accepts both that form and the canonical UUID; the
	// parsed value below is stored canonically for the database and credential
	// blob, while /v3/s3tokens renders the dash-free tenant form.
	// Match Keystone (get_project -> ProjectNotFound = 404): a non-existent or
	// malformed tenant_id is a 404 with Keystone's exact message, not the generic
	// 500 the credentials.project_id foreign key would otherwise produce. A
	// malformed id can't name a real project, so treat it as not-found too.
	parsedTenantID, err := uuid.Parse(projectID)
	if err != nil {
		common.SendError(c, common.NewProjectNotFoundError(projectID))
		return
	}
	// Canonicalize before storing: uuid.Parse (like Postgres) accepts valid
	// UUIDs in alternate text encodings — 32 hex chars without dashes,
	// uppercase hex, braced — and the blob retains the stored spelling while
	// /v3/s3tokens derives the S3 tenant from it. Storing the canonical form
	// keeps the credential's tenant identical to the token/Swift side for
	// any valid input encoding.
	projectID = parsedTenantID.String()
	var projectExists bool
	if err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1)", projectID).Scan(&projectExists); err != nil {
		log.Error().Err(err).Str("operation", "create_ec2_credential").Msg("project existence check failed")
		common.SendError(c, common.NewInternalServerError("failed to create EC2 credential"))
		return
	} else if !projectExists {
		common.SendError(c, common.NewProjectNotFoundError(projectID))
		return
	}

	access, err := randHex(16) // 32 hex chars
	if err != nil {
		log.Error().Err(err).Msg("ec2 cred: access key generation failed")
		common.SendError(c, common.NewInternalServerError("failed to create EC2 credential"))
		return
	}
	secret, err := randHex(20) // 40 hex chars
	if err != nil {
		log.Error().Err(err).Msg("ec2 cred: secret generation failed")
		common.SendError(c, common.NewInternalServerError("failed to create EC2 credential"))
		return
	}

	blob, _ := json.Marshal(ec2Blob{Access: access, Secret: secret, UserID: userID, TenantID: projectID})
	if _, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO credentials (id, user_id, project_id, type, blob, access_key, created_at, updated_at)
		VALUES ($1, $2, $3, 'ec2', $4, $5, $6, $6)
	`, uuid.New(), userID, projectID, string(blob), access, time.Now()); err != nil {
		log.Error().Err(err).Str("operation", "create_ec2_credential").Str("user_id", userID).Msg("failed to store EC2 credential")
		common.SendError(c, common.NewInternalServerError("failed to create EC2 credential"))
		return
	}

	c.JSON(201, gin.H{"credential": ec2CredentialView(c, userID, projectID, access, secret)})
}

// ListEC2Credentials lists a user's EC2 credentials.
// GET /v3/users/:id/credentials/OS-EC2
func (svc *Service) ListEC2Credentials(c *gin.Context) {
	// The route's rule (self or admin) has passed; then the user's existence.
	userID := c.Param("id")
	if denyIfMalformedID(c, "user", userID) || svc.rowExistsOr404(c, userExistsQuery, "user", userID) {
		return
	}
	rows, err := svc.pool.Query(c.Request.Context(),
		`SELECT project_id, blob FROM credentials WHERE user_id = $1 AND type = 'ec2' ORDER BY created_at DESC`, userID)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_ec2_credentials").Msg("failed to list EC2 credentials")
		common.SendError(c, common.NewInternalServerError("failed to list EC2 credentials"))
		return
	}
	defer rows.Close()

	creds := []gin.H{}
	for rows.Next() {
		var projectID *string
		var blob string
		if err := rows.Scan(&projectID, &blob); err != nil {
			log.Warn().Err(err).Str("operation", "ListEC2Credentials").Msg("failed to scan row")
			continue
		}
		var b ec2Blob
		if json.Unmarshal([]byte(blob), &b) != nil {
			continue
		}
		tid := b.TenantID
		if projectID != nil {
			tid = *projectID
		}
		creds = append(creds, ec2CredentialView(c, userID, tid, b.Access, b.Secret))
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("ec2 cred list: rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(200, gin.H{"credentials": creds})
}

// GetEC2Credential returns one EC2 credential by access key.
// GET /v3/users/:id/credentials/OS-EC2/:access
func (svc *Service) GetEC2Credential(c *gin.Context) {
	cred, ok := svc.lookupEC2Credential(c, c.Param("access"))
	if !ok {
		return
	}
	var b ec2Blob
	_ = json.Unmarshal([]byte(cred.blob), &b)
	tid := b.TenantID
	if cred.projectID != nil {
		tid = *cred.projectID
	}
	c.JSON(200, gin.H{"credential": ec2CredentialView(c, cred.userID, tid, b.Access, b.Secret)})
}

// DeleteEC2Credential revokes an EC2 credential (deletes the row).
// DELETE /v3/users/:id/credentials/OS-EC2/:access
func (svc *Service) DeleteEC2Credential(c *gin.Context) {
	access := c.Param("access")
	cred, ok := svc.lookupEC2Credential(c, access)
	if !ok {
		return
	}

	res, err := svc.pool.Exec(c.Request.Context(),
		`DELETE FROM credentials WHERE user_id = $1 AND access_key = $2 AND type = 'ec2'`, cred.userID, access)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_ec2_credential").Msg("failed to delete EC2 credential")
		common.SendError(c, common.NewInternalServerError("failed to delete EC2 credential"))
		return
	}
	if res.RowsAffected() == 0 {
		common.SendError(c, common.NewIdentityNotFoundError("credential", ec2CredentialID(access)))
		return
	}
	c.Status(204)
}
