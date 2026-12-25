package keystone

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// Service handles Keystone API endpoints
type Service struct {
	pool        database.DB
	release     apiversion.Release // the OpenStack release the API presents (SPEC-036)
	authService *AuthService
	// enforcer is Identity's policy (policy.go); routes is the route record RegisterRoutes builds,
	// every route with its rule.
	enforcer common.Enforcer
	routes   *common.Router
}

// NewService creates a new Keystone service
// release is the OpenStack release the API presents (SPEC-036); the version documents read it.
func NewService(pool database.DB, release apiversion.Release, authService *AuthService) *Service {
	return &Service{
		pool:        pool,
		release:     release,
		authService: authService,
		enforcer:    newEnforcer(),
	}
}

// RegisterRoutes registers Identity's routes, each with the upstream rule its contract names and when
// it is checked (contracts/identity-policy.md, SPEC-039 R4): before the handler, or by the handler
// after its body or query check or its lookup, or never. A route with a body checks it first: a body
// the schema refuses answers 400 before any rule, as upstream's request_body_schema runs before
// enforce_call. Version documents, token issue and the password change need no token;
// every other route sits behind authMiddleware, so an unauthenticated call answers 401 before any
// rule. readBody is the bounded body read of oslo's sizelimit, which upstream runs when Flask reads
// the body, after its authentication middleware: at once on the routes that need no token, right
// after authMiddleware on the others.
func (svc *Service) RegisterRoutes(r *gin.RouterGroup, authMiddleware, readBody gin.HandlerFunc) {
	// Keystone's error envelope is {"error": {...}} (see
	// common/identity_errors.go): keystoneauth1 — the client behind every
	// identity command — parses only that shape, and every other body
	// degrades to "Unrecognized schema in response body." Marked once here so
	// every route below, plus the auth middleware and panic recovery inside,
	// renders it.
	r.Use(common.MarkIdentityErrors)
	p := common.Routes(r, svc.enforcer)
	svc.routes = p
	const (
		before      = common.Before
		afterLookup = common.AfterLookup
		unenforced  = common.Unenforced
	)
	none := common.Rule{}

	// Version discovery, token issue (the body's credentials authenticate it) and the password
	// change (the original password authorizes it): no token.
	open := p.Group("", readBody)
	open.GET("/", none, unenforced, svc.GetVersions)
	v3 := open.Group("/v3")
	v3.GET("", none, unenforced, svc.GetVersion)
	v3.POST("/auth/tokens", none, unenforced, svc.AuthenticateToken)
	v3.POST("/users/:id/password", none, unenforced, canonicalizeUUIDParams, svc.ChangePassword)
	// The projects a token's user may scope to; the handler reads the token itself.
	v3.GET("/auth/projects", ruleGetAuthProjects, before, svc.ListAuthProjects)

	// Every other route requires authentication. Well-formed UUID path params are canonicalized
	// after it, so uppercase and compact UUIDs match on SQLite's text columns, while malformed ones
	// are left for the handler: where the rule comes before the 404, a caller the rule refuses gets
	// 403 for a malformed id too.
	mgmt := p.Group("/v3", authMiddleware, readBody, canonicalizeUUIDParams)

	// Token validation and revocation: the subject token is validated first (404), then the rule
	// binds to its user. S3/EC2 signature validation for Ceph RGW (rgw s3 auth use keystone): RGW
	// calls it with its own token, which must be an administrator's or a service's; the signature is
	// checked after the rule (SPEC-014 FR-006).
	mgmt.GET("/auth/tokens", ruleValidateToken, afterLookup, svc.ValidateToken)
	mgmt.DELETE("/auth/tokens", ruleRevokeToken, afterLookup, svc.RevokeToken)
	mgmt.POST("/s3tokens", ruleS3TokensValidate, before, svc.S3Tokens)
	mgmt.POST("/ec2tokens", ruleEC2TokensValidate, before, svc.EC2Tokens)

	// Malformed UUID path ids get a Keystone-verbatim 404 before the handler on `val`. Only routes
	// without ids, or whose lookup comes before the rule, sit there; the others validate their ids
	// in-handler after the rule (cloud-storage#515).
	val := mgmt.Group("", uuidParamMiddleware)
	// Rules bound to the user, project or domain the path names.
	user := mgmt.On(urlUser)
	project := mgmt.On(urlProject)
	domain := mgmt.On(svc.urlDomain)

	// Users.
	val.GET("/users", ruleListUsers, before, svc.ListUsers)
	val.POST("/users", ruleCreateUser, afterLookup, svc.CreateUser)
	user.GET("/users/:id", ruleGetUser, before, svc.GetUser)
	mgmt.PATCH("/users/:id", ruleUpdateUser, afterLookup, svc.UpdateUser)
	mgmt.DELETE("/users/:id", ruleDeleteUser, before, svc.DeleteUser)
	user.GET("/users/:id/projects", ruleListUserProjects, before, svc.GetUserProjects)
	user.GET("/users/:id/groups", ruleListGroupsForUser, before, svc.GetUserGroups)
	// Revoke every token of a user (Hibiscus): registered only where the release has it, so
	// previous answers the path as one it does not have (SPEC-037 FR-009, FR-014).
	if svc.release.Identity.UserTokens {
		user.DELETE("/users/:id/tokens", ruleRevokeTokensForUser, before, svc.RevokeUserTokens)
	}

	// Application credentials. Create is the user's alone, the administrator included; show and
	// delete bind to the credential's owner, looked up first.
	mgmt.POST("/users/:id/application_credentials", ruleCreateAppCredential, afterLookup, svc.CreateApplicationCredential)
	user.GET("/users/:id/application_credentials", ruleListAppCredentials, before, svc.ListApplicationCredentials)
	mgmt.GET("/users/:id/application_credentials/:cred_id", ruleGetAppCredential, afterLookup, svc.GetApplicationCredential)
	mgmt.DELETE("/users/:id/application_credentials/:cred_id", ruleDeleteAppCredential, afterLookup, svc.DeleteApplicationCredential)

	// EC2/S3 credentials (SPEC-014 FR-005). Show and delete look the credential up by its access
	// key first (404), then bind to its owner.
	user.POST("/users/:id/credentials/OS-EC2", ruleEC2CreateCredential, before, svc.CreateEC2Credential)
	user.GET("/users/:id/credentials/OS-EC2", ruleEC2ListCredentials, before, svc.ListEC2Credentials)
	mgmt.GET("/users/:id/credentials/OS-EC2/:access", ruleEC2GetCredential, afterLookup, svc.GetEC2Credential)
	mgmt.DELETE("/users/:id/credentials/OS-EC2/:access", ruleEC2DeleteCredential, afterLookup, svc.DeleteEC2Credential)

	// Projects (role assignments must come before /projects/:id to avoid conflicts). The grant
	// routes look up their role, user and project first, malformed ids included and in upstream's
	// order (grantTargetsOr404, 404), then check the rule.
	val.GET("/projects", ruleListProjects, before, svc.ListProjects)
	val.POST("/projects", ruleCreateProject, afterLookup, svc.CreateProject)
	mgmt.PUT("/projects/:id/users/:user_id/roles/:role_id", ruleCreateGrant, afterLookup, svc.AssignRole)
	mgmt.DELETE("/projects/:id/users/:user_id/roles/:role_id", ruleRevokeGrant, afterLookup, svc.UnassignRole)
	mgmt.GET("/projects/:id/users/:user_id/roles", ruleListGrants, afterLookup, svc.ListUserProjectRoles)
	mgmt.GET("/projects/:id/users/:user_id/roles/:role_id", ruleCheckGrant, afterLookup, svc.CheckRoleAssignment)
	project.GET("/projects/:id", ruleGetProject, before, svc.GetProject)
	mgmt.PATCH("/projects/:id", ruleUpdateProject, afterLookup, svc.UpdateProject)
	mgmt.DELETE("/projects/:id", ruleDeleteProject, before, svc.DeleteProject)

	// Groups. Delete looks the group up first (404).
	val.GET("/groups", ruleListGroups, before, svc.ListGroups)
	val.POST("/groups", ruleCreateGroup, afterLookup, svc.CreateGroup)
	mgmt.GET("/groups/:id", ruleGetGroup, before, svc.GetGroup)
	mgmt.PATCH("/groups/:id", ruleUpdateGroup, afterLookup, svc.UpdateGroup)
	val.DELETE("/groups/:id", ruleDeleteGroup, afterLookup, svc.DeleteGroup)
	mgmt.GET("/groups/:id/users", ruleListUsersInGroup, before, svc.ListGroupUsers)
	mgmt.PUT("/groups/:id/users/:user_id", ruleAddUserToGroup, before, svc.AddUserToGroup)
	mgmt.DELETE("/groups/:id/users/:user_id", ruleRemoveUserFromGroup, before, svc.RemoveUserFromGroup)

	// Roles. The list and create check identity:list_domain_roles / create_domain_role in their
	// rule's place for a domain. Show, update and delete look the role up first (404); a manager may
	// read the roles it manages.
	val.GET("/roles", ruleListRoles, afterLookup, svc.ListRoles)
	val.POST("/roles", ruleCreateRole, afterLookup, svc.CreateRole)
	val.GET("/roles/:id", ruleGetRole, afterLookup, svc.GetRole)
	val.PATCH("/roles/:id", ruleUpdateRole, afterLookup, svc.UpdateRole)
	val.DELETE("/roles/:id", ruleDeleteRole, afterLookup, svc.DeleteRole)

	// Role Assignments: identity:list_role_assignments_for_tree in the rule's place with
	// ?include_subtree, after its project's lookup.
	val.GET("/role_assignments", ruleListRoleAssignments, afterLookup, svc.ListRoleAssignments)

	// Domains.
	//
	// GET /domains/:id sits on `mgmt` rather than `val` so it can resolve the
	// `default` alias: the uuid middleware would answer 404 for it before the handler
	// ran. Standard clients resolve a `--domain` argument client-side by retrieving
	// the domain first, so without this the alias works only via a client fallback
	// that a future client version may drop (SPEC-022 FR-001a). Its rule binds to the
	// resolved domain, which a member of a project in it may read.
	//
	// Update and delete look the domain up first (404), on `val`.
	val.GET("/domains", ruleListDomains, before, svc.ListDomains)
	val.POST("/domains", ruleCreateDomain, afterLookup, svc.CreateDomain)
	domain.GET("/domains/:id", ruleGetDomain, before, svc.GetDomain)
	val.PATCH("/domains/:id", ruleUpdateDomain, afterLookup, svc.UpdateDomain)
	val.DELETE("/domains/:id", ruleDeleteDomain, afterLookup, svc.DeleteDomain)
	mgmt.GET("/domains/:id/config", ruleGetDomainConfig, before, svc.GetDomainConfig)

	// Services (catalog management).
	val.GET("/services", ruleListServices, before, svc.ListServices)
	val.POST("/services", ruleCreateService, afterLookup, svc.CreateService)
	mgmt.GET("/services/:id", ruleGetService, before, svc.GetService)
	mgmt.PATCH("/services/:id", ruleUpdateService, afterLookup, svc.UpdateService)
	mgmt.DELETE("/services/:id", ruleDeleteService, before, svc.DeleteService)

	// Endpoints.
	val.GET("/endpoints", ruleListEndpoints, before, svc.ListEndpoints)
	val.POST("/endpoints", ruleCreateEndpoint, afterLookup, svc.CreateEndpoint)
	mgmt.DELETE("/endpoints/:id", ruleDeleteEndpoint, before, svc.DeleteEndpoint)

	// Credentials. The list is every caller's own rows (an administrator's: all); create binds to
	// the body's user; show, update and delete to the stored credential's owner, a missing one
	// failing every check but the administrator's, who then gets the 404.
	val.GET("/credentials", ruleListCredentials, before, svc.ListCredentials)
	val.POST("/credentials", ruleCreateCredential, afterLookup, svc.CreateCredential)
	mgmt.GET("/credentials/:id", ruleGetCredential, afterLookup, svc.GetCredential)
	mgmt.PATCH("/credentials/:id", ruleUpdateCredential, afterLookup, svc.UpdateCredential)
	mgmt.DELETE("/credentials/:id", ruleDeleteCredential, afterLookup, svc.DeleteCredential)
}

// GetVersions is the root version document (GET /): the one version the selected release presents.
func (svc *Service) GetVersions(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"versions": gin.H{
			"values": []gin.H{{
				"id":     svc.release.Identity.ID,
				"status": svc.release.Identity.Status,
				"links": []gin.H{
					{"rel": "self", "href": identityBaseURL(c) + "/v3"},
				},
			}},
		},
	})
}

// GetVersion returns Keystone API version info
func (svc *Service) GetVersion(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"version": gin.H{
			"id":     svc.release.Identity.ID,
			"status": svc.release.Identity.Status,
			"links": []gin.H{
				{
					"rel":  "self",
					"href": identityBaseURL(c) + "/v3",
				},
			},
			"media-types": []gin.H{
				{
					"base": "application/json",
					"type": "application/vnd.openstack.identity-v3+json",
				},
			},
		},
	})
}

// unsupportedScope reports the refusal a scope warrants, or nil when the scope
// is one Lightstack supports (SPEC-023 FR-009 – FR-014).
//
// Two scope kinds exist and only two: project-scoped and explicitly unscoped. A
// top-level domain scope is refused because role_assignments binds a user to a
// role within a PROJECT, so there is no domain-level grant to read and nothing a
// domain-scoped token could authorize. Any other scope — a string other than
// "unscoped", or a kind such as system or OS-TRUST:trust — is refused too
// (FR-010, FR-011) rather than dropped.
//
// This is a function rather than an inline branch in AuthenticateToken because
// the SUPPORTED forms cannot be asserted through the route: they fall through to
// password or token authentication, which needs a live database. A test that has
// to reach one is not testing this decision. The refusals still go through the
// real route — they return before the fork and touch nothing.
//
// Placed here rather than in ScopeField.UnmarshalJSON because a decode error
// surfaces as "invalid request body: ...", which conflates an unsupported scope
// with malformed JSON and buries the reason.
//
// Note what is NOT resolved: the domain reference is never looked up. That is
// deliberate and is what makes the refusal identical for a domain that exists,
// one that does not, one the caller holds no role in, and a malformed identifier
// — so the answer discloses nothing about which domains exist (FR-014). It also
// means a malformed reference cannot reach a uuid-typed column and surface as a
// 500.
func unsupportedScope(scope *ScopeField) *common.OpenStackError {
	if scope == nil {
		return nil
	}
	if scope.Unsupported != nil {
		return common.NewBadRequestError(fmt.Sprintf(
			"scope %q is not supported; use a project scope or an unscoped token", *scope.Unsupported))
	}
	// scope.Domain is the TOP-LEVEL domain scope, emphatically not the
	// scope.project.domain qualifier every real client sends — that lives on
	// scope.Project and is untouched here.
	if scope.Domain == nil {
		return nil
	}
	if scope.Project != nil {
		return common.NewBadRequestError(
			"scope may name either a project or a domain, not both")
	}
	// 400, not 401: the credentials may be perfectly good. A caller must be able
	// to tell "what you asked for is unsupported" from "who you are is wrong"
	// (FR-013) — the previous behaviour was a 201 carrying neither the scope
	// asked for nor any roles, which told them nothing at all.
	return common.NewBadRequestError(
		"domain-scoped tokens are not supported; use a project scope or an unscoped token")
}

// AuthenticateToken handles token authentication (POST /v3/auth/tokens)
func (svc *Service) AuthenticateToken(c *gin.Context) {
	var req AuthRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		log.Debug().Err(err).Str("path", c.Request.URL.Path).Msg("auth request parse failed")
		common.SendError(c, common.NewBadRequestError("invalid request body: "+err.Error()))
		return
	}

	// Refuse an unsupported scope ONCE, here, before the password/token fork
	// below (SPEC-023 FR-009 – FR-014).
	//
	// Placed before the fork rather than in each authenticate path because FR-016
	// requires the two to agree — one check satisfies that by construction, and
	// those paths already carry duplicated scope logic that has drifted once.
	if osErr := unsupportedScope(req.Auth.Scope); osErr != nil {
		common.SendError(c, osErr)
		return
	}

	// Determine authentication method
	var resp *AuthResponse
	var tokenString string
	var err error

	if req.Auth.Identity.Token != nil && req.Auth.Identity.Token.ID != "" {
		// Token-based authentication (re-scoping)
		resp, tokenString, err = svc.authService.AuthenticateToken(c.Request.Context(), &req, c.Request.Host)
	} else if req.Auth.Identity.Password != nil {
		// Password-based authentication
		resp, tokenString, err = svc.authService.AuthenticatePassword(c.Request.Context(), &req, c.Request.Host)
	} else {
		common.SendError(c, common.NewBadRequestError("password or token authentication required"))
		return
	}

	if err != nil {
		if osErr, ok := err.(*common.OpenStackError); ok {
			common.SendError(c, osErr)
			return
		}
		log.Error().Err(err).Str("operation", "authenticate").Msg("Authentication failed")
		common.SendError(c, common.NewInternalServerError("authentication failed"))
		return
	}

	// Return token in X-Subject-Token header
	c.Header("X-Subject-Token", tokenString)
	c.JSON(http.StatusCreated, resp)
}

// ValidateToken validates a token (GET /v3/auth/tokens). Upstream's order: the subject token is
// validated (404 when it does not), then identity:validate_token binds to its user — the caller's own
// token, or any to an administrator or a service.
func (svc *Service) ValidateToken(c *gin.Context) {
	claims, ok := svc.subjectClaims(c)
	if !ok || !svc.authorize(c, userTarget(claims.UserID)) {
		return
	}

	// Return the standard Keystone v3 token envelope — the same shape as the
	// POST /v3/auth/tokens responses. Ceph RGW validates every user token via
	// this endpoint and parses the response with
	// rgw::keystone::TokenEnvelope::decode_json (src/rgw/rgw_keystone.cc),
	// whose mandatory fields are user{id,name}, expires_at, roles[]{name} and
	// project{id,name}; the old flat {"project_id", roles: [string]} shape was
	// unparseable by RGW and standard clients (gophercloud tokens.Get).
	c.JSON(http.StatusOK, svc.authService.BuildTokenResponse(c.Request.Context(), claims, c.Request.Host))
}

// RevokeToken revokes a token (DELETE /v3/auth/tokens)
func (svc *Service) RevokeToken(c *gin.Context) {
	// Upstream validates the subject token and answers 404 when it names
	// nothing revocable, then checks identity:revoke_token on its user. The
	// revocation is an event in the shared database, so every instance rejects
	// the token immediately after this endpoint returns (SPEC-031, SPEC-037).
	claims, ok := svc.subjectClaims(c)
	if !ok || !svc.authorize(c, userTarget(claims.UserID)) {
		return
	}
	if err := svc.authService.revoke(c.Request.Context(), svc.revocationEvents(claims, c.Query("cascade"))...); err != nil {
		common.SendError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// subjectClaims returns the claims of the request's X-Subject-Token, for validation and revocation
// alike. A token that does not validate is one upstream cannot find: TokenNotFound, 404
// (token/provider.py validate_token). Otherwise it answers the request and returns false.
func (svc *Service) subjectClaims(c *gin.Context) (*TokenClaims, bool) {
	tokenString := c.GetHeader("X-Subject-Token")
	if tokenString == "" {
		common.SendError(c, common.NewBadRequestError("X-Subject-Token header required"))
		return nil, false
	}
	claims, err := svc.authService.ValidateTokenContext(c.Request.Context(), tokenString)
	var osErr *common.OpenStackError
	switch {
	case err == nil:
		return claims, true
	case !errors.As(err, &osErr):
		common.SendError(c, common.NewInternalServerError("failed to validate token"))
	case osErr.StatusCode == http.StatusUnauthorized:
		common.SendError(c, common.NewIdentityNotFoundError("token", "requested"))
	default:
		common.SendError(c, osErr)
	}
	return nil, false
}

// revocationEvents is what revoking claims writes: the token itself, and under a release with the
// cascade (Hibiscus) every token rooted at it, unless cascade reads false. A token in the middle of a
// chain is no descendant's root, so its chain event covers nothing more, as upstream's revoke_token
// says (SPEC-037 FR-004, FR-005).
func (svc *Service) revocationEvents(claims *TokenClaims, cascade string) []revocationEvent {
	own := claims.AuditIDs[0]
	events := []revocationEvent{{AuditID: own}}
	if svc.release.Identity.CascadeRevocation && cascadeRequested(cascade) {
		events = append(events, revocationEvent{AuditChainID: own})
	}
	return events
}

// cascadeRequested reads ?cascade as upstream's strutils.bool_from_string(v, default=True) does:
// its false strings, in any case and with surrounding space, select the one token; anything else,
// absent included, cascades (SPEC-037 R6).
func cascadeRequested(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "f", "false", "n", "no", "off":
		return false
	}
	return true
}

// ListAuthProjects lists projects available to the authenticated user (GET /v3/auth/projects).
// identity:get_auth_projects is any caller's; the handler authenticates the token itself.
func (svc *Service) ListAuthProjects(c *gin.Context) {
	// Extract user ID from token
	tokenString := c.GetHeader("X-Auth-Token")
	if tokenString == "" {
		tokenString = c.GetHeader("X-Subject-Token")
	}
	if tokenString == "" {
		common.SendError(c, common.NewUnauthorizedError("authentication required"))
		return
	}

	claims, err := svc.authService.ValidateTokenContext(c.Request.Context(), tokenString)
	if err != nil {
		var osErr *common.OpenStackError
		if errors.As(err, &osErr) && osErr.StatusCode != http.StatusUnauthorized {
			common.SendError(c, osErr)
		} else {
			common.SendError(c, common.NewUnauthorizedError("invalid token"))
		}
		return
	}

	// Query projects the user has access to
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT DISTINCT p.id, p.name, p.description, p.enabled, p.domain_id, d.name as domain_name
		FROM projects p
		JOIN role_assignments ra ON ra.project_id = p.id
		LEFT JOIN domains d ON p.domain_id = d.id
		WHERE ra.user_id = $1 AND p.enabled = true
		ORDER BY p.name
	`, claims.UserID)

	if err != nil {
		log.Error().Err(err).Str("operation", "list_auth_projects").Str("user_id", claims.UserID).Msg("Failed to query auth projects")
		common.SendError(c, common.NewInternalServerError("failed to query projects"))
		return
	}
	defer rows.Close()

	projects := []gin.H{}
	for rows.Next() {
		var id, name string
		// Nullable columns, read as nullable for the reason ListProjects gives; the domain is
		// LEFT JOINed, so a project without one is listed rather than silently dropped.
		var description, domainID, domainName sql.NullString
		var enabled bool
		if err := rows.Scan(&id, &name, &description, &enabled, &domainID, &domainName); err != nil {
			log.Warn().Err(err).Str("operation", "ListAuthProjects").Msg("failed to scan row")
			continue
		}

		projects = append(projects, gin.H{
			"id":          id,
			"name":        name,
			"description": common.NullString(description),
			"enabled":     enabled,
			"domain_id":   domainID.String,
			"links":       identityLink(c, "projects", id),
			"domain": gin.H{
				"id":   domainID.String,
				"name": domainName.String,
			},
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"projects": projects})
}

// ListUsers lists all users
func (svc *Service) ListUsers(c *gin.Context) {
	var f listFilter
	f.eq(c, "name", "name")
	f.eqDomain(c, "domain_id", "domain_id")
	f.eqBool(c, "enabled", "enabled")
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT id, name, enabled, domain_id, email, description FROM users"+f.Where()+" ORDER BY name", f.Args()...,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_users").Msg("Failed to query users")
		common.SendError(c, common.NewInternalServerError("failed to list users"))
		return
	}
	defer rows.Close()

	users := []gin.H{}
	for rows.Next() {
		var id, name, domainID string
		var enabled bool
		// email and description are nullable; scanning them into plain
		// strings would turn a user without either into a 500 for the whole
		// collection (SPEC-031: both were also missing from the response
		// entirely, so 'user show' printed email: null for a user created
		// with one).
		var email, description sql.NullString
		if err := rows.Scan(&id, &name, &enabled, &domainID, &email, &description); err != nil {
			log.Error().Err(err).Str("operation", "list_users_scan").Msg("Failed to scan user row")
			common.SendError(c, common.NewInternalServerError("failed to read users"))
			return
		}
		users = append(users, gin.H{
			"id":          id,
			"name":        name,
			"enabled":     enabled,
			"domain_id":   domainID,
			"email":       common.NullString(email),
			"description": common.NullString(description),
			"links":       identityLink(c, "users", id),
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"users": users})
}

// GetUser returns a single user
func (svc *Service) GetUser(c *gin.Context) {
	userID := c.Param("id")
	// The route's rule (self or admin) has passed; validate the id after it (#515).
	if denyIfMalformedID(c, "user", userID) {
		return
	}

	var id, name, domainID string
	var enabled bool
	// Nullable for the same reason as in ListUsers; SPEC-031: they were
	// dropped entirely from the show response.
	var email, description sql.NullString
	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT id, name, enabled, domain_id, email, description FROM users WHERE id = $1",
		userID,
	).Scan(&id, &name, &enabled, &domainID, &email, &description)

	if err != nil {
		notFoundOr500(c, err, "user", userID)
		return
	}

	c.JSON(http.StatusOK, gin.H{"user": gin.H{
		"id":          id,
		"name":        name,
		"enabled":     enabled,
		"domain_id":   domainID,
		"email":       common.NullString(email),
		"description": common.NullString(description),
		"links":       identityLink(c, "users", id),
	}})
}

// ListProjects lists all projects
func (svc *Service) ListProjects(c *gin.Context) {
	var f listFilter
	f.eq(c, "name", "name")
	f.eqDomain(c, "domain_id", "domain_id")
	// There is no project hierarchy, so every project is top-level, and upstream
	// gives a top-level project its domain as parent (keystone/resource/core.py).
	// A parent is therefore a domain; a project id names no parent and matches
	// nothing.
	f.eqDomain(c, "parent_id", "domain_id")
	f.eqBool(c, "enabled", "enabled")
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT id, name, description, enabled, domain_id FROM projects"+f.Where()+" ORDER BY name", f.Args()...,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_projects").Msg("Failed to query projects")
		common.SendError(c, common.NewInternalServerError("failed to query projects"))
		return
	}
	defer rows.Close()

	projects := []gin.H{}
	for rows.Next() {
		var id, name string
		// description and domain_id are NULLABLE in the schema, so scanning them
		// into plain strings turns a legitimate row into a 500 for the whole
		// collection — one project without a domain made GET /v3/projects fail
		// entirely. Read them as nullable and render the zero value.
		var description, domainID sql.NullString
		var enabled bool
		if err := rows.Scan(&id, &name, &description, &enabled, &domainID); err != nil {
			log.Error().Err(err).Str("operation", "list_projects_scan").Msg("Failed to scan project row")
			common.SendError(c, common.NewInternalServerError("failed to read projects"))
			return
		}
		// .String, not the NullString itself — marshalling the struct would emit
		// {"String":"","Valid":false} and change the response shape for every
		// client.
		projects = append(projects, gin.H{
			"id":          id,
			"name":        name,
			"description": common.NullString(description),
			"enabled":     enabled,
			"domain_id":   domainID.String,
			"links":       identityLink(c, "projects", id),
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"projects": projects})
}

// identityLink builds the links object every identity resource carries.
//
// python-openstackclient 6.x does an unconditional _info.pop('links') before
// rendering, so a resource without this field aborts the command with a bare 'links'
// and exit 1 — that is cloud-storage#547 B16, and it hits `project show`, `user show`
// and `role show`. A 10.x client tolerates the omission, so whether Lightstack looks
// functional depended on which client was first on PATH.
//
// Routed through common.BaseURL rather than concatenated by hand: several of these
// links already existed but were built as `c.Request.Host + "/v3/..."`, which has no
// scheme and is therefore not a resolvable URL (SPEC-025 FR-007, FR-012). One helper
// so the rule cannot drift between the eleven places that need it.
func identityLink(c *gin.Context, collection, id string) gin.H {
	return gin.H{"self": identityBaseURL(c) + "/v3/" + collection + "/" + id}
}

// defaultIdentityPort is Identity's port for a request that arrived on no listener (a test's
// recorder).
const defaultIdentityPort = 35357

// identityBaseURL is the base of Identity's own links: common.BaseURL at the port of the listener
// the request arrived on, which is keystone.port whatever it is configured to. Like BaseURL it
// tolerates a missing request.
func identityBaseURL(c *gin.Context) string {
	port := defaultIdentityPort
	if c != nil && c.Request != nil {
		if addr, ok := c.Request.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
			port = addr.Port
		}
	}
	return common.BaseURL(c, port)
}

// GetProject returns a single project
func (svc *Service) GetProject(c *gin.Context) {
	projectID := c.Param("id")

	// The route's rule has passed; validate the ids after it so 403 precedes the 404 (#515).
	if denyIfMalformedID(c, "project", projectID) {
		return
	}

	var id, name string
	var description, domainID sql.NullString // nullable, as in ListProjects
	var enabled bool
	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT id, name, description, enabled, domain_id FROM projects WHERE id = $1",
		projectID,
	).Scan(&id, &name, &description, &enabled, &domainID)

	if err != nil {
		notFoundOr500(c, err, "project", projectID)
		return
	}

	c.JSON(http.StatusOK, gin.H{"project": gin.H{
		"id":          id,
		"name":        name,
		"description": common.NullString(description),
		"enabled":     enabled,
		"domain_id":   domainID.String,
		"links":       identityLink(c, "projects", id),
	}})
}

// CreateProject handles POST /v3/projects
func (svc *Service) CreateProject(c *gin.Context) {
	var req struct {
		Project struct {
			Name        string `json:"name" binding:"required"`
			Description string `json:"description"`
			DomainID    string `json:"domain_id"`
			Enabled     *bool  `json:"enabled"`
		} `json:"project" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	if !svc.authorize(c, common.Target{}) {
		return
	}

	// Resolve the domain reference before persisting anything, so a request naming a
	// domain that does not exist is refused rather than half-applied. An omitted
	// reference and the `default` alias both resolve the Default domain by name; a
	// UUID resolves directly. Passing the raw value into the `uuid`-typed domain_id
	// column is what used to make `domain_id: "default"` — what every OpenStack client
	// sends — a generic 500 (cloud-storage#545 B5/P1, FR-001..FR-003).
	domainID, outcome := resolveDomainRef(c.Request.Context(), svc.pool, req.Project.DomainID, enabledDomainsOnly)
	switch outcome {
	case domainNotFound:
		common.SendError(c, common.NewBadRequestError("specified domain not found or disabled"))
		return
	case domainQueryFailed:
		common.SendError(c, common.NewInternalServerError("failed to resolve domain"))
		return
	}

	// Default enabled to true if not specified
	enabled := true
	if req.Project.Enabled != nil {
		enabled = *req.Project.Enabled
	}

	// Generate new project ID
	projectID := uuid.New().String()
	now := time.Now()

	// Insert into database
	_, err := svc.pool.Exec(c.Request.Context(),
		`INSERT INTO projects (id, name, description, domain_id, enabled, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		projectID, req.Project.Name, req.Project.Description, domainID, enabled, now, now,
	)
	if err != nil {
		// projects.name is UNIQUE, and the violation used to surface as a generic 500.
		// Report the collision for what it is, the way CreateUser already does for
		// users_name_key. Detected by SQLSTATE rather than by matching the error text
		// (FR-004).
		if database.IsUniqueViolation(err) {
			common.SendError(c, common.NewConflictError("project with name '"+req.Project.Name+"' already exists"))
			return
		}
		log.Error().Err(err).Str("operation", "create_project").Msg("Failed to create project")
		common.SendError(c, common.NewInternalServerError("failed to create project"))
		return
	}

	c.JSON(http.StatusCreated, gin.H{"project": gin.H{
		"id":          projectID,
		"name":        req.Project.Name,
		"description": req.Project.Description,
		"domain_id":   domainID,
		"enabled":     enabled,
		"links":       identityLink(c, "projects", projectID),
	}})
}

// UpdateProject handles PATCH /v3/projects/:id
func (svc *Service) UpdateProject(c *gin.Context) {
	projectID := c.Param("id")

	var req struct {
		Project struct {
			Name        *string `json:"name"`
			Description *string `json:"description"`
			Enabled     *bool   `json:"enabled"`
		} `json:"project" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	// Upstream's order: the body, then the rule, then the project (#515: 403 precedes the 404).
	if !svc.authorize(c, urlProject(c)) || denyIfMalformedID(c, "project", projectID) {
		return
	}

	// Build dynamic update query
	u := &common.SQLUpdate{}

	if req.Project.Name != nil {
		u.Set("name", *req.Project.Name)
	}
	if req.Project.Description != nil {
		u.Set("description", *req.Project.Description)
	}
	if req.Project.Enabled != nil {
		u.Set("enabled", *req.Project.Enabled)
	}

	if u.Empty() {
		common.SendError(c, common.NewBadRequestError("no fields to update"))
		return
	}

	u.SetExpr("updated_at = NOW()")

	// One statement, not an UPDATE followed by a SELECT: the UPDATE both resolves
	// existence and hands back the row it wrote, so there is no window in which a
	// concurrent DELETE can make a successful PATCH look like a 404. RETURNING lists
	// every column the response needs, because a partial PATCH must still echo the
	// columns it did not touch (upstream Keystone returns the whole project). A miss
	// is database.ErrNoRows, which notFoundOr500 maps to the verbatim 404.
	query := "UPDATE projects SET " + u.Assignments() +
		" WHERE id = " + u.Arg(projectID) +
		" RETURNING name, description, domain_id, enabled"

	var name string
	var description, domainID sql.NullString // nullable, as in ListProjects
	var enabled bool
	err := svc.pool.QueryRow(c.Request.Context(), query, u.Args()...).
		Scan(&name, &description, &domainID, &enabled)
	if err != nil {
		notFoundOr500(c, err, "project", projectID)
		return
	}

	c.JSON(http.StatusOK, gin.H{"project": gin.H{
		"id":          projectID,
		"name":        name,
		"description": common.NullString(description),
		"domain_id":   domainID.String,
		"enabled":     enabled,
		"links":       identityLink(c, "projects", projectID),
	}})
}

// DeleteProject handles DELETE /v3/projects/:id
func (svc *Service) DeleteProject(c *gin.Context) {
	projectID := c.Param("id")

	// The route's rule has passed; validate the ids after it so 403 precedes the 404 (#515).
	if denyIfMalformedID(c, "project", projectID) {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM projects WHERE id = $1",
		projectID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_project").Str("project_id", projectID).Msg("Failed to delete project")
		common.SendError(c, common.NewInternalServerError("failed to delete project"))
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		common.SendError(c, common.NewIdentityNotFoundError("project", projectID))
		return
	}

	c.Status(http.StatusNoContent)
}

// ListRoles lists all roles
func (svc *Service) ListRoles(c *gin.Context) {
	// A domain's roles are identity:list_domain_roles' (roles.py:46-60).
	if !svc.authorizeSub(c, common.Target{}, ruleListDomainRoles, c.Query("domain_id") != "") {
		return
	}
	var f listFilter
	f.eq(c, "name", "name")
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT id, name FROM roles"+f.Where()+" ORDER BY name", f.Args()...,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_roles").Msg("Failed to query roles")
		common.SendError(c, common.NewInternalServerError("failed to query roles"))
		return
	}
	defer rows.Close()

	roles := []gin.H{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			log.Error().Err(err).Str("operation", "list_roles_scan").Msg("Failed to scan role row")
			common.SendError(c, common.NewInternalServerError("failed to read roles"))
			return
		}
		roles = append(roles, gin.H{
			"id":    id,
			"name":  name,
			"links": identityLink(c, "roles", id),
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

// GetRole handles GET /v3/roles/:id
func (svc *Service) GetRole(c *gin.Context) {
	roleID := c.Param("id")

	// Upstream's order: the role is looked up (404), then identity:get_role binds to its name — a
	// manager may read the roles it manages.
	var id, name string
	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT id, name FROM roles WHERE id = $1",
		roleID,
	).Scan(&id, &name)

	if err != nil {
		notFoundOr500(c, err, "role", roleID)
		return
	}
	if !svc.authorize(c, common.Target{Role: name}) {
		return
	}

	c.JSON(http.StatusOK, gin.H{"role": gin.H{
		"id":    id,
		"name":  name,
		"links": identityLink(c, "roles", id),
	}})
}

// CreateRole handles POST /v3/roles
func (svc *Service) CreateRole(c *gin.Context) {
	var req struct {
		Role struct {
			Name     string `json:"name" binding:"required"`
			DomainID string `json:"domain_id"`
		} `json:"role" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	// A role of a domain is identity:create_domain_role's (roles.py:76-88).
	if !svc.authorizeSub(c, common.Target{}, ruleCreateDomainRole, req.Role.DomainID != "") {
		return
	}

	// Generate new role ID
	roleID := uuid.New().String()
	now := time.Now()

	// Insert into database (domain_id support can be added later via migration)
	_, err := svc.pool.Exec(c.Request.Context(),
		`INSERT INTO roles (id, name, created_at)
		 VALUES ($1, $2, $3)`,
		roleID, req.Role.Name, now,
	)
	if err != nil {
		// roles.name is UNIQUE; a duplicate is the caller's conflict, not a
		// server fault — upstream answers 409 (SPEC-031).
		if database.IsUniqueViolation(err) {
			common.SendError(c, common.NewConflictError("role already exists"))
			return
		}
		log.Error().Err(err).Str("operation", "create_role").Msg("Failed to create role")
		common.SendError(c, common.NewInternalServerError("failed to create role"))
		return
	}

	c.JSON(http.StatusCreated, gin.H{"role": gin.H{
		"id":    roleID,
		"name":  req.Role.Name,
		"links": identityLink(c, "roles", roleID),
	}})
}

// UpdateRole handles PATCH /v3/roles/:id
func (svc *Service) UpdateRole(c *gin.Context) {
	roleID := c.Param("id")

	var req struct {
		Role struct {
			Name *string `json:"name"`
		} `json:"role" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	// Upstream's order: the body, then the role is looked up (404), then the rule.
	if svc.rowExistsOr404(c, roleExistsQuery, "role", roleID) || !svc.authorize(c, common.Target{}) {
		return
	}

	// Build dynamic update query
	u := &common.SQLUpdate{}

	if req.Role.Name != nil {
		u.Set("name", *req.Role.Name)
	}

	if u.Empty() {
		common.SendError(c, common.NewBadRequestError("no fields to update"))
		return
	}

	// Single statement for the same reason as UpdateProject: the UPDATE resolves
	// existence and returns the row it wrote, so no write-then-read window remains.
	query := "UPDATE roles SET " + u.Assignments() + " WHERE id = " + u.Arg(roleID) + " RETURNING name"

	var name string
	err := svc.pool.QueryRow(c.Request.Context(), query, u.Args()...).Scan(&name)
	if err != nil {
		notFoundOr500(c, err, "role", roleID)
		return
	}

	c.JSON(http.StatusOK, gin.H{"role": gin.H{
		"id":    roleID,
		"name":  name,
		"links": identityLink(c, "roles", roleID),
	}})
}

// DeleteRole handles DELETE /v3/roles/:id
func (svc *Service) DeleteRole(c *gin.Context) {
	roleID := c.Param("id")

	// Upstream's order: the role is looked up (404), then the rule.
	if svc.rowExistsOr404(c, roleExistsQuery, "role", roleID) || !svc.authorize(c, common.Target{}) {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM roles WHERE id = $1",
		roleID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_role").Str("role_id", roleID).Msg("Failed to delete role")
		common.SendError(c, common.NewInternalServerError("failed to delete role"))
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		common.SendError(c, common.NewIdentityNotFoundError("role", roleID))
		return
	}

	c.Status(http.StatusNoContent)
}

// AssignRole handles PUT /v3/projects/:id/users/:user_id/roles/:role_id
func (svc *Service) AssignRole(c *gin.Context) {
	projectID := c.Param("id")
	userID := c.Param("user_id")
	roleID := c.Param("role_id")

	// Upstream's order: the role, user and project are looked up (404), then the rule. The foreign
	// keys prevent dangling assignments; the lookups preserve Keystone's resource-specific 404
	// instead of leaking a database error.
	if svc.grantTargetsOr404(c, projectID, userID, roleID) || !svc.authorize(c, common.Target{}) {
		return
	}

	// Insert role assignment (idempotent)
	_, err := svc.pool.Exec(c.Request.Context(),
		`INSERT INTO role_assignments (id, user_id, project_id, role_id, created_at)
		 VALUES (gen_random_uuid(), $1, $2, $3, NOW())
		 ON CONFLICT (user_id, project_id, role_id) DO NOTHING`,
		userID, projectID, roleID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "assign_role").Str("project_id", projectID).Str("user_id", userID).Str("role_id", roleID).Msg("Failed to assign role")
		common.SendError(c, common.NewInternalServerError("failed to assign role"))
		return
	}

	c.Status(http.StatusNoContent)
}

// UnassignRole handles DELETE /v3/projects/:id/users/:user_id/roles/:role_id
func (svc *Service) UnassignRole(c *gin.Context) {
	projectID := c.Param("id")
	userID := c.Param("user_id")
	roleID := c.Param("role_id")

	// Upstream's order: the role and project are looked up (404; a missing user is tolerated, as
	// upstream's revoke_grant does), then the rule.
	if svc.grantTargetsOr404(c, projectID, "", roleID) || !svc.authorize(c, common.Target{}) {
		return
	}

	// A malformed user id holds no assignment; it is not bound to the uuid column.
	if uuid.Validate(userID) != nil {
		common.SendError(c, common.NewRoleAssignmentNotFoundError(roleID, userID, projectID))
		return
	}
	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM role_assignments WHERE user_id = $1 AND project_id = $2 AND role_id = $3",
		userID, projectID, roleID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "unassign_role").Msg("Failed to unassign role")
		common.SendError(c, common.NewInternalServerError("failed to unassign role"))
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		common.SendError(c, common.NewRoleAssignmentNotFoundError(roleID, userID, projectID))
		return
	}

	c.Status(http.StatusNoContent)
}

// ListUserProjectRoles handles GET /v3/projects/:id/users/:user_id/roles
func (svc *Service) ListUserProjectRoles(c *gin.Context) {
	projectID := c.Param("id")
	userID := c.Param("user_id")

	// Upstream's order: the user and project are looked up (404), then the rule.
	if svc.grantTargetsOr404(c, projectID, userID, "") || !svc.authorize(c, common.Target{}) {
		return
	}

	rows, err := svc.pool.Query(c.Request.Context(),
		`SELECT r.id, r.name
		 FROM roles r
		 INNER JOIN role_assignments ra ON r.id = ra.role_id
		 WHERE ra.user_id = $1 AND ra.project_id = $2`,
		userID, projectID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_user_project_roles").Msg("Failed to query user project roles")
		common.SendError(c, common.NewInternalServerError("failed to query roles"))
		return
	}
	defer rows.Close()

	roles := []gin.H{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			log.Warn().Err(err).Str("operation", "ListUserProjectRoles").Msg("failed to scan row")
			continue
		}
		roles = append(roles, gin.H{
			"id":    id,
			"name":  name,
			"links": identityLink(c, "roles", id),
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

// CheckRoleAssignment handles GET /v3/projects/:id/users/:user_id/roles/:role_id
func (svc *Service) CheckRoleAssignment(c *gin.Context) {
	projectID := c.Param("id")
	userID := c.Param("user_id")
	roleID := c.Param("role_id")

	// Upstream's order: the role, user and project are looked up (404), then the rule.
	if svc.grantTargetsOr404(c, projectID, userID, roleID) || !svc.authorize(c, common.Target{}) {
		return
	}

	var exists bool
	err := svc.pool.QueryRow(c.Request.Context(),
		`SELECT EXISTS(
			SELECT 1 FROM role_assignments
			WHERE user_id = $1 AND project_id = $2 AND role_id = $3
		)`,
		userID, projectID, roleID,
	).Scan(&exists)

	if err != nil {
		log.Error().Err(err).Str("operation", "check_role_assignment").Msg("Failed to check role assignment")
		common.SendError(c, common.NewInternalServerError("failed to check role assignment"))
		return
	}

	if !exists {
		common.SendError(c, common.NewRoleAssignmentNotFoundError(roleID, userID, projectID))
		return
	}

	c.Status(http.StatusNoContent)
}

// authorizeAssignmentList checks the role-assignment listing's rule in upstream's order
// (role_assignments.py:45-50, :98-127): include_subtree needs scope.project.id (the query schema's
// dependentRequired, 400); a true include_subtree — any value but 0 — looks the project up (404) and
// checks identity:list_role_assignments_for_tree in the listing's rule's place.
func (svc *Service) authorizeAssignmentList(c *gin.Context) bool {
	q := c.Request.URL.Query()
	if q.Has("include_subtree") && !q.Has("scope.project.id") {
		common.SendError(c, common.NewBadRequestError("'scope.project.id' is a dependency of 'include_subtree'"))
		return false
	}
	forTree := q.Has("include_subtree") && q.Get("include_subtree") != "0"
	if project := q.Get("scope.project.id"); forTree && (denyIfMalformedID(c, "project", project) ||
		svc.rowExistsOr404(c, projectExistsQuery, "project", uuid.MustParse(project).String())) {
		return false
	}
	return svc.authorizeSub(c, common.Target{}, ruleListRoleAssignmentsForTree, forTree)
}

// ListRoleAssignments handles GET /v3/role_assignments. Lightstack's projects have no hierarchy, so
// a project's tree is the project.
func (svc *Service) ListRoleAssignments(c *gin.Context) {
	if !svc.authorizeAssignmentList(c) {
		return
	}
	// Canonical UUID filters preserve alternate spellings on both database backends.
	var f listFilter
	f.eqID(c, "user.id", "ra.user_id")
	f.eqID(c, "scope.project.id", "ra.project_id")
	f.eqID(c, "role.id", "ra.role_id")

	// include_names=true embeds entity names alongside the ids, the shape
	// upstream returns and the one `role assignment list --names` (and
	// openstacksdk's name-normalizing consumer) requires: user.name,
	// user.domain.{id,name}, scope.project.name, scope.project.domain.{id,name},
	// role.name. Without it only ids are emitted, as before (SPEC-031).
	includeNames := common.QueryFlag(c, "include_names")

	query := `SELECT ra.user_id, ra.project_id, ra.role_id, r.name
	          FROM role_assignments ra
	          INNER JOIN roles r ON ra.role_id = r.id`
	if includeNames {
		query = `SELECT ra.user_id, u.name, ud.id, ud.name,
		                ra.project_id, p.name, pd.id, pd.name,
		                ra.role_id, r.name
		         FROM role_assignments ra
		         INNER JOIN roles r ON ra.role_id = r.id
		         LEFT JOIN users u ON ra.user_id = u.id
		         LEFT JOIN domains ud ON u.domain_id = ud.id
		         LEFT JOIN projects p ON ra.project_id = p.id
		         LEFT JOIN domains pd ON p.domain_id = pd.id`
	}
	query += f.Where()

	rows, err := svc.pool.Query(c.Request.Context(), query, f.Args()...)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_role_assignments").Msg("Failed to query role assignments")
		common.SendError(c, common.NewInternalServerError("failed to list role assignments"))
		return
	}
	defer rows.Close()

	baseURL := identityBaseURL(c)
	assignments := []gin.H{}
	for rows.Next() {
		var uid, pid, rid, rname sql.NullString
		var uname, udomID, udomName, pname, pdomID, pdomName sql.NullString
		if includeNames {
			if err := rows.Scan(&uid, &uname, &udomID, &udomName,
				&pid, &pname, &pdomID, &pdomName, &rid, &rname); err != nil {
				log.Warn().Err(err).Msg("failed to scan role assignment row")
				continue
			}
		} else if err := rows.Scan(&uid, &pid, &rid, &rname); err != nil {
			log.Warn().Err(err).Msg("failed to scan role assignment row")
			continue
		}

		user := gin.H{"id": uid.String}
		project := gin.H{"id": pid.String}
		if includeNames {
			user["name"] = uname.String
			user["domain"] = gin.H{"id": udomID.String, "name": udomName.String}
			project["name"] = pname.String
			project["domain"] = gin.H{"id": pdomID.String, "name": pdomName.String}
		}
		assignment := gin.H{
			"user":  user,
			"scope": gin.H{"project": project},
			"role": gin.H{
				"id":   rid.String,
				"name": rname.String,
			},
		}
		// The self link names the user and project; a row without either
		// (neither is creatable through the API today) would render empty
		// path segments, so it gets no link at all.
		if uid.Valid && pid.Valid && rid.Valid {
			assignment["links"] = gin.H{
				"assignment": baseURL + "/v3/projects/" + pid.String + "/users/" + uid.String + "/roles/" + rid.String,
			}
		}
		assignments = append(assignments, assignment)
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"role_assignments": assignments})
}

// CreateUser creates a new user (POST /v3/users)
func (svc *Service) CreateUser(c *gin.Context) {
	var req struct {
		User struct {
			Name        string `json:"name" binding:"required"`
			Password    string `json:"password"`
			Email       string `json:"email"`
			Description string `json:"description"`
			Enabled     *bool  `json:"enabled"`
			DomainID    string `json:"domain_id"`
		} `json:"user" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body: "+err.Error()))
		return
	}

	if !svc.authorize(c, common.Target{}) {
		return
	}

	// Default enabled to true
	enabled := true
	if req.User.Enabled != nil {
		enabled = *req.User.Enabled
	}

	// Resolve the domain reference through the shared resolver, so this handler and
	// the project/group ones cannot disagree about what a valid domain is (FR-008).
	// The behaviour change here is narrow: `domain_id: "default"` — the alias every
	// OpenStack client sends — now resolves instead of being rejected. An unknown or
	// disabled domain keeps its existing 400 and its existing message text, and a
	// failed lookup is a 500 whichever domain was named (FR-002, FR-005).
	domainID, outcome := resolveDomainRef(c.Request.Context(), svc.pool, req.User.DomainID, enabledDomainsOnly)
	switch outcome {
	case domainNotFound:
		common.SendError(c, common.NewBadRequestError("specified domain not found or disabled"))
		return
	case domainQueryFailed:
		common.SendError(c, common.NewInternalServerError("failed to resolve domain"))
		return
	}

	// Hash password if provided
	var passwordHash string
	if req.User.Password != "" {
		hashedBytes, err := svc.authService.HashPassword(req.User.Password)
		if err != nil {
			log.Error().Err(err).Str("operation", "create_user_hash_password").Msg("Failed to hash password")
			common.SendError(c, common.NewInternalServerError("failed to hash password"))
			return
		}
		passwordHash = string(hashedBytes)
	}

	// Insert user into database
	var userID, userName, userEmail, userDescription string
	var userEnabled bool
	var userDomainID *string

	err := svc.pool.QueryRow(c.Request.Context(),
		`INSERT INTO users (name, password_hash, email, description, enabled, domain_id)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 RETURNING id, name, email, description, enabled, domain_id`,
		req.User.Name, passwordHash, req.User.Email, req.User.Description, enabled, domainID,
	).Scan(&userID, &userName, &userEmail, &userDescription, &userEnabled, &userDomainID)

	if err != nil {
		if database.IsUniqueViolation(err) {
			common.SendError(c, common.NewConflictError("user with name '"+req.User.Name+"' already exists"))
			return
		}
		log.Error().Err(err).Str("operation", "create_user").Msg("Failed to create user")
		common.SendError(c, common.NewInternalServerError("failed to create user"))
		return
	}

	// Return created user
	responseDomainID := "default"
	if userDomainID != nil {
		responseDomainID = *userDomainID
	}

	c.JSON(http.StatusCreated, gin.H{
		"user": gin.H{
			"id":          userID,
			"name":        userName,
			"email":       userEmail,
			"description": userDescription,
			"enabled":     userEnabled,
			"domain_id":   responseDomainID,
		},
	})
}

// UpdateUser updates an existing user (PATCH /v3/users/:id). Upstream's order: the body, then
// identity:update_user (the administrator alone: a user changes its own password through
// ChangePassword, which asks for the original), then the user's existence, so 403 precedes the 404
// (#515). A new password or disabling the user ends the user's tokens (identity/core.py:1375-1379).
func (svc *Service) UpdateUser(c *gin.Context) {
	userID := c.Param("id")

	var req struct {
		User struct {
			Name        *string `json:"name"`
			Email       *string `json:"email"`
			Description *string `json:"description"`
			Enabled     *bool   `json:"enabled"`
			Password    *string `json:"password"`
		} `json:"user" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body: "+err.Error()))
		return
	}
	if !svc.authorize(c, urlUser(c)) || denyIfMalformedID(c, "user", userID) ||
		svc.rowExistsOr404(c, userExistsQuery, "user", userID) {
		return
	}

	// Build dynamic UPDATE query
	u := &common.SQLUpdate{}

	if req.User.Name != nil {
		u.Set("name", *req.User.Name)
	}
	if req.User.Email != nil {
		u.Set("email", *req.User.Email)
	}
	if req.User.Description != nil {
		u.Set("description", *req.User.Description)
	}
	if req.User.Enabled != nil {
		u.Set("enabled", *req.User.Enabled)
	}
	if req.User.Password != nil {
		hashedBytes, err := svc.authService.HashPassword(*req.User.Password)
		if err != nil {
			log.Error().Err(err).Str("operation", "update_user_hash_password").Msg("Failed to hash password")
			common.SendError(c, common.NewInternalServerError("failed to hash password"))
			return
		}
		u.Set("password_hash", string(hashedBytes))
	}

	if u.Empty() {
		common.SendError(c, common.NewBadRequestError("no fields to update"))
		return
	}

	// Add updated_at timestamp
	u.SetExpr("updated_at = NOW()")

	endsTokens := req.User.Password != nil || req.User.Enabled != nil && !*req.User.Enabled
	query := "UPDATE users SET " + u.Assignments() + " WHERE id = " + u.Arg(userID)
	if err := svc.writeUser(c.Request.Context(), userID, endsTokens, query, u.Args()...); err != nil {
		log.Error().Err(err).Str("operation", "update_user").Str("user_id", userID).Msg("Failed to update user")
		common.SendError(c, common.NewInternalServerError("failed to update user"))
		return
	}

	// Fetch updated user. Email and description are nullable, as in GetUser.
	var id, name string
	var email, description sql.NullString
	var enabled bool
	var domainID *string

	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT id, name, email, description, enabled, domain_id FROM users WHERE id = $1",
		userID,
	).Scan(&id, &name, &email, &description, &enabled, &domainID)

	if err != nil {
		log.Error().Err(err).Str("operation", "update_user_fetch").Str("user_id", userID).Msg("Failed to fetch updated user")
		common.SendError(c, common.NewInternalServerError("failed to fetch updated user"))
		return
	}

	responseDomainID := "default"
	if domainID != nil {
		responseDomainID = *domainID
	}

	c.JSON(http.StatusOK, gin.H{
		"user": gin.H{
			"id":          id,
			"name":        name,
			"email":       common.NullString(email),
			"description": common.NullString(description),
			"enabled":     enabled,
			"domain_id":   responseDomainID,
		},
	})
}

// DeleteUser deletes a user (DELETE /v3/users/:id)
func (svc *Service) DeleteUser(c *gin.Context) {
	userID := c.Param("id")

	// The route's rule has passed; validate the id after it so 403 precedes this 404 (#515).
	if denyIfMalformedID(c, "user", userID) {
		return
	}

	// Execute delete
	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM users WHERE id = $1",
		userID,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "delete_user").Str("user_id", userID).Msg("Failed to delete user")
		common.SendError(c, common.NewInternalServerError("failed to delete user"))
		return
	}

	// Check if user was actually deleted
	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		common.SendError(c, common.NewIdentityNotFoundError("user", userID))
		return
	}

	c.Status(http.StatusNoContent)
}

// ChangePassword changes a user's password (POST /v3/users/:id/password). Upstream enforces no
// policy here and asks for no token: the original password is the authorization, checked as a token
// issue checks it (identity/core.py:1678-1686, identity/backends/sql.py:63-76). A user that does not
// exist, a malformed id among them, fails it as a wrong original password does — 401 with the generic
// text, never confirming which; a disabled user is refused after its password matched. The change
// ends every token the user holds (core.py:1702).
func (svc *Service) ChangePassword(c *gin.Context) {
	userID := c.Param("id")

	var req struct {
		User struct {
			OriginalPassword string `json:"original_password" binding:"required"`
			Password         string `json:"password" binding:"required"`
		} `json:"user" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body: "+err.Error()))
		return
	}
	if refusal := svc.originalPasswordRefusal(c.Request.Context(), userID, req.User.OriginalPassword); refusal != nil {
		common.SendError(c, refusal)
		return
	}

	hashedBytes, err := svc.authService.HashPassword(req.User.Password)
	if err != nil {
		log.Error().Err(err).Str("operation", "change_password_hash").Msg("Failed to hash password")
		common.SendError(c, common.NewInternalServerError("failed to hash password"))
		return
	}
	if err := svc.writeUser(c.Request.Context(), userID, true,
		"UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2", string(hashedBytes), userID); err != nil {
		log.Error().Err(err).Str("operation", "change_password_update").Str("user_id", userID).Msg("Failed to update password")
		common.SendError(c, common.NewInternalServerError("failed to update password"))
		return
	}

	c.Status(http.StatusNoContent)
}

// originalPasswordRefusal authenticates userID with original as upstream's authenticate does: a user
// that does not exist or a wrong password is 401 with the generic text, then a disabled user 401
// UserDisabled's text. nil when the user may change its password.
func (svc *Service) originalPasswordRefusal(ctx context.Context, userID, original string) *common.OpenStackError {
	var hash string
	var enabled bool
	if uuid.Validate(userID) == nil {
		err := svc.pool.QueryRow(ctx, "SELECT password_hash, enabled FROM users WHERE id = $1", userID).Scan(&hash, &enabled)
		if err != nil && !errors.Is(err, database.ErrNoRows) {
			log.Error().Err(err).Str("resource", "user").Str("id", userID).Msg("identity query failed")
			return common.NewDatabaseError("query", "user", err)
		}
	}
	switch {
	case hash == "" || !svc.authService.CheckPassword(original, hash):
		return common.NewUnauthorizedError(authFailed)
	case !enabled:
		return common.NewUnauthorizedError("The account is disabled for user: " + userID + ".")
	}
	return nil
}

// writeUser runs query, a change of userID's row, and, when the change ends the user's tokens (a new
// password, the user disabled; identity/core.py:1375-1379, :1702), the user's revocation event, in
// one transaction: a password never changes while the tokens issued before it stay valid.
func (svc *Service) writeUser(ctx context.Context, userID string, endsTokens bool, query string, args ...any) error {
	return database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			return fmt.Errorf("failed to update user %s: %w", userID, err)
		}
		if !endsTokens {
			return nil
		}
		return svc.authService.writeRevocations(ctx, tx, revocationEvent{UserID: userID})
	})
}

// GetUserProjects returns projects for a user (GET /v3/users/:id/projects)
func (svc *Service) GetUserProjects(c *gin.Context) {
	userID := c.Param("id")

	// The route's rule (self or admin) has passed; then the user's existence (#515).
	if denyIfMalformedID(c, "user", userID) || svc.rowExistsOr404(c, userExistsQuery, "user", userID) {
		return
	}

	// Fetch projects via role_assignments
	rows, err := svc.pool.Query(c.Request.Context(),
		`SELECT DISTINCT p.id, p.name, p.description, p.enabled, p.domain_id
		 FROM projects p
		 INNER JOIN role_assignments ra ON ra.project_id = p.id
		 WHERE ra.user_id = $1
		 ORDER BY p.name`,
		userID,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "get_user_projects").Str("user_id", userID).Msg("Failed to fetch user projects")
		common.SendError(c, common.NewInternalServerError("failed to fetch user projects"))
		return
	}
	defer rows.Close()

	projects := []gin.H{}
	for rows.Next() {
		var id, name string
		var description, domainID sql.NullString // nullable, as in ListProjects
		var enabled bool
		if err := rows.Scan(&id, &name, &description, &enabled, &domainID); err != nil {
			log.Error().Err(err).Str("operation", "get_user_projects_scan").Msg("Failed to scan project row")
			common.SendError(c, common.NewInternalServerError("failed to read project data"))
			return
		}
		projects = append(projects, gin.H{
			"id":          id,
			"name":        name,
			"description": common.NullString(description),
			"enabled":     enabled,
			"domain_id":   domainID.String,
			"links":       identityLink(c, "projects", id),
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"projects": projects})
}

// GetUserGroups returns groups for a user (GET /v3/users/:id/groups)
func (svc *Service) GetUserGroups(c *gin.Context) {
	userID := c.Param("id")

	// The route's rule (self or admin) has passed; then the user's existence (#515).
	if denyIfMalformedID(c, "user", userID) || svc.rowExistsOr404(c, userExistsQuery, "user", userID) {
		return
	}

	// Fetch groups via group_members
	rows, err := svc.pool.Query(c.Request.Context(),
		`SELECT g.id, g.name, g.description, g.domain_id
		 FROM groups g
		 INNER JOIN group_members gm ON gm.group_id = g.id
		 WHERE gm.user_id = $1
		 ORDER BY g.name`,
		userID,
	)

	if err != nil {
		log.Error().Err(err).Str("operation", "get_user_groups").Str("user_id", userID).Msg("Failed to fetch user groups")
		common.SendError(c, common.NewInternalServerError("failed to fetch user groups"))
		return
	}
	defer rows.Close()

	groups := []gin.H{}
	for rows.Next() {
		var id, name, description, domainID string
		if err := rows.Scan(&id, &name, &description, &domainID); err != nil {
			log.Error().Err(err).Str("operation", "get_user_groups_scan").Msg("Failed to scan group row")
			common.SendError(c, common.NewInternalServerError("failed to read group data"))
			return
		}
		groups = append(groups, gin.H{
			"id":          id,
			"name":        name,
			"description": description,
			"domain_id":   domainID,
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"groups": groups})
}
