package keystone

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/bcrypt"
)

// TokenClaims represents JWT token claims
type TokenClaims struct {
	UserID   string `json:"user_id"`
	UserName string `json:"user_name"`
	// Methods records the auth methods the token was issued with
	// (["password"], ["token"], ...) so the validation endpoint can render
	// token.methods without guessing. Optional for backward compatibility:
	// tokens issued before this field carry none and the validation
	// envelope omits the key for them.
	Methods   []string `json:"methods,omitempty"`
	ProjectID string   `json:"project_id,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	// AuditIDs is the token's audit chain, rendered as upstream's audit_ids: [own] for a token issued
	// with a password, [own, root] for one issued with the token method, root being the chain's first
	// token (SPEC-037 R1). Revocation reads it; a token without one is refused.
	AuditIDs []string `json:"audit_ids,omitempty"`
	// IssuedAtMicros is the issue instant in Unix microseconds; iat is the same instant truncated to
	// the second. Chain and user revocations compare it with their revocation instant (R2).
	IssuedAtMicros int64 `json:"iat_us,omitempty"`
	// ProjectName and ProjectDomainID are the name and domain of the token's project, set at issue and
	// by every validation from the project row its liveness check reads (readProjectScope); never
	// signed (SPEC-039 R3). The token body renders them.
	ProjectName     string `json:"-"`
	ProjectDomainID string `json:"-"`
	jwt.RegisteredClaims
}

// newAuditID is a fresh audit id: 16 random bytes, unpadded base64url, 22 characters, as upstream's
// random_urlsafe_str.
func newAuditID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	return base64.RawURLEncoding.EncodeToString(b)
}

// auditChain is the audit chain of a token issued with the token method from parent: its own id,
// then the parent's root (the parent's last entry: its root if it has one, else its own id).
func auditChain(parent []string) []string {
	return []string{newAuditID(), parent[len(parent)-1]}
}

// AuthService handles authentication operations
type AuthService struct {
	pool             database.DB
	jwtSecret        []byte
	tokenTTL         time.Duration
	glanceS3Endpoint string // resolved cfg.Glance.S3Endpoint, advertised as the `s3` catalog endpoint
	// rgwCompatTenantIDs is the resolved keystone.rgw_compat_tenant_ids flag:
	// render token.project.id in OpenStack's established dash-free form in the
	// token payload (Ceph RGW compatibility). See SetRGWCompatTenantIDs.
	rgwCompatTenantIDs bool
}

// NewAuthService creates a new auth service
func NewAuthService(pool database.DB, jwtSecret string, tokenTTL time.Duration) *AuthService {
	return &AuthService{
		pool:      pool,
		jwtSecret: []byte(jwtSecret),
		tokenTTL:  tokenTTL,
	}
}

// SetGlanceS3Endpoint wires the resolved Glance S3/RGW endpoint (cfg.Glance.S3Endpoint,
// which the config layer resolves from YAML or LIGHTSTACK_GLANCE_S3_ENDPOINT) so the service
// catalog advertises the real external RGW rather than a placeholder. Set once at
// startup, mirroring nova.SetImageStore.
func (s *AuthService) SetGlanceS3Endpoint(url string) { s.glanceS3Endpoint = url }

// SetRGWCompatTenantIDs wires keystone.rgw_compat_tenant_ids (YAML or
// LIGHTSTACK_KEYSTONE_RGW_COMPAT_TENANT_IDS, resolved by the config layer) so
// the token payload renders project ids in Ceph RGW's tenant-name-safe form.
// Set once at startup, mirroring SetGlanceS3Endpoint. When false (the default),
// token.project.id keeps the canonical hyphenated UUID.
func (s *AuthService) SetRGWCompatTenantIDs(enabled bool) { s.rgwCompatTenantIDs = enabled }

// IDs at the RGW boundary use Keystone's established dash-free form via
// canonicalID. Internal storage and management APIs retain UUID dashes.

// tokenProjectID renders the project id for a token payload: the canonical
// hyphenated UUID, or the dash-free canonical ID when
// keystone.rgw_compat_tenant_ids is enabled. Only token payloads render
// through this; BuildServiceCatalog, management APIs and database storage keep
// canonical UUIDs.
func (s *AuthService) tokenProjectID(id string) string {
	if s == nil || !s.rgwCompatTenantIDs {
		return id
	}
	return canonicalID(id)
}

// keystoneTimestamp renders a token timestamp (expires_at / issued_at) in the
// exact form Ceph RGW's keystone TokenEnvelope decoder accepts: RFC3339 with
// a "Z" (UTC) tail. Go formats time.Time in the process-local zone, so a
// deployment with TZ != UTC would otherwise emit "+02:00"-style tails, which
// parse_iso8601 (src/rgw/rgw_common.cc, extended format — the mode
// rgw_keystone.cc uses for expires_at) rejects: only an empty tail, "Z" or
// ".fractionZ" parse, so rgw_keystone.cc throws "Failed to parse ISO8601
// expiration date from Keystone response" and every token validation fails.
// rgw_keystone.cc interprets the parsed fields as UTC (internal_timegm), so
// the instant must be converted, not merely re-suffixed. The format carries
// fixed 6-digit microseconds: real Keystone renders microsecond precision,
// /v3/s3tokens already does (ksTime), and Ceph's parse_iso8601 accepts the
// ".fractionZ" tail — byte-parity with both, instead of second precision.
func keystoneTimestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

// AuthRequest represents an authentication request
// ScopeField handles both string ("unscoped") and object scope formats
type ScopeField struct {
	IsUnscoped bool
	Project    *struct {
		Name   string `json:"name"`
		ID     string `json:"id"`
		Domain *struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		} `json:"domain,omitempty"`
	}
	// Domain is the TOP-LEVEL domain scope — `{"scope":{"domain":{...}}}` — and
	// is parsed only so it can be refused (SPEC-023 FR-009). Lightstack issues no
	// domain-scoped token: role_assignments binds a user to a role within a
	// PROJECT, so there is no domain-level grant to read and nothing a
	// domain-scoped token could authorize.
	//
	// This is emphatically NOT Project.Domain above, which qualifies WHICH
	// project is meant and is what Horizon, Terraform and python-openstackclient
	// send on every single authentication. Confusing the two would refuse every
	// client in existence.
	Domain *struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	// Unsupported names a scope Lightstack does not issue: a string other than
	// "unscoped", or an object member other than project and domain. It is kept
	// rather than dropped so unsupportedScope can refuse it (SPEC-023 FR-010,
	// FR-011): dropped, the request would fall through as an unscoped token.
	Unsupported *string
}

// UnmarshalJSON implements custom JSON unmarshaling for ScopeField
func (s *ScopeField) UnmarshalJSON(data []byte) error {
	// Try to unmarshal as string first
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		s.IsUnscoped = (str == "unscoped")
		if !s.IsUnscoped {
			s.Unsupported = &str
		}
		return nil
	}

	// Otherwise unmarshal as object
	var temp struct {
		Project *struct {
			Name   string `json:"name"`
			ID     string `json:"id"`
			Domain *struct {
				Name string `json:"name"`
				ID   string `json:"id"`
			} `json:"domain,omitempty"`
		} `json:"project,omitempty"`
		// Decoded, never honoured — see ScopeField.Domain. Refusal happens in the
		// handler rather than here: a decode error becomes "invalid request body",
		// which would conflate an unsupported scope with malformed JSON.
		Domain *struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		} `json:"domain,omitempty"`
	}
	if err := json.Unmarshal(data, &temp); err != nil {
		return err
	}
	s.Project = temp.Project
	s.Domain = temp.Domain
	s.IsUnscoped = false
	// Any other member names a scope kind Lightstack does not issue — system,
	// OS-TRUST:trust, or one it does not know. Keep the first, in sorted order so
	// the refusal is deterministic, for unsupportedScope to refuse. "unscoped" is
	// the old object form of the string, which upstream Keystone still accepts;
	// it falls through as unscoped, as before.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if name != "project" && name != "domain" && name != "unscoped" {
			s.Unsupported = &name
			break
		}
	}
	return nil
}

type AuthRequest struct {
	Auth struct {
		Identity struct {
			Methods  []string `json:"methods"`
			Password *struct {
				User struct {
					Name     string `json:"name"`
					Password string `json:"password"`
					Domain   *struct {
						Name string `json:"name"`
					} `json:"domain"`
				} `json:"user"`
			} `json:"password,omitempty"`
			Token *struct {
				ID string `json:"id"`
			} `json:"token,omitempty"`
		} `json:"identity"`
		Scope *ScopeField `json:"scope,omitempty"`
	} `json:"auth"`
}

// AuthResponse represents an authentication response
type AuthResponse struct {
	Token struct {
		ExpiresAt string           `json:"expires_at"`
		IssuedAt  string           `json:"issued_at"`
		AuditIDs  []string         `json:"audit_ids,omitempty"`
		Methods   []string         `json:"methods,omitempty"`
		User      map[string]any   `json:"user,omitempty"`
		Catalog   []CatalogEntry   `json:"catalog,omitempty"`
		Project   *map[string]any  `json:"project,omitempty"`
		Roles     []map[string]any `json:"roles,omitempty"`
	} `json:"token"`
}

// CatalogEntry represents a service in the catalog
type CatalogEntry struct {
	Type      string     `json:"type"`
	Name      string     `json:"name"`
	Endpoints []Endpoint `json:"endpoints"`
}

// Endpoint represents a service endpoint
type Endpoint struct {
	Interface string `json:"interface"`
	Region    string `json:"region"`
	URL       string `json:"url"`
}

// AuthenticatePassword authenticates user with password
func (s *AuthService) AuthenticatePassword(ctx context.Context, req *AuthRequest, requestHost string) (*AuthResponse, string, error) {
	if req.Auth.Identity.Password == nil {
		return nil, "", common.NewBadRequestError("password authentication required")
	}

	username := req.Auth.Identity.Password.User.Name
	password := req.Auth.Identity.Password.User.Password

	// Get domain name (default to "Default" if not specified)
	domainName := "Default"
	if req.Auth.Identity.Password.User.Domain != nil && req.Auth.Identity.Password.User.Domain.Name != "" {
		domainName = req.Auth.Identity.Password.User.Domain.Name
	}

	// Look up domain ID
	var domainID string
	err := s.pool.QueryRow(ctx,
		"SELECT id FROM domains WHERE name = $1",
		domainName,
	).Scan(&domainID)

	if errors.Is(err, database.ErrNoRows) {
		return nil, "", common.NewUnauthorizedError("invalid domain")
	}
	if err != nil {
		return nil, "", fmt.Errorf("database error looking up domain: %w", err)
	}

	// Fetch user from database (with domain filter)
	var user database.User
	err = s.pool.QueryRow(ctx,
		"SELECT id, name, password_hash, enabled, domain_id FROM users WHERE name = $1 AND domain_id = $2",
		username, domainID,
	).Scan(&user.ID, &user.Name, &user.PasswordHash, &user.Enabled, &user.DomainID)

	if errors.Is(err, database.ErrNoRows) {
		return nil, "", common.NewUnauthorizedError("invalid credentials")
	}
	if err != nil {
		return nil, "", fmt.Errorf("database error: %w", err)
	}

	if !user.Enabled {
		return nil, "", common.NewUnauthorizedError("user is disabled")
	}

	// Verify password
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return nil, "", common.NewUnauthorizedError("invalid credentials")
	}

	// Methods are server-recorded, never caller input: this handler
	// authenticated a password. Signing the request's identity.methods
	// would let a password-only request claim ["totp"] (or anything else),
	// which the validation envelope then republishes. Real Keystone also
	// renders the method the auth plugin actually used.
	claims := &TokenClaims{
		UserID:   user.ID,
		UserName: user.Name,
		Methods:  []string{"password"},
		AuditIDs: []string{newAuditID()},
	}
	if err := s.scopeClaims(ctx, claims, user.DomainID, req.Auth.Scope); err != nil {
		return nil, "", err
	}
	return s.issueToken(ctx, claims, requestHost)
}

// AuthenticateToken handles token-based authentication (re-scoping)
func (s *AuthService) AuthenticateToken(ctx context.Context, req *AuthRequest, requestHost string) (*AuthResponse, string, error) {
	if req.Auth.Identity.Token == nil || req.Auth.Identity.Token.ID == "" {
		return nil, "", common.NewBadRequestError("token authentication required")
	}

	// Validate the provided token
	claims, err := s.ValidateTokenContext(ctx, req.Auth.Identity.Token.ID)
	if err != nil {
		return nil, "", err
	}

	// Fetch user from database
	var user database.User
	err = s.pool.QueryRow(ctx,
		"SELECT id, name, password_hash, enabled, domain_id FROM users WHERE id = $1",
		claims.UserID,
	).Scan(&user.ID, &user.Name, &user.PasswordHash, &user.Enabled, &user.DomainID)

	if errors.Is(err, database.ErrNoRows) {
		return nil, "", common.NewUnauthorizedError("user not found")
	}
	if err != nil {
		return nil, "", fmt.Errorf("database error: %w", err)
	}

	if !user.Enabled {
		return nil, "", common.NewUnauthorizedError("user is disabled")
	}

	// Like Keystone's token auth plugin, a re-scope INHERITS the methods of
	// the token being re-scoped ("we want to maintain the values" —
	// keystone/auth/plugins/token.py extends method_names with the original
	// token's methods). The request's identity.methods is unvalidated
	// caller input and is never signed; tokens minted before the claims
	// carried methods fall back to the method this path actually used.
	methods := claims.Methods
	if len(methods) == 0 {
		methods = []string{"token"}
	}
	tokenClaims := &TokenClaims{
		UserID:   user.ID,
		UserName: user.Name,
		Methods:  methods,
		AuditIDs: auditChain(claims.AuditIDs),
	}
	if err := s.scopeClaims(ctx, tokenClaims, user.DomainID, req.Auth.Scope); err != nil {
		return nil, "", err
	}
	return s.issueToken(ctx, tokenClaims, requestHost)
}

// scopeClaims scopes claims to the project scope names, when it names one: by id, or by name in the
// user's domain. The project must be live and the user hold a role on it (readProjectScope); without
// a project the token is unscoped and carries no roles.
func (s *AuthService) scopeClaims(ctx context.Context, claims *TokenClaims, domainID string, scope *ScopeField) error {
	if scope == nil || scope.IsUnscoped || scope.Project == nil {
		return nil
	}
	projectID, err := s.scopeProjectID(ctx, scope.Project.ID, scope.Project.Name, domainID)
	if err != nil {
		return err
	}
	live, err := readProjectScope(ctx, s.pool, claims.UserID, projectID)
	if err != nil {
		return err
	}
	claims.ProjectID = projectID
	claims.setScope(live)
	return nil
}

// scopeProjectID resolves a scope's project in domainID, by id or by name. A non-UUID id cannot name
// a project: it fails with the same 401 as a missing project. A valid alternate spelling (no dashes,
// upper case, braces) — the dash-free one is what rgw_compat_tenant_ids advertises — is looked up in
// its canonical form, which is how ids are stored.
func (s *AuthService) scopeProjectID(ctx context.Context, id, name, domainID string) (string, error) {
	query, ref := "SELECT id FROM projects WHERE name = $1 AND domain_id = $2", name
	if id != "" {
		parsed, err := uuid.Parse(id)
		if err != nil {
			return "", common.NewUnauthorizedError("project not found")
		}
		query, ref = "SELECT id FROM projects WHERE id = $1 AND domain_id = $2", parsed.String()
	}
	var projectID string
	err := s.pool.QueryRow(ctx, query, ref, domainID).Scan(&projectID)
	if errors.Is(err, database.ErrNoRows) {
		return "", common.NewUnauthorizedError("project not found")
	}
	if err != nil {
		return "", fmt.Errorf("database error: %w", err)
	}
	return projectID, nil
}

// issueToken stamps claims with the issue instant and the expiry, signs them, and renders the token
// body from them as validation renders it (BuildTokenResponse), so the issue and validation responses
// are byte-identical. NumericDate claims carry whole seconds, so iat, exp and the rendered timestamps
// are the instant truncated; iat_us keeps the exact instant for revocation (SPEC-037 R2).
func (s *AuthService) issueToken(ctx context.Context, claims *TokenClaims, requestHost string) (*AuthResponse, string, error) {
	issued := time.Now()
	now := issued.Truncate(time.Second)
	claims.IssuedAtMicros = issued.UnixMicro()
	claims.RegisteredClaims = jwt.RegisteredClaims{
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(s.tokenTTL)),
		Subject:   claims.UserID,
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.jwtSecret)
	if err != nil {
		return nil, "", fmt.Errorf("failed to sign token: %w", err)
	}
	return s.BuildTokenResponse(ctx, claims, requestHost), signed, nil
}

// BuildTokenResponse builds the standard Keystone v3 token envelope from a token's claims: the issue
// paths render the token they issue with it (issueToken), and GET /v3/auth/tokens the token it
// validated, so both answer the same body. Ceph RGW validates every user token through
// GET /v3/auth/tokens and parses the response with rgw::keystone::TokenEnvelope::decode_json
// (src/rgw/rgw_keystone.cc), whose mandatory fields are user{id,name}, expires_at, roles[]{name} and,
// for scoped tokens, project{id,name}.
//
// Rendering notes:
//   - expires_at/issued_at come from the JWT RegisteredClaims, rendered as
//     UTC RFC3339 via keystoneTimestamp (Ceph RGW's parse_iso8601 rejects
//     offset tails).
//   - project.id goes through tokenProjectID (keystone.rgw_compat_tenant_ids)
//     — this validation response is where RGW reads the tenant from.
//   - the project's name and domain are the claims', which issue and validation
//     read with the scope (readProjectScope, which refuses a dead project); the
//     user's domain is looked up, and a missing or disabled user row omits the
//     user key. Domain names fall back to "Default" on a failed lookup.
//   - roles are the claims' roles, the current assignments the scope read,
//     rendered as [{"id": name, "name": name}] objects.
//   - the catalog is built from the CANONICAL project id and the host the
//     client addressed.
//   - methods come from the claims — server-recorded at issue (["password"]
//     on the password path, inherited from the re-scoped token on the token
//     path), omitted for tokens issued before the claims carried them.
func (s *AuthService) BuildTokenResponse(ctx context.Context, claims *TokenClaims, requestHost string) *AuthResponse {
	resp := &AuthResponse{}
	if claims.ExpiresAt != nil {
		resp.Token.ExpiresAt = keystoneTimestamp(claims.ExpiresAt.Time)
	}
	if claims.IssuedAt != nil {
		resp.Token.IssuedAt = keystoneTimestamp(claims.IssuedAt.Time)
	}
	// Methods from the claims — present for tokens issued since the claims
	// carried them, omitted for older tokens (no guessing; real Keystone
	// renders the methods the token was issued with).
	resp.Token.Methods = claims.Methods
	resp.Token.AuditIDs = claims.AuditIDs

	resp.Token.User = s.tokenUser(ctx, claims)

	// Project, roles and catalog only for scoped tokens. The project is the one the claims' scope
	// read holds: issue and validation refuse a dead project (readProjectScope).
	if claims.ProjectID != "" {
		resp.Token.Project = s.tokenProject(ctx, claims)

		// Roles as the scope read them: the user's current assignments (readProjectScope), the same
		// roles every service's middleware authorizes with.
		resp.Token.Roles = roleRefs(claims.Roles)

		// Service catalog from the CANONICAL project id, like the issue paths.
		resp.Token.Catalog = BuildServiceCatalog(s.pool, claims.ProjectID, requestHost, s.glanceS3Endpoint)
	}

	return resp
}

// tokenUser renders a token's user from its live row: id, name and domain. A deleted or disabled user
// renders none — the issue paths refuse a disabled user with 401, and RGW's envelope parser requires a
// user, so the token is dead for it. (A token whose project is gone or disabled never gets here:
// ValidateTokenContext refuses it, for every service's middleware too.)
func (s *AuthService) tokenUser(ctx context.Context, claims *TokenClaims) map[string]any {
	var domainID string
	var enabled bool
	err := s.pool.QueryRow(ctx, "SELECT domain_id, enabled FROM users WHERE id = $1", claims.UserID).Scan(&domainID, &enabled)
	switch {
	case err == nil && enabled:
		return map[string]any{
			"id":     claims.UserID,
			"name":   claims.UserName,
			"domain": map[string]any{"id": domainID, "name": s.domainName(ctx, domainID)},
		}
	case err == nil:
		log.Warn().Str("operation", "validate_token").Str("user_id", claims.UserID).Msg("Token user disabled; omitting user from validation response")
	case errors.Is(err, database.ErrNoRows):
		log.Warn().Err(err).Str("operation", "validate_token").Str("user_id", claims.UserID).Msg("Token user not found; omitting user from validation response")
	default:
		log.Error().Err(err).Str("operation", "validate_token").Str("user_id", claims.UserID).Msg("Failed to query user; omitting user from validation response")
	}
	return nil
}

// tokenProject renders a scoped token's project: its id as tokens present it (tokenProjectID), its
// name and its domain.
func (s *AuthService) tokenProject(ctx context.Context, claims *TokenClaims) *map[string]any {
	return &map[string]any{
		"id":     s.tokenProjectID(claims.ProjectID),
		"name":   claims.ProjectName,
		"domain": map[string]any{"id": claims.ProjectDomainID, "name": s.domainName(ctx, claims.ProjectDomainID)},
	}
}

// domainName is the name of the domain id names, "Default" when it cannot be read.
func (s *AuthService) domainName(ctx context.Context, id string) string {
	var name string
	if err := s.pool.QueryRow(ctx, "SELECT name FROM domains WHERE id = $1", id).Scan(&name); err != nil {
		return "Default"
	}
	return name
}

// ValidateToken validates and parses a JWT token. It uses a background context
// for callers that do not have an HTTP request context (such as unit tests).
func (s *AuthService) ValidateToken(tokenString string) (*TokenClaims, error) {
	return s.ValidateTokenContext(context.Background(), tokenString)
}

// ValidateTokenContext validates a JWT, checks its revocation record and replaces its scope's domain
// and roles with what the database holds now (applyLiveScope). The database lookups make revocation
// and a removed role assignment effective across all Lightstack instances.
func (s *AuthService) ValidateTokenContext(ctx context.Context, tokenString string) (*TokenClaims, error) {
	claims, refusal := s.parseUserToken(tokenString)
	if refusal != nil {
		return nil, refusal
	}
	revoked, err := s.tokenIsRevoked(ctx, claims)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, common.NewUnauthorizedError("token has been revoked")
	}
	if err := s.applyLiveScope(ctx, claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// applyLiveScope replaces what claims signed about their scope with what holds now: a project-scoped
// token carries its project's name and domain and the user's current roles on it, and is refused when
// the project is dead or the user holds no role on it any more (readProjectScope); an unscoped token
// carries no roles. A nil pool (middleware tests of the signature alone) keeps the signed roles.
func (s *AuthService) applyLiveScope(ctx context.Context, claims *TokenClaims) error {
	if s.pool == nil {
		return nil
	}
	if claims.ProjectID == "" {
		claims.Roles = nil
		return nil
	}
	scope, err := readProjectScope(ctx, s.pool, claims.UserID, claims.ProjectID)
	if err != nil {
		return err
	}
	claims.setScope(scope)
	return nil
}

// setScope sets what claims hold of their project's scope from its read.
func (claims *TokenClaims) setScope(scope projectScope) {
	claims.ProjectName = scope.Name
	claims.ProjectDomainID = scope.DomainID
	claims.Roles = scope.Roles
}

// parseUserToken checks tokenString's signature and expiry and returns its claims, refusing anything
// that is not a user token Lightstack issued.
func (s *AuthService) parseUserToken(tokenString string) (*TokenClaims, *common.OpenStackError) {
	token, err := jwt.ParseWithClaims(tokenString, &TokenClaims{}, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return s.jwtSecret, nil
	})
	if err != nil {
		return nil, common.NewUnauthorizedError("invalid token")
	}
	claims, ok := token.Claims.(*TokenClaims)
	if !ok || !token.Valid {
		return nil, common.NewUnauthorizedError("invalid token claims")
	}
	if refusal := userTokenRefusal(claims); refusal != nil {
		return nil, refusal
	}
	return claims, nil
}

// userTokenRefusal refuses signed claims that are not a user token Lightstack issued.
func userTokenRefusal(claims *TokenClaims) *common.OpenStackError {
	// Keystone tokens always carry an expiry. The JWT library only
	// enforces exp when the claim is present, so a signed token without
	// one would otherwise pass validation and later render an empty
	// expires_at in the validation envelope — mandatory for Ceph RGW's
	// TokenEnvelope decoder, which rejects the whole response on it.
	// Treat a missing expiry as an invalid token.
	if claims.ExpiresAt == nil {
		return common.NewUnauthorizedError("token missing expiry")
	}
	// A node token (SPEC-033 research R27) is signed with the same secret, and it is a node's,
	// never a user's: it would authenticate a request as nobody.
	if slices.Contains(claims.Audience, common.NodeTokenAudience) {
		return common.NewUnauthorizedError("not a user token")
	}
	// Every issued token carries its audit chain (SPEC-037 FR-002); one without it could not be
	// revoked, so it is not a token.
	if len(claims.AuditIDs) == 0 || claims.IssuedAtMicros == 0 {
		return common.NewUnauthorizedError("invalid token")
	}
	return nil
}

// projectScope is a project scope as a token holds it, read live: the project's name and domain, and
// the user's roles on it.
type projectScope struct {
	Name     string
	DomainID string
	// Roles are the user's assigned roles on the project and every role they imply
	// (common.ImpliedRoles, SPEC-039 R1).
	Roles []string
}

// readProjectScope reads a project scope in one query: the project must exist and be enabled, and its
// domain too (a legacy project without one is accepted), as the issue paths require and upstream's
// validation keeps requiring of a token already scoped to it. A project's deletion leaves its
// resources (SPEC-035 FR-026), so nothing else would stop a token from creating more in a dead scope.
// A dead scope is a 401; an unreadable one a 503. The roles are what every token carries, at issue
// and at every validation, as upstream's token model reads them from the assignments
// (models/token_model.py roles): a removed assignment stops authorizing at once, and a user holding
// none is refused (noProjectAccess).
func readProjectScope(ctx context.Context, pool database.DB, userID, projectID string) (projectScope, error) {
	rows, err := pool.Query(ctx, `
		SELECT p.name, COALESCE(p.enabled, true),
		       (p.domain_id IS NULL OR (d.id IS NOT NULL AND COALESCE(d.enabled, true))),
		       p.domain_id, r.name
		FROM projects p
		LEFT JOIN domains d ON d.id = p.domain_id
		LEFT JOIN role_assignments ra ON ra.project_id = p.id AND ra.user_id = $2
		LEFT JOIN roles r ON r.id = ra.role_id
		WHERE p.id = $1
		ORDER BY r.name`, projectID, userID)
	if err != nil {
		return projectScope{}, scopeUnreadable(projectID, err)
	}
	defer rows.Close()
	read, err := scanProjectScope(rows)
	switch {
	case err != nil:
		return projectScope{}, scopeUnreadable(projectID, err)
	case !read.found || !read.projectEnabled:
		return projectScope{}, common.NewUnauthorizedError("the project no longer exists or is disabled")
	case !read.domainEnabled:
		return projectScope{}, common.NewUnauthorizedError("the project's domain no longer exists or is disabled")
	case len(read.assigned) == 0:
		return projectScope{}, noProjectAccess(userID, projectID)
	}
	read.scope.Roles = common.ImpliedRoles(read.assigned)
	return read.scope, nil
}

// scopeRead is what readProjectScope's query returned: one row per role assigned, or one row without
// a role.
type scopeRead struct {
	scope                                projectScope
	found, projectEnabled, domainEnabled bool
	assigned                             []string
}

func scanProjectScope(rows database.Rows) (scopeRead, error) {
	var read scopeRead
	for rows.Next() {
		var domainID, role *string
		if err := rows.Scan(&read.scope.Name, &read.projectEnabled, &read.domainEnabled, &domainID, &role); err != nil {
			return scopeRead{}, err
		}
		read.found = true
		if domainID != nil {
			read.scope.DomainID = *domainID
		}
		if role != nil {
			read.assigned = append(read.assigned, *role)
		}
	}
	return read, rows.Err()
}

// noProjectAccess refuses a project scope whose user holds no role on the project, as upstream's
// _validate_project_scope does at issue and at every validation (models/token_model.py): Unauthorized,
// whose text keystone masks (exception.SecurityError). The reason is logged.
func noProjectAccess(userID, projectID string) error {
	log.Info().Str("user_id", userID).Str("project_id", projectID).Msg("user has no access to the project")
	return common.NewUnauthorizedError(authFailed)
}

// scopeUnreadable logs a failed scope read and answers it: the check is unavailable, not failed.
func scopeUnreadable(projectID string, err error) error {
	log.Error().Err(err).Str("project_id", projectID).Msg("failed to check the project scope")
	return common.NewServiceUnavailableError("the project check is temporarily unavailable")
}

// revocationEvent is one row of token_revocation_events: exactly one of its keys is set (SPEC-037 R3).
type revocationEvent struct {
	AuditID      string // a token: the one whose own audit id this is
	AuditChainID string // a chain: every token whose root this is
	UserID       string // a user: every token of the user
}

// revokedTokenQuery finds an unexpired event covering a token: $1 now, $2 the token's iat_us, $3 its
// own audit id, $4 its chain's root, $5 its user.
const revokedTokenQuery = `
	SELECT EXISTS (
		SELECT 1 FROM token_revocation_events
		WHERE expires_at_unix > $1
		  AND (audit_id = $3
		       OR ((audit_chain_id = $4 OR user_id = $5) AND issued_before_us >= $2))
	)`

// tokenIsRevoked reports whether an unexpired event covers the token. A token event matches by audit
// id alone, so a skew between the issuing and the revoking node's clocks cannot leave a revoked token
// valid; chain and user events cover the tokens issued up to their instant, as upstream's
// revocation_event (R3).
func (s *AuthService) tokenIsRevoked(ctx context.Context, claims *TokenClaims) (bool, error) {
	// A nil pool is used only by middleware tests that exercise JWT signature
	// validation in isolation. The application always wires a database pool.
	if s.pool == nil {
		return false, nil
	}
	own, root := claims.AuditIDs[0], claims.AuditIDs[len(claims.AuditIDs)-1]
	var revoked bool
	err := s.pool.QueryRow(ctx, revokedTokenQuery,
		time.Now().Unix(), claims.IssuedAtMicros, own, root, claims.UserID).Scan(&revoked)
	if err != nil {
		log.Error().Err(err).Msg("failed to check token revocation")
		return false, common.NewServiceUnavailableError("token validation is temporarily unavailable")
	}
	return revoked, nil
}

// revocationBuffer is upstream's [revoke] expiration_buffer default: an event outlives the longest
// token it can cover by this much (R4).
const revocationBuffer = 1800 * time.Second

// revoke writes events in one statement, all with the same instant, kept until every token they can
// cover has expired: revoked_at + token_ttl + revocationBuffer (R4). Expired events are pruned
// afterwards.
func (s *AuthService) revoke(ctx context.Context, events ...revocationEvent) *common.OpenStackError {
	if s.pool == nil {
		return common.NewServiceUnavailableError("token revocation is temporarily unavailable")
	}
	if err := s.writeRevocations(ctx, s.pool, events...); err != nil {
		log.Error().Err(err).Msg("failed to persist token revocation")
		return common.NewServiceUnavailableError("token revocation is temporarily unavailable")
	}
	s.pruneRevocations(ctx)
	return nil
}

// writeRevocations writes events through q: the pool, or the transaction of the change that ends the
// tokens they cover.
func (s *AuthService) writeRevocations(ctx context.Context, q database.Querier, events ...revocationEvent) error {
	revokedAt := time.Now()
	query, args := revocationInsert(events, revokedAt, revokedAt.Add(s.tokenTTL+revocationBuffer))
	if _, err := q.Exec(ctx, query, args...); err != nil {
		return fmt.Errorf("failed to write token revocation events: %w", err)
	}
	return nil
}

// revocationInsert is the statement writing events, each issued before revokedAt and kept until
// expiresAt, with its arguments.
func revocationInsert(events []revocationEvent, revokedAt, expiresAt time.Time) (string, []any) {
	values := make([]string, 0, len(events))
	args := make([]any, 0, 5*len(events))
	for i, e := range events {
		n := 5 * i
		values = append(values, fmt.Sprintf("($%d, $%d, $%d, $%d, $%d)", n+1, n+2, n+3, n+4, n+5))
		args = append(args, common.NullIfEmpty(e.AuditID), common.NullIfEmpty(e.AuditChainID),
			common.NullIfEmpty(e.UserID), revokedAt.UnixMicro(), expiresAt.Unix())
	}
	return `INSERT INTO token_revocation_events (audit_id, audit_chain_id, user_id, issued_before_us, expires_at_unix)
		VALUES ` + strings.Join(values, ", "), args
}

// pruneRevocations deletes expired events. A failure does not undo a revocation already written; it
// only leaves harmless, already-expired rows for the next one.
func (s *AuthService) pruneRevocations(ctx context.Context) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM token_revocation_events WHERE expires_at_unix <= $1`, time.Now().Unix()); err != nil {
		log.Warn().Err(err).Msg("failed to prune expired token revocations")
	}
}

// HashPassword hashes a password using bcrypt
func (s *AuthService) HashPassword(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

// CheckPassword verifies a password against a bcrypt hash
func (s *AuthService) CheckPassword(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

// BuildServiceCatalog builds the OpenStack service catalog from database.
//
// requestHost is the host the client addressed, and it OUTRANKS the configured endpoint
// host (SPEC-025-followup FR-031) — the same precedence SPEC-025 established for
// self-links. The catalog is the earlier of the two failures: a client reads it before any
// version document, so a deployment whose configured host is unresolvable to the client
// broke every command one step *before* the self-links that feature fixed were ever
// fetched. Empty when a request carries no usable host, in which case the configured host
// and then "localhost" apply, so an endpoint is always absolute and parseable (FR-032).
func BuildServiceCatalog(pool database.DB, projectID, requestHost, s3Endpoint string) []CatalogEntry {
	ctx := context.Background()
	host := catalogHost(requestHost)

	catalog := []CatalogEntry{}

	// Query services and their endpoints from database
	rows, err := pool.Query(ctx, `
		SELECT s.id, s.type, s.name, e.id, e.interface, e.url, e.region
		FROM services s
		LEFT JOIN endpoints e ON s.id = e.service_id
		WHERE s.enabled = true AND (e.enabled = true OR e.enabled IS NULL)
		ORDER BY s.type, e.interface
	`)
	if err != nil {
		// Fall back to hardcoded catalog on error
		return buildHardcodedCatalog(projectID, host, s3Endpoint)
	}
	defer rows.Close()

	// Group endpoints by service
	serviceMap := make(map[string]*CatalogEntry)
	for rows.Next() {
		var (
			serviceID  string
			svcType    string
			svcName    string
			endpointID *string
			iface      *string
			url        *string
			region     *string
		)

		if err := rows.Scan(&serviceID, &svcType, &svcName, &endpointID, &iface, &url, &region); err != nil {
			log.Warn().Err(err).Str("operation", "BuildServiceCatalog").Msg("failed to scan row")
			continue
		}

		// The `s3` (Ceph RGW) service is an external endpoint configured out-of-band.
		// Serve the resolved config value (cfg.Glance.S3Endpoint — YAML or env, wired
		// via SetGlanceS3Endpoint, same source the S3 client uses), never the placeholder
		// the baseline (`001`) seeds, http://localhost:7480, nor the lightstack host; omit it
		// when RGW isn't configured.
		// substituteURLTemplates rewrites both the `lightstack` and `localhost` hosts to the
		// configured endpoint host, so it would turn that seed into the LIGHTSTACK host — which
		// is still the wrong target for an external RGW, hence this special case.
		// Matches the fallback catalog (PR #73 review r3558646680).
		if svcType == "s3" && s3Endpoint == "" {
			continue
		}

		// Create service entry if not exists
		if _, exists := serviceMap[serviceID]; !exists {
			serviceMap[serviceID] = &CatalogEntry{
				Type:      svcType,
				Name:      svcName,
				Endpoints: []Endpoint{},
			}
		}

		// Add endpoint if present
		if endpointID != nil && iface != nil && url != nil {
			// Substitute URL templates
			substitutedURL := substituteURLTemplates(*url, projectID, host)
			if svcType == "s3" {
				substitutedURL = s3Endpoint // external RGW; serve the resolved config URL as-is
			}

			endpoint := Endpoint{
				Interface: *iface,
				URL:       substitutedURL,
			}
			if region != nil {
				endpoint.Region = *region
			}
			serviceMap[serviceID].Endpoints = append(serviceMap[serviceID].Endpoints, endpoint)
		}
	}
	// A partial read must not become the served catalog: it would hand this token a
	// catalog with endpoints missing. Fall back to the complete hardcoded catalog.
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("service catalog rows iteration error; serving hardcoded catalog")
		return buildHardcodedCatalog(projectID, host, s3Endpoint)
	}

	// Convert map to slice
	for _, entry := range serviceMap {
		catalog = append(catalog, *entry)
	}

	// Fall back to hardcoded if query returned nothing
	if len(catalog) == 0 {
		return buildHardcodedCatalog(projectID, host, s3Endpoint)
	}

	return catalog
}

// catalogHost resolves the host to advertise: the host the client addressed, then the
// configured one, then localhost.
//
// The PORT IS STRIPPED, and that is the whole reason this is a function rather than a
// parameter passed straight through. substituteURLTemplates replaces host *prefixes* that
// include the trailing colon — "http://lightstack:" → "http://<host>:" — which is what lets each
// endpoint keep its own port from the seeded rows. Feeding it a request host that already
// carries one ("lightstack.example.com:35357") would produce "http://lightstack.example.com:35357:8774":
// two ports, resolvable by nothing. common.HostWithoutPort is the bracket-aware split that
// avoids it, shared with the self-link path whose own comment records having emitted
// exactly that authority before.
//
// A forwarded-host header is deliberately NOT consulted (FR-031b). Nothing in the product
// reads one, and trusting a client-supplied forwarding header raises the same hazard
// FR-031a exists to close — on a direct connection it is attacker-chosen. A deployment
// behind a proxy configures the proxy to preserve Host; see docs/CONFIGURATION.md.
func catalogHost(requestHost string) string {
	if h := common.HostWithoutPort(requestHost); h != "" {
		return h
	}
	if h := common.HostWithoutPort(os.Getenv("LIGHTSTACK_ENDPOINT_HOST")); h != "" {
		return h
	}
	return "localhost"
}

// substituteURLTemplates replaces template placeholders in endpoint URLs
func substituteURLTemplates(url, projectID, baseHost string) string {
	// Replace {project_id} placeholder
	url = strings.ReplaceAll(url, "{project_id}", projectID)
	// Also handle $(project_id)s format (OpenStack convention)
	url = strings.ReplaceAll(url, "$(project_id)s", projectID)
	// Also handle %(project_id)s format (Python string formatting)
	url = strings.ReplaceAll(url, "%(project_id)s", projectID)
	// Also handle plain %s format (legacy)
	url = strings.ReplaceAll(url, "%s", projectID)

	// baseHost is resolved by catalogHost: the host the client addressed, falling back to
	// LIGHTSTACK_ENDPOINT_HOST and then localhost. It arrives with any port already stripped.
	// Replace http://lightstack: with the resolved host
	url = strings.ReplaceAll(url, "http://lightstack:", "http://"+baseHost+":")
	// Also handle https://lightstack: for future SSL support
	url = strings.ReplaceAll(url, "https://lightstack:", "https://"+baseHost+":")
	// Also rewrite localhost endpoints (the cinder `volume` alias was once seeded with one)
	// so they aren't pinned to localhost in non-local deployments (F5, FR-006/007). No-op
	// when the host is unset (baseHost defaults to localhost above).
	url = strings.ReplaceAll(url, "http://localhost:", "http://"+baseHost+":")
	url = strings.ReplaceAll(url, "https://localhost:", "https://"+baseHost+":")

	// Apply the configured advertised scheme (SPEC-007 WS-3, FR-010/012/013).
	url = common.ForceScheme(url, common.EndpointScheme())

	return url
}

// buildHardcodedCatalog provides fallback catalog (previous implementation)
// buildHardcodedCatalog is the fallback served when the database read fails or returns
// nothing. It takes the same resolved host as the database-backed path (FR-031): a
// fallback that advertised a different address would make a partial read change which
// hostname a client is told to use.
func buildHardcodedCatalog(projectID, baseHost, s3Endpoint string) []CatalogEntry {
	// Honor the configured advertised scheme (SPEC-007 WS-3, FR-010).
	baseURL := common.EndpointScheme() + "://" + baseHost

	entries := []CatalogEntry{
		{
			Type: "identity",
			Name: "keystone",
			Endpoints: []Endpoint{
				{Interface: "public", Region: "RegionOne", URL: fmt.Sprintf("%s:35357/v3", baseURL)},
			},
		},
		{
			Type: "compute",
			Name: "nova",
			Endpoints: []Endpoint{
				{Interface: "public", Region: "RegionOne", URL: fmt.Sprintf("%s:8774/v2.1/%s", baseURL, projectID)},
			},
		},
		{
			Type: "placement",
			Name: "placement",
			Endpoints: []Endpoint{
				{Interface: "public", Region: "RegionOne", URL: fmt.Sprintf("%s:8778", baseURL)},
			},
		},
		{
			Type: "network",
			Name: "neutron",
			Endpoints: []Endpoint{
				{Interface: "public", Region: "RegionOne", URL: fmt.Sprintf("%s:9696", baseURL)},
			},
		},
		{
			Type: "volumev3",
			Name: "cinderv3",
			Endpoints: []Endpoint{
				{Interface: "public", Region: "RegionOne", URL: fmt.Sprintf("%s:8776/v3/%s", baseURL, projectID)},
			},
		},
		// The block-storage alias the baseline (`001`) seeds, so the fallback lists the same
		// services as the table (TestHardcodedCatalogMatchesTheDatabase).
		{
			Type: "volume",
			Name: "cinder",
			Endpoints: []Endpoint{
				{Interface: "public", Region: "RegionOne", URL: fmt.Sprintf("%s:8776/v3/%s", baseURL, projectID)},
			},
		},
		{
			Type: "image",
			Name: "glance",
			Endpoints: []Endpoint{
				{Interface: "public", Region: "RegionOne", URL: fmt.Sprintf("%s:9292", baseURL)},
			},
		},
	}
	// Tenant object storage (Ceph RGW S3): the endpoint is the external RGW, taken
	// from the resolved Glance S3 config (cfg.Glance.S3Endpoint, wired via
	// SetGlanceS3Endpoint). Only advertised when configured (SPEC-014 FR-009); the
	// DB catalog (seeded by the baseline, `001`) is primary, this is the fallback.
	if s3Endpoint != "" {
		entries = append(entries, CatalogEntry{
			Type:      "s3",
			Name:      "rgw",
			Endpoints: []Endpoint{{Interface: "public", Region: "RegionOne", URL: s3Endpoint}},
		})
	}
	return entries
}

// roleRefs renders token roles as the token bodies do: the name as the id (contracts/tokens.md).
func roleRefs(roles []string) []map[string]any {
	refs := make([]map[string]any, 0, len(roles))
	for _, name := range roles {
		refs = append(refs, map[string]any{"id": name, "name": name})
	}
	return refs
}
