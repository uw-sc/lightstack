package nova_test

// RBAC contract tests, originally T048 of SPEC-002.
//
// This file was disabled as `rbac_test.go.broken` and explicitly excluded from
// coverage accounting. The cause was a gophercloud API drift, not a design
// problem: v1.14.1's ResetState takes a bare ServerState, not the ResetStateOpts
// struct this was written against.
//
// SPEC-023 revives it because it already tests reset-state and evacuate — the
// exact two operations FR-008a repairs. Both gated on the `admin` role and then
// scoped their lookup to the ADMINISTRATOR's own project, so an administrator
// was answered 404 for precisely the instances those operations exist to handle.
//
// Note what this file does NOT prove on its own: its administrator creates the
// server itself, so the admin path exercises the administrator's own project and
// passed even before the fix. The cross-project case is covered by
// internal/nova/authz_test.go, which can seed a second project.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/resetstate"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/servers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	contract "github.com/cobaltcore-dev/lightstack/test/contract"
)

const (
	authURL     = "http://localhost:35357/v3"
	adminUser   = "admin"
	adminPass   = "secret"
	projectName = "default"
	domainName  = "Default"
)

func setupAdminClient(t *testing.T) (*gophercloud.ProviderClient, *gophercloud.ServiceClient) {
	opts := gophercloud.AuthOptions{
		IdentityEndpoint: authURL,
		Username:         adminUser,
		Password:         adminPass,
		TenantName:       projectName,
		DomainName:       domainName,
		AllowReauth:      true,
	}

	provider, err := openstack.AuthenticatedClient(opts)
	require.NoError(t, err, "Failed to authenticate as admin")

	client, err := openstack.NewComputeV2(provider, gophercloud.EndpointOpts{})
	require.NoError(t, err, "Failed to create Nova client")

	return provider, client
}

// TestAdminOnlyResetState_Contract verifies os-resetState requires admin role: the administrator resets
// a server's state, a member of its project is refused by the rule.
func TestAdminOnlyResetState_Contract(t *testing.T) {
	_, adminClient := setupAdminClient(t)

	server, err := servers.Create(adminClient, servers.CreateOpts{
		Name: "rbac-test-server",
		// The seeded m1.tiny, by id — the same reference every other server
		// action test uses. "1" and a name are not resolvable here.
		FlavorRef: "00000000-0000-0000-0000-000000000010",
		ImageRef:  testImageID(t),
	}).Extract()
	require.NoError(t, err, "Failed to create test server")
	defer servers.Delete(adminClient, server.ID)

	err = resetstate.ResetState(adminClient, server.ID, resetstate.StateError).ExtractErr()
	assert.NoError(t, err, "Admin should be able to reset state")

	// A member of the server's project: its token must NOT carry admin, or the refusal below is a
	// tautology.
	member := contract.CallerClients(t, "member")
	requireTokenLacksAdmin(t, member.Provider.TokenID)
	err = resetstate.ResetState(member.Compute, server.ID, resetstate.StateActive).ExtractErr()
	assert.True(t, contract.PolicyRefusal(err, "os_compute_api:os-admin-actions:reset_state"),
		"a member resets the server's state: %v", err)
}

// TestAdminOnlyEvacuate_Contract verifies evacuate requires admin role
func TestAdminOnlyEvacuate_Contract(t *testing.T) {
	_, adminClient := setupAdminClient(t)

	// Create test server
	server, err := servers.Create(adminClient, servers.CreateOpts{
		Name:      "evacuate-test-server",
		FlavorRef: "00000000-0000-0000-0000-000000000010",
		ImageRef:  testImageID(t),
	}).Extract()
	require.NoError(t, err)
	defer servers.Delete(adminClient, server.ID)

	// gophercloud v1 has no generic servers.Action, so the action body goes over
	// raw HTTP — the same idiom advanced_server_actions_test.go uses.
	url := adminClient.ServiceURL("servers", server.ID, "action")
	req, err := http.NewRequest("POST", url,
		strings.NewReader(`{"evacuate": {"host": "target-host"}}`))
	require.NoError(t, err)
	req.Header.Set("X-Auth-Token", adminClient.TokenID)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// May fail because no such host exists, but must never be 403 (the admin
	// gate) or 404 (the SPEC-023 FR-008a defect: gated to admins, then scoped to
	// the admin's own project).
	assert.NotEqual(t, http.StatusForbidden, resp.StatusCode, "admin must not be forbidden")
	assert.NotEqual(t, http.StatusNotFound, resp.StatusCode,
		"admin evacuating an instance must not 404 — that is the pre-SPEC-023 defect")
	t.Logf("admin evacuate attempt: %d", resp.StatusCode)
}

// The three remaining tests from SPEC-002's T048 are deliberately NOT revived:
//
//   - TestQuotaUpdateAdminOnly_Contract called tokens.Get with a ProviderClient
//     where a ServiceClient is required (it never compiled), hardcoded
//     http://localhost:8774, and passed a project NAME as DefaultProjectID. Its
//     assertion — quota writes require admin — is covered by personas_test.go
//     (os_compute_api:os-quota-sets:update).
//   - TestProjectIsolation_Contract asserted only that an admin sees their OWN
//     server, which passes whether or not isolation works; TestNovaAdminOverride_Contract
//     covers another project's server.
//   - TestReadOnlyRoleCannotCreate_Contract: a reader's refused server create is a
//     step of personas_test.go (os_compute_api:servers:create, contract.CallerClients).

// requireTokenLacksAdmin decodes the JWT payload and fails if it carries the
// administrative role. Without this the "non-admin is forbidden" assertion below
// could pass while actually running as an administrator being denied for some
// unrelated reason — or, worse, fail to be denied at all and be read as a bug in
// the code rather than in the fixture.
func requireTokenLacksAdmin(t *testing.T, token string) {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "expected a JWT")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err, "decoding the token payload")

	var claims struct {
		Roles []string `json:"roles"`
	}
	require.NoError(t, json.Unmarshal(payload, &claims))
	for _, r := range claims.Roles {
		require.NotEqual(t, "admin", r,
			"the supposedly non-administrative fixture holds the admin role — every "+
				"authorization assertion using it would be meaningless")
	}
	require.NotEmpty(t, claims.Roles, "the fixture must hold at least one role, or it "+
		"cannot obtain a project-scoped token and the test refuses for the wrong reason")
}
