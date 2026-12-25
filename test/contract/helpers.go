package contract_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/projects"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/roles"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/users"
	"github.com/gophercloud/gophercloud/openstack/imageservice/v2/images"
	"github.com/stretchr/testify/require"
)

func SetupNeutronClient(t *testing.T) *gophercloud.ServiceClient {
	t.Helper()

	authURL := getEnvOrDefault("OS_AUTH_URL", "http://localhost:35357/v3")
	username := getEnvOrDefault("OS_USERNAME", "admin")
	password := getEnvOrDefault("OS_PASSWORD", "secret")
	projectName := getEnvOrDefault("OS_PROJECT_NAME", "default")
	domainName := getEnvOrDefault("OS_USER_DOMAIN_NAME", "Default")

	opts := gophercloud.AuthOptions{
		IdentityEndpoint: authURL,
		Username:         username,
		Password:         password,
		TenantName:       projectName,
		DomainName:       domainName,
	}

	provider, err := openstack.AuthenticatedClient(opts)
	require.NoError(t, err, "Failed to create authenticated client")

	client, err := openstack.NewNetworkV2(provider, gophercloud.EndpointOpts{})
	require.NoError(t, err, "Failed to create Neutron client")

	return client
}

// SetupOpenStackClient creates an authenticated OpenStack client for contract testing.
// It uses environment variables (OS_AUTH_URL, OS_USERNAME, etc.) to connect to lightstack.
// This function follows the TDD pattern from Constitution Article III.
func SetupOpenStackClient(t *testing.T) *gophercloud.ProviderClient {
	t.Helper()

	authURL := getEnvOrDefault("OS_AUTH_URL", "http://localhost:35357/v3")
	username := getEnvOrDefault("OS_USERNAME", "admin")
	password := getEnvOrDefault("OS_PASSWORD", "secret")
	projectName := getEnvOrDefault("OS_PROJECT_NAME", "default")
	domainName := getEnvOrDefault("OS_USER_DOMAIN_NAME", "Default")

	opts := gophercloud.AuthOptions{
		IdentityEndpoint: authURL,
		Username:         username,
		Password:         password,
		TenantName:       projectName,
		DomainName:       domainName,
	}

	provider, err := openstack.AuthenticatedClient(opts)
	require.NoError(t, err, "Failed to create authenticated OpenStack client")

	return provider
}

// SetupIdentityV3Client creates a Keystone v3 client for contract testing.
func SetupIdentityV3Client(t *testing.T) *gophercloud.ServiceClient {
	t.Helper()

	provider := SetupOpenStackClient(t)
	client, err := openstack.NewIdentityV3(provider, gophercloud.EndpointOpts{})
	require.NoError(t, err, "Failed to create Keystone v3 client")

	return client
}

// SetupComputeV2Client creates a Nova v2.1 client for contract testing.
func SetupComputeV2Client(t *testing.T) *gophercloud.ServiceClient {
	t.Helper()

	provider := SetupOpenStackClient(t)
	client, err := openstack.NewComputeV2(provider, gophercloud.EndpointOpts{})
	require.NoError(t, err, "Failed to create Nova v2.1 client")

	return client
}

// SetupNetworkV2Client creates a Neutron v2 client for contract testing.
func SetupNetworkV2Client(t *testing.T) *gophercloud.ServiceClient {
	t.Helper()

	provider := SetupOpenStackClient(t)
	client, err := openstack.NewNetworkV2(provider, gophercloud.EndpointOpts{})
	require.NoError(t, err, "Failed to create Neutron v2 client")

	return client
}

// SetupBlockStorageV3Client creates a Cinder v3 client for contract testing.
func SetupBlockStorageV3Client(t *testing.T) *gophercloud.ServiceClient {
	t.Helper()

	provider := SetupOpenStackClient(t)
	client, err := openstack.NewBlockStorageV3(provider, gophercloud.EndpointOpts{})
	require.NoError(t, err, "Failed to create Cinder v3 client")

	return client
}

// SetupImageV2Client creates a Glance v2 client for contract testing.
func SetupImageV2Client(t *testing.T) *gophercloud.ServiceClient {
	t.Helper()

	provider := SetupOpenStackClient(t)
	client, err := openstack.NewImageServiceV2(provider, gophercloud.EndpointOpts{})
	require.NoError(t, err, "Failed to create Glance v2 client")

	return client
}

// Clients are a caller's authenticated service clients (CallerClients).
type Clients struct {
	Provider                                        *gophercloud.ProviderClient
	Identity, Compute, Network, BlockStorage, Image *gophercloud.ServiceClient
	UserID, ProjectID                               string
}

// CallerClients returns the clients of a fresh user holding exactly the named roles on the test project
// (SPEC-039 R12): CallerClientsOn the project the admin's token is scoped to. A persona test asks for
// "reader", "member", "manager", or an operator-defined role it created.
func CallerClients(t *testing.T, roleNames ...string) Clients {
	t.Helper()
	return CallerClientsOn(t, GetProjectIDFromToken(t, SetupIdentityV3Client(t)), roleNames...)
}

// NewProject creates a project of the default domain as the admin and deletes it when the test ends.
// Its name is this run's own, so an interrupted run's leftovers cannot collide with it.
func NewProject(t *testing.T) string {
	t.Helper()
	admin := SetupIdentityV3Client(t)
	project, err := projects.Create(admin, projects.CreateOpts{
		Name: "contract-project-" + uuid.NewString()[:8], DomainID: "default",
	}).Extract()
	require.NoError(t, err, "creating a project")
	t.Cleanup(func() { _ = projects.Delete(admin, project.ID).ExtractErr() })
	return project.ID
}

// CallerClientsOn returns the clients of a fresh user holding exactly the named roles on projectID: as
// the admin it creates a user with a random name and password, assigns each role by name, and
// authenticates as it, scoped to projectID. The token carries the roles' chain, as any token does. The
// user is deleted when the test ends.
func CallerClientsOn(t *testing.T, projectID string, roleNames ...string) Clients {
	t.Helper()
	admin := SetupIdentityV3Client(t)
	name, password := "persona-"+uuid.NewString()[:8], uuid.NewString()
	user, err := users.Create(admin, users.CreateOpts{
		Name: name, DomainID: "default", Password: password, Enabled: gophercloud.Enabled,
	}).Extract()
	require.NoError(t, err, "creating the persona user")
	t.Cleanup(func() { _ = users.Delete(admin, user.ID).ExtractErr() })
	assignRoles(t, admin, user.ID, projectID, roleNames)

	provider, err := openstack.AuthenticatedClient(gophercloud.AuthOptions{
		IdentityEndpoint: getEnvOrDefault("OS_AUTH_URL", "http://localhost:35357/v3"),
		Username:         name,
		Password:         password,
		TenantID:         projectID,
		DomainName:       getEnvOrDefault("OS_USER_DOMAIN_NAME", "Default"),
	})
	require.NoError(t, err, "authenticating as the persona user")
	c := serviceClients(t, provider)
	c.UserID, c.ProjectID = user.ID, projectID
	return c
}

// RoleID returns the id of the role named name, as the admin client reads it.
func RoleID(t *testing.T, admin *gophercloud.ServiceClient, name string) string {
	t.Helper()
	pages, err := roles.List(admin, roles.ListOpts{Name: name}).AllPages()
	require.NoError(t, err, "listing role %s", name)
	found, err := roles.ExtractRoles(pages)
	require.NoError(t, err)
	require.Len(t, found, 1, "role %s", name)
	return found[0].ID
}

// assignRoles gives the user each named role on projectID, as the admin.
func assignRoles(t *testing.T, admin *gophercloud.ServiceClient, userID, projectID string, roleNames []string) {
	t.Helper()
	for _, name := range roleNames {
		require.NoError(t, roles.Assign(admin, RoleID(t, admin, name), roles.AssignOpts{UserID: userID, ProjectID: projectID}).ExtractErr(),
			"assigning role %s", name)
	}
}

// serviceClients are provider's clients of the five services.
func serviceClients(t *testing.T, provider *gophercloud.ProviderClient) Clients {
	t.Helper()
	c := Clients{Provider: provider}
	for _, s := range []struct {
		client **gophercloud.ServiceClient
		new    func(*gophercloud.ProviderClient, gophercloud.EndpointOpts) (*gophercloud.ServiceClient, error)
	}{
		{&c.Identity, openstack.NewIdentityV3}, {&c.Compute, openstack.NewComputeV2}, {&c.Network, openstack.NewNetworkV2},
		{&c.BlockStorage, openstack.NewBlockStorageV3}, {&c.Image, openstack.NewImageServiceV2},
	} {
		client, err := s.new(provider, gophercloud.EndpointOpts{})
		require.NoError(t, err)
		*s.client = client
	}
	return c
}

// personaChain is upstream's role chain, weakest first: a token holding one of them carries every one
// before it as well (SPEC-039 R1), so a persona passes every rule whose persona it reaches.
var personaChain = []string{"reader", "member", "manager", "admin"}

// Reaches reports whether a caller holding persona passes a step whose rule's weakest persona is need
// ("reader", "member", "manager" or "admin"). It fails the test on a name outside the chain, so a
// mistyped step fails instead of reading as a refusal.
func Reaches(t testing.TB, persona, need string) bool {
	t.Helper()
	held, wanted := slices.Index(personaChain, persona), slices.Index(personaChain, need)
	if held < 0 || wanted < 0 {
		t.Fatalf("contract.Reaches: persona outside the chain %v: %q, %q", personaChain, persona, need)
	}
	return held >= wanted
}

// PersonaStep is one read or write of a service family in a persona test (SPEC-039 FR-019): the rule
// that checks it, the rule's weakest persona under the selected release (Reaches), and the call, made
// with a caller's C — its service client, or its Clients.
type PersonaStep[C any] struct {
	Family, Rule, Needs string
	Call                func(C) error
}

// Personas are the three callers a persona test makes every step as, each as its C: its service
// client, or its Clients.
type Personas[C any] struct{ Reader, Member, Manager C }

// as is the caller holding persona.
func (p Personas[C]) as(persona string) C {
	return map[string]C{"reader": p.Reader, "member": p.Member, "manager": p.Manager}[persona]
}

// CheckPersonas makes every step as the reader, the member and the manager, in that order, against
// the server's selected release (LIGHTSTACK_API_VERSION). It fails the test when a caller the step's
// Needs admits gets an error, or a caller it does not admit is not refused as refused reports for the
// step's rule — the service's policy refusal naming that rule.
func CheckPersonas[C any](t *testing.T, steps []PersonaStep[C], callers Personas[C], refused func(err error, rule string) bool) {
	t.Helper()
	rel, err := apiversion.Select(os.Getenv("LIGHTSTACK_API_VERSION"))
	require.NoError(t, err)
	for _, s := range steps {
		for _, persona := range []string{"reader", "member", "manager"} {
			err := s.Call(callers.as(persona))
			allowed := Reaches(t, persona, s.Needs)
			switch {
			case allowed && err != nil:
				t.Errorf("%s %s as %s (%s): %v; want allowed", s.Family, s.Rule, persona, rel.Name, err)
			case !allowed && !refused(err, s.Rule):
				t.Errorf("%s %s as %s (%s): %v; want the policy refusal naming %s", s.Family, s.Rule, persona, rel.Name, err, s.Rule)
			}
		}
	}
}

// PolicyRefusal reports whether err is a 403 carrying oslo.policy's PolicyNotAuthorized message for
// rule, "Policy doesn't allow <rule> to be performed." — Compute's and Block Storage's refusal.
func PolicyRefusal(err error, rule string) bool {
	var e gophercloud.ErrDefault403
	return errors.As(err, &e) && strings.Contains(string(e.Body), "Policy doesn't allow "+rule+" to be performed.")
}

// CreateTestImage creates an active private image in the test client's project and deletes
// it when the test ends. Server create and rebuild, volume create from an image and
// os-reimage refuse an image that does not exist, that the caller cannot see, or that is
// not active, as upstream does, so a test that needs an image uses a real one.
//
// Its data is a few bytes, not a bootable disk: none of those checks reads it. A test that
// boots a real guest uploads its own.
func CreateTestImage(t *testing.T) string {
	t.Helper()
	client := SetupImageV2Client(t)
	img, err := images.Create(client, images.CreateOpts{
		Name:            "contract-test-image",
		ContainerFormat: "bare",
		DiskFormat:      "raw",
	}).Extract()
	require.NoError(t, err, "Failed to create the test image")
	// Runs after the test's own deferred server and volume deletes, so the image is no
	// longer in use by then.
	t.Cleanup(func() { _ = images.Delete(client, img.ID).ExtractErr() })
	UploadTestImageData(t, client, img.ID)
	return img.ID
}

// UploadTestImageData uploads a few bytes to an image, which makes it active.
func UploadTestImageData(t *testing.T, client *gophercloud.ServiceClient, imageID string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, client.ServiceURL("images", imageID, "file"),
		strings.NewReader("lightstack contract test image"))
	require.NoError(t, err)
	req.Header.Set("X-Auth-Token", client.TokenID)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err, "Failed to upload the test image's data")
	resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "uploading the test image's data")
}

// Seed runs one statement against the database the Lightstack under test runs on, for the
// fixtures the API cannot create and their removal, and fails the test when it fails.
// LIGHTSTACK_DB_URL names that database — the variable the server itself reads — so the
// statement reaches the server's database on either backend; the test skips when it is
// unset. It never creates a database: a missing SQLite file fails the test.
func Seed(t *testing.T, sql string, args ...any) {
	t.Helper()
	url := os.Getenv("LIGHTSTACK_DB_URL")
	if url == "" {
		t.Skip("set LIGHTSTACK_DB_URL to the database of the Lightstack under test to seed fixtures")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := database.Open(ctx, url, database.Options{MustExist: true})
	require.NoError(t, err, "open LIGHTSTACK_DB_URL")
	defer db.Close()
	_, err = db.Exec(ctx, sql, args...)
	require.NoError(t, err, "seed the database of the Lightstack under test")
}

// getEnvOrDefault returns environment variable value or default if not set.
func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// GetProjectIDFromToken returns the project the client's token is scoped to, read from Keystone's
// validation of that token (GET /v3/auth/tokens with the token as its own subject). Tests use it to
// build resource URLs scoped to the caller's project. GET /v3/projects is no substitute: for an
// administrator it lists every project, so its first entry may be one another test created.
func GetProjectIDFromToken(t *testing.T, client *gophercloud.ServiceClient) string {
	t.Helper()

	authURL := getEnvOrDefault("OS_AUTH_URL", "http://localhost:35357/v3")
	req, err := http.NewRequest("GET", authURL+"/auth/tokens", nil)
	require.NoError(t, err)
	req.Header.Set("X-Auth-Token", client.TokenID)
	req.Header.Set("X-Subject-Token", client.TokenID)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "validating the client's own token")

	var result struct {
		Token struct {
			Project struct {
				ID string `json:"id"`
			} `json:"project"`
		} `json:"token"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&result))
	require.NotEmpty(t, result.Token.Project.ID, "the client's token is not scoped to a project")
	return result.Token.Project.ID
}

// SkipIfLightstackNotRunning skips the test if Lightstack is not running.
// Use this in contract tests to avoid false failures in CI.
func SkipIfLightstackNotRunning(t *testing.T) {
	t.Helper()

	authURL := getEnvOrDefault("OS_AUTH_URL", "http://localhost:35357/v3")
	opts := gophercloud.AuthOptions{
		IdentityEndpoint: authURL,
		Username:         "admin",
		Password:         "secret",
		TenantName:       "default",
		DomainName:       "Default",
	}

	_, err := openstack.AuthenticatedClient(opts)
	if err != nil {
		t.Skipf("Lightstack not running at %s: %v", authURL, err)
	}
}
