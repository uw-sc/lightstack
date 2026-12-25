package nova_test

import (
	"errors"
	"testing"

	contract "github.com/cobaltcore-dev/lightstack/test/contract"
	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/availabilityzones"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/instanceactions"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/keypairs"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/limits"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/lockunlock"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/migrate"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/quotasets"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/servergroups"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/tags"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/extensions/usage"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/openstack/imageservice/v2/images"
	"github.com/stretchr/testify/require"
)

// SPEC-039 FR-019, US3, US4a: per Compute family one read and one write as a reader-only, a
// member-only and a manager-only user of the test project, and the administrator's override on
// another project's server. The verdicts are contracts/compute-policy.md's, the same under both
// releases: a reader reads its project's resources and writes none of them; a member does both; a
// manager also migrates the project's servers and reads their migrations; the deployment's surfaces
// (flavor management, quota updates, aggregates' kin) refuse all three. Key pairs are the caller's
// own (admin or user), so a reader writes its own.

// m1Small is the seeded flavor a test server boots with.
const m1Small = "00000000-0000-0000-0000-000000000010"

// personaServer is a server of the test project created by c from image, deleted by the administrator
// when the test ends.
func personaServer(t *testing.T, c, admin *gophercloud.ServiceClient, image string) string {
	t.Helper()
	s, err := servers.Create(c, servers.CreateOpts{
		Name: "persona-" + uuid.NewString()[:8], FlavorRef: m1Small, ImageRef: image,
	}).Extract()
	require.NoError(t, err, "creating the persona server")
	t.Cleanup(func() { _ = servers.Delete(admin, s.ID).ExtractErr() })
	return s.ID
}

func TestNovaPersonas_Contract(t *testing.T) {
	skipIfLightstackNotRunning(t)
	admin := contract.SetupComputeV2Client(t)
	reader := contract.CallerClients(t, "reader")
	member := contract.CallerClients(t, "member")
	manager := contract.CallerClients(t, "manager")
	project := member.ProjectID

	// One server of the project, made by the member, for the per-server reads and writes, one for the
	// lock and one for each migration, so no step runs on a server another step has changed: upstream
	// refuses a non-admin's metadata write on a locked server (409, compute/api.py check_instance_lock).
	image := testImageID(t) // every server here boots from it
	server := personaServer(t, member.Compute, admin, image)
	locking := personaServer(t, member.Compute, admin, image)
	migrating := personaServer(t, member.Compute, admin, image)
	liveMigrating := personaServer(t, member.Compute, admin, image)
	t.Cleanup(func() { _ = lockunlock.Unlock(admin, locking).ExtractErr() })
	// The project's quota as it was, restored should a caller's update wrongly pass.
	quota, err := quotasets.Get(admin, project).Extract()
	require.NoError(t, err)

	steps := []contract.PersonaStep[*gophercloud.ServiceClient]{
		{Family: "servers", Rule: "os_compute_api:servers:index", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := servers.List(c, servers.ListOpts{}).AllPages()
			return err
		}},
		{Family: "servers", Rule: "os_compute_api:servers:create", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			s, err := servers.Create(c, servers.CreateOpts{
				Name: "persona-" + uuid.NewString()[:8], FlavorRef: m1Small, ImageRef: image,
			}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = servers.Delete(admin, s.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "server actions", Rule: "os_compute_api:servers:show", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return servers.Get(c, server).Err
		}},
		{Family: "server actions", Rule: "os_compute_api:os-lock-server:lock", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			return lockunlock.Lock(c, locking).ExtractErr()
		}},
		{Family: "instance actions", Rule: "os_compute_api:os-instance-actions:list", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := instanceactions.List(c, server, nil).AllPages()
			return err
		}},
		{Family: "metadata", Rule: "os_compute_api:server-metadata:index", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return servers.Metadata(c, server).Err
		}},
		{Family: "metadata", Rule: "os_compute_api:server-metadata:create", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			return servers.UpdateMetadata(c, server, servers.MetadataOpts{"persona": "set"}).Err
		}},
		{Family: "tags", Rule: "os_compute_api:os-server-tags:index", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return tags.List(c, server).Err
		}},
		{Family: "tags", Rule: "os_compute_api:os-server-tags:update", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			return tags.Add(c, server, "persona").ExtractErr()
		}},
		{Family: "flavors", Rule: "os_compute_api:os-flavor-extra-specs:index", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return flavors.ListExtraSpecs(c, m1Small).Err
		}},
		{Family: "flavors", Rule: "os_compute_api:os-flavor-manage:create", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			disk := 1
			f, err := flavors.Create(c, flavors.CreateOpts{
				Name: "persona-" + uuid.NewString()[:8], RAM: 512, VCPUs: 1, Disk: &disk,
			}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = flavors.Delete(admin, f.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "key pairs", Rule: "os_compute_api:os-keypairs:index", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := keypairs.List(c, keypairs.ListOpts{}).AllPages()
			return err
		}},
		{Family: "key pairs", Rule: "os_compute_api:os-keypairs:create", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			kp, err := keypairs.Create(c, keypairs.CreateOpts{Name: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = keypairs.Delete(c, kp.Name, keypairs.DeleteOpts{}).ExtractErr() })
			}
			return err
		}},
		{Family: "server groups", Rule: "os_compute_api:os-server-groups:index", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := servergroups.List(c, servergroups.ListOpts{}).AllPages()
			return err
		}},
		{Family: "server groups", Rule: "os_compute_api:os-server-groups:create", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			g, err := servergroups.Create(c, servergroups.CreateOpts{
				Name: "persona-" + uuid.NewString()[:8], Policies: []string{"affinity"},
			}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = servergroups.Delete(admin, g.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "quotas", Rule: "os_compute_api:os-quota-sets:show", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return quotasets.Get(c, project).Err
		}},
		{Family: "quotas", Rule: "os_compute_api:os-quota-sets:update", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			instances := 1000
			err := quotasets.Update(c, project, quotasets.UpdateOpts{Instances: &instances}).Err
			if err == nil {
				t.Cleanup(func() { _ = quotasets.Update(admin, project, quotasets.UpdateOpts{Instances: &quota.Instances}).Err })
			}
			return err
		}},
		{Family: "availability zones", Rule: "os_compute_api:os-availability-zone:list", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := availabilityzones.List(c).AllPages()
			return err
		}},
		{Family: "availability zones", Rule: "os_compute_api:os-availability-zone:detail", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			_, err := availabilityzones.ListDetail(c).AllPages()
			return err
		}},
		{Family: "limits", Rule: "os_compute_api:limits", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return limits.Get(c, limits.GetOpts{}).Err
		}},
		{Family: "usage", Rule: "os_compute_api:os-simple-tenant-usage:show", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := usage.SingleTenant(c, project, usage.SingleTenantOpts{}).AllPages()
			return err
		}},
		// The manager's: a migration without a destination host (naming one is the administrator's),
		// and the project's migration records.
		{Family: "migrations", Rule: "os_compute_api:os-migrate-server:migrate", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			return migrate.Migrate(c, migrating).ExtractErr()
		}},
		{Family: "migrations", Rule: "os_compute_api:os-migrate-server:migrate_live", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			blockMigration := false
			return migrate.LiveMigrate(c, liveMigrating, migrate.LiveMigrateOpts{BlockMigration: &blockMigration}).ExtractErr()
		}},
		{Family: "migrations", Rule: "os_compute_api:servers:migrations:index", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			// gophercloud v1 has no server-migrations client; the route is upstream's from 2.23.
			_, err := c.Get(c.ServiceURL("servers", migrating, "migrations"), nil, &gophercloud.RequestOpts{
				MoreHeaders: map[string]string{"OpenStack-API-Version": "compute 2.23"},
			})
			return err
		}},
		{Family: "migrations", Rule: "os_compute_api:os-migrations:index", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			_, err := c.Get(c.ServiceURL("os-migrations")+"?project_id="+project, nil, nil)
			return err
		}},
	}
	contract.CheckPersonas(t, steps, contract.Personas[*gophercloud.ServiceClient]{
		Reader: reader.Compute, Member: member.Compute, Manager: manager.Compute,
	}, contract.PolicyRefusal)
}

// TestNovaAdminOverride_Contract: an administrator reads and locks another project's server by id
// (upstream's role:admin in every server rule), which a member of a third project cannot see: 404.
func TestNovaAdminOverride_Contract(t *testing.T) {
	skipIfLightstackNotRunning(t)
	admin := contract.SetupComputeV2Client(t)
	other := contract.CallerClientsOn(t, contract.NewProject(t), "member").Compute
	// The other project boots from a public image: the fixture image is private to the admin's.
	image := testImageID(t)
	_, err := images.Update(contract.SetupImageV2Client(t), image, images.UpdateOpts{
		images.UpdateVisibility{Visibility: images.ImageVisibilityPublic},
	}).Extract()
	require.NoError(t, err, "making the fixture image public")
	s, err := servers.Create(other, servers.CreateOpts{
		Name: "persona-" + uuid.NewString()[:8], FlavorRef: m1Small, ImageRef: image,
	}).Extract()
	require.NoError(t, err, "creating the other project's server")
	server := s.ID
	t.Cleanup(func() { _ = servers.Delete(admin, server).ExtractErr() })
	t.Cleanup(func() { _ = lockunlock.Unlock(admin, server).ExtractErr() })

	stranger := contract.CallerClients(t, "member") // a member of the admin's project, not of the other
	var notFound gophercloud.ErrDefault404
	require.True(t, errors.As(servers.Get(stranger.Compute, server).Err, &notFound),
		"a member of another project sees the server")
	require.True(t, errors.As(lockunlock.Lock(stranger.Compute, server).ExtractErr(), &notFound),
		"a member of another project reaches the server's lock")

	require.NoError(t, servers.Get(admin, server).Err, "the administrator reads another project's server by id")
	require.NoError(t, lockunlock.Lock(admin, server).ExtractErr(), "the administrator locks it")
}
