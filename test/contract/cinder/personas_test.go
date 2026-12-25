package cinder_test

import (
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	contract "github.com/cobaltcore-dev/lightstack/test/contract"
	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/extensions/backups"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/extensions/limits"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/extensions/quotasets"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/extensions/services"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/extensions/volumetransfers"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/v3/qos"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/v3/snapshots"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/v3/volumes"
	"github.com/gophercloud/gophercloud/openstack/blockstorage/v3/volumetypes"
	"github.com/stretchr/testify/require"
)

// SPEC-039 FR-019, US1/US2: per Block Storage family one read and one write as a reader-only, a
// member-only and a manager-only user, against the server's selected release (LIGHTSTACK_API_VERSION).
// The verdicts are contracts/block-storage-policy.md's: under actual a reader reads and writes
// nothing; under previous the deprecated defaults let any role on the project write what its owner
// may. Block Storage has no rule of the manager's own, so the manager passes what the member passes.
// Administrator rows are refused to all three.

func TestCinderPersonas_Contract(t *testing.T) {
	contract.SkipIfLightstackNotRunning(t)
	rel, err := apiversion.Select(os.Getenv("LIGHTSTACK_API_VERSION"))
	require.NoError(t, err)
	actual := rel.BlockStorage.EnforceNewDefaults

	admin := contract.SetupBlockStorageV3Client(t)
	reader := contract.CallerClients(t, "reader")
	member := contract.CallerClients(t, "member")
	manager := contract.CallerClients(t, "manager")

	// One volume of the project, made by the member, for the reads and the snapshot and backup
	// writes.
	vol, err := volumes.Create(member.BlockStorage, volumes.CreateOpts{Size: 1, Name: "persona-" + uuid.NewString()[:8]}).Extract()
	require.NoError(t, err, "a member creates a volume (volume:create, member)")
	t.Cleanup(func() { _ = volumes.Delete(admin, vol.ID, volumes.DeleteOpts{}).ExtractErr() })
	// The project's quota as it was, restored should a caller's update wrongly pass.
	quota, err := quotasets.Get(admin, member.ProjectID).Extract()
	require.NoError(t, err)
	// The administrator's QoS spec and private volume type, for the administrator-only reads (FR-011).
	spec, err := qos.Create(admin, qos.CreateOpts{Name: "persona-" + uuid.NewString()[:8]}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = qos.Delete(admin, spec.ID, qos.DeleteOpts{}).ExtractErr() })
	private := false
	privateType, err := volumetypes.Create(admin, volumetypes.CreateOpts{Name: "persona-" + uuid.NewString()[:8], IsPublic: &private}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = volumetypes.Delete(admin, privateType.ID).ExtractErr() })

	owner := "member"
	if !actual {
		owner = "reader" // previous: the deprecated admin_or_owner or empty rule admits any role
	}
	steps := []contract.PersonaStep[*gophercloud.ServiceClient]{
		{Family: "volumes", Rule: "volume:get_all", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := volumes.List(c, volumes.ListOpts{}).AllPages()
			return err
		}},
		{Family: "volumes", Rule: "volume:create", Needs: owner, Call: func(c *gophercloud.ServiceClient) error {
			v, err := volumes.Create(c, volumes.CreateOpts{Size: 1}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = volumes.Delete(admin, v.ID, volumes.DeleteOpts{}).ExtractErr() })
			}
			return err
		}},
		// Administrator-only (FR-011): checked after volume:get, which every caller here passes.
		{Family: "volumes", Rule: "volume_extension:volume_admin_actions:force_detach", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			_, err := c.Post(c.ServiceURL("volumes", vol.ID, "action"), map[string]any{"os-force_detach": map[string]any{}}, nil,
				&gophercloud.RequestOpts{OkCodes: []int{http.StatusAccepted}})
			return err
		}},
		{Family: "snapshots", Rule: "volume:get_all_snapshots", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := snapshots.List(c, snapshots.ListOpts{}).AllPages()
			return err
		}},
		{Family: "snapshots", Rule: "volume:create_snapshot", Needs: owner, Call: func(c *gophercloud.ServiceClient) error {
			s, err := snapshots.Create(c, snapshots.CreateOpts{VolumeID: vol.ID}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = snapshots.Delete(admin, s.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "backups", Rule: "backup:get_all", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := backups.List(c, backups.ListOpts{}).AllPages()
			return err
		}},
		{Family: "backups", Rule: "backup:create", Needs: owner, Call: func(c *gophercloud.ServiceClient) error {
			b, err := backups.Create(c, backups.CreateOpts{VolumeID: vol.ID, Name: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = backups.Delete(admin, b.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "transfers", Rule: "volume:get_all_transfers", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := volumetransfers.List(c, volumetransfers.ListOpts{}).AllPages()
			return err
		}},
		// A transfer holds its volume (awaiting-transfer), so each caller offers a volume of its own,
		// which the member creates; the transfer's cleanup runs first and frees it for deletion.
		{Family: "transfers", Rule: "volume:create_transfer", Needs: owner, Call: func(c *gophercloud.ServiceClient) error {
			offered, err := volumes.Create(member.BlockStorage, volumes.CreateOpts{Size: 1, Name: "persona-" + uuid.NewString()[:8]}).Extract()
			require.NoError(t, err, "a member creates the volume to transfer")
			t.Cleanup(func() { _ = volumes.Delete(admin, offered.ID, volumes.DeleteOpts{}).ExtractErr() })
			tr, err := volumetransfers.Create(c, volumetransfers.CreateOpts{VolumeID: offered.ID, Name: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = volumetransfers.Delete(admin, tr.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "groups", Rule: "group:get_all", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := c.Get(c.ServiceURL("groups"), nil, nil)
			return err
		}},
		// gophercloud v1 has no groups client.
		{Family: "groups", Rule: "group:create", Needs: owner, Call: func(c *gophercloud.ServiceClient) error {
			var out struct {
				Group struct {
					ID string `json:"id"`
				} `json:"group"`
			}
			_, err := c.Post(c.ServiceURL("groups"), map[string]any{"group": map[string]any{
				"name": "persona-" + uuid.NewString()[:8], "group_type": "default",
			}}, &out, nil)
			if err == nil {
				t.Cleanup(func() { _, _ = admin.Delete(admin.ServiceURL("groups", out.Group.ID), nil) })
			}
			return err
		}},
		{Family: "manage", Rule: "volume_extension:list_manageable", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			_, err := c.Get(c.ServiceURL("manageable_volumes")+"?host=persona", nil, nil)
			return err
		}},
		{Family: "manage", Rule: "volume_extension:volume_manage", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			var out struct {
				Volume struct {
					ID string `json:"id"`
				} `json:"volume"`
			}
			_, err := c.Post(c.ServiceURL("os-volume-manage"), map[string]any{"volume": map[string]any{
				"host": "persona@backend#pool", "ref": map[string]any{"source-name": "persona-" + uuid.NewString()[:8]},
			}}, &out, nil)
			if err == nil {
				t.Cleanup(func() { _ = volumes.Delete(admin, out.Volume.ID, volumes.DeleteOpts{}).ExtractErr() })
			}
			return err
		}},
		{Family: "types", Rule: "volume_extension:type_get_all", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := volumetypes.List(c, volumetypes.ListOpts{}).AllPages()
			return err
		}},
		{Family: "types", Rule: "volume_extension:volume_type_access:get_all_for_type", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			_, err := volumetypes.ListAccesses(c, privateType.ID).AllPages()
			return err
		}},
		{Family: "types", Rule: "volume_extension:type_create", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			vt, err := volumetypes.Create(c, volumetypes.CreateOpts{Name: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = volumetypes.Delete(admin, vt.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "qos", Rule: "volume_extension:qos_specs_manage:get_all", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			_, err := qos.List(c, qos.ListOpts{}).AllPages()
			return err
		}},
		{Family: "qos", Rule: "volume_extension:qos_specs_manage:get", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			return qos.Get(c, spec.ID).Err
		}},
		{Family: "qos", Rule: "volume_extension:qos_specs_manage:create", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			q, err := qos.Create(c, qos.CreateOpts{Name: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = qos.Delete(admin, q.ID, qos.DeleteOpts{}).ExtractErr() })
			}
			return err
		}},
		{Family: "quotas", Rule: "volume_extension:quotas:show", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := quotasets.Get(c, member.ProjectID).Extract()
			return err
		}},
		{Family: "quotas", Rule: "volume_extension:quotas:update", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			volumesQuota := 1000
			_, err := quotasets.Update(c, member.ProjectID, quotasets.UpdateOpts{Volumes: &volumesQuota}).Extract()
			if err == nil {
				t.Cleanup(func() {
					_, _ = quotasets.Update(admin, member.ProjectID, quotasets.UpdateOpts{Volumes: &quota.Volumes}).Extract()
				})
			}
			return err
		}},
		{Family: "services", Rule: "volume_extension:services:index", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			_, err := services.List(c, services.ListOpts{}).AllPages()
			return err
		}},
		{Family: "limits", Rule: "", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := limits.Get(c).Extract()
			return err
		}},
	}
	contract.CheckPersonas(t, steps, contract.Personas[*gophercloud.ServiceClient]{
		Reader: reader.BlockStorage, Member: member.BlockStorage, Manager: manager.BlockStorage,
	}, contract.PolicyRefusal)
}

// TestCinderAdminOverride_Contract: an administrator reads and deletes another project's volume by
// id (admin or owner), which that project's member can, and a member of a third project cannot see.
func TestCinderAdminOverride_Contract(t *testing.T) {
	contract.SkipIfLightstackNotRunning(t)
	admin := contract.SetupBlockStorageV3Client(t)
	other := contract.CallerClientsOn(t, contract.NewProject(t), "member") // a member of a project of its own

	vol, err := volumes.Create(other.BlockStorage, volumes.CreateOpts{Size: 1}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = volumes.Delete(admin, vol.ID, volumes.DeleteOpts{}).ExtractErr() })

	stranger := contract.CallerClients(t, "member") // a member of the admin's project, not of the other
	_, err = volumes.Get(stranger.BlockStorage, vol.ID).Extract()
	var notFound gophercloud.ErrDefault404
	require.True(t, errors.As(err, &notFound), "a member of another project sees the volume: %v", err)

	_, err = volumes.Get(other.BlockStorage, vol.ID).Extract()
	require.NoError(t, err, "the volume's own member reads it")
	_, err = volumes.Get(admin, vol.ID).Extract()
	require.NoError(t, err, "the administrator reads another project's volume by id")
	require.NoError(t, volumes.Delete(admin, vol.ID, volumes.DeleteOpts{}).ExtractErr(), "the administrator deletes it")
}
