package keystone_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	contract "github.com/cobaltcore-dev/lightstack/test/contract"
	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/applicationcredentials"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/credentials"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/domains"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/extensions/ec2credentials"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/groups"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/projects"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/roles"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/services"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/tokens"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/users"
	"github.com/stretchr/testify/require"
)

// SPEC-039 FR-019, US3, US4a: per Identity family one read and one write as a reader-only, a
// member-only and a manager-only user, against the server's selected release (LIGHTSTACK_API_VERSION;
// both releases have the same table). The verdicts are contracts/identity-policy.md's: a user reads its
// own record, project, project's domain and credentials; the collections and writes of the management
// surface are the administrator's; an EC2 credential needs member; a manager reads the roles it may
// manage — manager, member, reader — and no other.

// refusedBy reports whether err is Identity's policy refusal naming rule (keystone/exception.py
// ForbiddenAction).
func refusedBy(err error, rule string) bool {
	var e gophercloud.ErrDefault403
	return errors.As(err, &e) &&
		strings.Contains(string(e.Body), "You are not authorized to perform the requested action: "+rule+".")
}

func TestKeystonePersonas_Contract(t *testing.T) {
	skipIfLightstackNotRunning(t)
	admin := contract.SetupIdentityV3Client(t)
	reader := contract.CallerClients(t, "reader")
	member := contract.CallerClients(t, "member")
	manager := contract.CallerClients(t, "manager")
	project, err := projects.Get(admin, member.ProjectID).Extract()
	require.NoError(t, err)
	domain, err := domains.Get(admin, project.DomainID).Extract()
	require.NoError(t, err)
	// The shared project's and domain's descriptions as they were, restored should a caller's update
	// wrongly pass.
	t.Cleanup(func() {
		_, _ = projects.Update(admin, project.ID, projects.UpdateOpts{Description: &project.Description}).Extract()
		_, _ = domains.Update(admin, domain.ID, domains.UpdateOpts{Description: &domain.Description}).Extract()
	})
	memberRole, adminRole := contract.RoleID(t, admin, "member"), contract.RoleID(t, admin, "admin")

	description := "persona-" + uuid.NewString()[:8]
	steps := []contract.PersonaStep[contract.Clients]{
		{Family: "users", Rule: "identity:get_user", Needs: "reader", Call: func(c contract.Clients) error {
			_, err := users.Get(c.Identity, c.UserID).Extract()
			return err
		}},
		{Family: "users", Rule: "identity:update_user", Needs: "admin", Call: func(c contract.Clients) error {
			_, err := users.Update(c.Identity, c.UserID, users.UpdateOpts{Description: &description}).Extract()
			return err
		}},
		{Family: "projects", Rule: "identity:get_project", Needs: "reader", Call: func(c contract.Clients) error {
			_, err := projects.Get(c.Identity, c.ProjectID).Extract()
			return err
		}},
		{Family: "projects", Rule: "identity:update_project", Needs: "admin", Call: func(c contract.Clients) error {
			_, err := projects.Update(c.Identity, c.ProjectID, projects.UpdateOpts{Description: &description}).Extract()
			return err
		}},
		{Family: "domains", Rule: "identity:get_domain", Needs: "reader", Call: func(c contract.Clients) error {
			_, err := domains.Get(c.Identity, project.DomainID).Extract()
			return err
		}},
		{Family: "domains", Rule: "identity:update_domain", Needs: "admin", Call: func(c contract.Clients) error {
			_, err := domains.Update(c.Identity, project.DomainID, domains.UpdateOpts{Description: &description}).Extract()
			return err
		}},
		{Family: "roles", Rule: "identity:list_roles", Needs: "admin", Call: func(c contract.Clients) error {
			_, err := roles.List(c.Identity, roles.ListOpts{}).AllPages()
			return err
		}},
		// The manager's: a role it may manage (domain_managed_target_role), and not the admin role.
		{Family: "roles", Rule: "identity:get_role", Needs: "manager", Call: func(c contract.Clients) error {
			_, err := roles.Get(c.Identity, memberRole).Extract()
			return err
		}},
		{Family: "roles", Rule: "identity:get_role", Needs: "admin", Call: func(c contract.Clients) error {
			_, err := roles.Get(c.Identity, adminRole).Extract()
			return err
		}},
		{Family: "roles", Rule: "identity:create_role", Needs: "admin", Call: func(c contract.Clients) error {
			r, err := roles.Create(c.Identity, roles.CreateOpts{Name: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = roles.Delete(admin, r.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "groups", Rule: "identity:list_groups", Needs: "admin", Call: func(c contract.Clients) error {
			_, err := groups.List(c.Identity, groups.ListOpts{}).AllPages()
			return err
		}},
		{Family: "groups", Rule: "identity:create_group", Needs: "admin", Call: func(c contract.Clients) error {
			g, err := groups.Create(c.Identity, groups.CreateOpts{Name: "persona-" + uuid.NewString()[:8], DomainID: project.DomainID}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = groups.Delete(admin, g.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "services", Rule: "identity:list_services", Needs: "admin", Call: func(c contract.Clients) error {
			_, err := services.List(c.Identity, services.ListOpts{}).AllPages()
			return err
		}},
		{Family: "services", Rule: "identity:create_service", Needs: "admin", Call: func(c contract.Clients) error {
			s, err := services.Create(c.Identity, services.CreateOpts{Type: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = services.Delete(admin, s.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "credentials", Rule: "identity:list_credentials", Needs: "reader", Call: func(c contract.Clients) error {
			_, err := credentials.List(c.Identity, credentials.ListOpts{}).AllPages()
			return err
		}},
		{Family: "credentials", Rule: "identity:create_credential", Needs: "reader", Call: func(c contract.Clients) error {
			cr, err := credentials.Create(c.Identity, credentials.CreateOpts{UserID: c.UserID, Type: "cert", Blob: "persona"}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = credentials.Delete(admin, cr.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "ec2 credentials", Rule: "identity:ec2_list_credentials", Needs: "reader", Call: func(c contract.Clients) error {
			_, err := ec2credentials.List(c.Identity, c.UserID).AllPages()
			return err
		}},
		{Family: "ec2 credentials", Rule: "identity:ec2_create_credential", Needs: "member", Call: func(c contract.Clients) error {
			cr, err := ec2credentials.Create(c.Identity, c.UserID, ec2credentials.CreateOpts{TenantID: c.ProjectID}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = ec2credentials.Delete(admin, c.UserID, cr.Access).ExtractErr() })
			}
			return err
		}},
		{Family: "application credentials", Rule: "identity:list_application_credentials", Needs: "reader", Call: func(c contract.Clients) error {
			_, err := applicationcredentials.List(c.Identity, c.UserID, applicationcredentials.ListOpts{}).AllPages()
			return err
		}},
		{Family: "application credentials", Rule: "identity:create_application_credential", Needs: "reader", Call: func(c contract.Clients) error {
			ac, err := applicationcredentials.Create(c.Identity, c.UserID, applicationcredentials.CreateOpts{Name: "persona-" + uuid.NewString()[:8]}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = applicationcredentials.Delete(admin, c.UserID, ac.ID).ExtractErr() })
			}
			return err
		}},
	}
	contract.CheckPersonas(t, steps, contract.Personas[contract.Clients]{Reader: reader, Member: member, Manager: manager}, refusedBy)
}

// TestKeystoneTokenRoles_Contract (SPEC-039 FR-019, R1): a token lists its user's role on the project and
// every role of the chain below it — reader alone, member with reader, manager with member and reader —
// as the token's validation renders it.
func TestKeystoneTokenRoles_Contract(t *testing.T) {
	skipIfLightstackNotRunning(t)
	for persona, want := range map[string][]string{
		"reader":  {"reader"},
		"member":  {"member", "reader"},
		"manager": {"manager", "member", "reader"},
	} {
		c := contract.CallerClients(t, persona)
		got, err := tokens.Get(c.Identity, c.Provider.TokenID).ExtractRoles()
		require.NoError(t, err, "validating the %s's own token", persona)
		names := make([]string, 0, len(got))
		for _, r := range got {
			names = append(names, r.Name)
		}
		slices.Sort(names)
		require.Equal(t, want, names, "the %s's token roles", persona)
	}
}

// TestKeystoneAdminOverride_Contract: the administrator reads another user's record and manages its
// EC2 credentials (admin or self), which another member cannot; but it cannot create an application
// credential for another user — create_application_credential is the user's alone, upstream's one
// rule without an administrator clause.
func TestKeystoneAdminOverride_Contract(t *testing.T) {
	skipIfLightstackNotRunning(t)
	admin := contract.SetupIdentityV3Client(t)
	target := contract.CallerClients(t, "member")
	stranger := contract.CallerClients(t, "member")

	_, err := users.Get(stranger.Identity, target.UserID).Extract()
	require.True(t, refusedBy(err, "identity:get_user"), "another member reads the user: %v", err)
	_, err = users.Get(admin, target.UserID).Extract()
	require.NoError(t, err, "the administrator reads another user")

	_, err = ec2credentials.Create(stranger.Identity, target.UserID, ec2credentials.CreateOpts{TenantID: target.ProjectID}).Extract()
	require.True(t, refusedBy(err, "identity:ec2_create_credential"), "another member mints the user's EC2 credential: %v", err)
	cred, err := ec2credentials.Create(admin, target.UserID, ec2credentials.CreateOpts{TenantID: target.ProjectID}).Extract()
	require.NoError(t, err, "the administrator mints another user's EC2 credential")
	err = ec2credentials.Delete(stranger.Identity, target.UserID, cred.Access).ExtractErr()
	require.True(t, refusedBy(err, "identity:ec2_delete_credential"), "another member deletes the user's EC2 credential: %v", err)
	require.NoError(t, ec2credentials.Delete(admin, target.UserID, cred.Access).ExtractErr(),
		"the administrator deletes another user's EC2 credential")

	_, err = applicationcredentials.Create(admin, target.UserID, applicationcredentials.CreateOpts{Name: "persona-" + uuid.NewString()[:8]}).Extract()
	require.True(t, refusedBy(err, "identity:create_application_credential"),
		"the administrator creates another user's application credential: %v", err)
}
