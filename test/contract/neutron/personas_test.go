package neutron_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	contract "github.com/cobaltcore-dev/lightstack/test/contract"
	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack/identity/v3/roles"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/external"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/layer3/addressscopes"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/layer3/routers"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/qos/policies"
	qosrules "github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/qos/rules"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/quotas"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/rbacpolicies"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/subnetpools"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/extensions/trunks"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/openstack/networking/v2/subnets"
	"github.com/stretchr/testify/require"
)

// SPEC-039 FR-019, US3, US4a (T057, T070): per Network family one read (a show by id) and one write as a reader-only,
// a member-only and a manager-only user of the test project, against contracts/network-policy.md §2,
// which is the same for both releases here (the per-release port rules are #676's). A reader reads and
// writes nothing; a member writes what the member persona allows; the manager's writes — QoS policies
// and their bandwidth-limit rules, metering labels, a chosen floating IP address, a port's MAC address,
// another project's quota — are a manager's alone. A refused write answers 403 PolicyNotAuthorized
// "rule:<rule> is disallowed by policy" (§1.4) — the reader can see what it writes to, so a refused
// update or member action is 403, not 404 (§1.3).

// refusedWith reports whether err is Network's policy refusal naming rule: 403 PolicyNotAuthorized
// whose match rule names the route's rule (an attribute rule may follow it, §1.4).
func refusedWith(err error, rule string) bool {
	var e gophercloud.ErrDefault403
	if !errors.As(err, &e) {
		return false
	}
	body := string(e.Body)
	return strings.Contains(body, "PolicyNotAuthorized") && strings.Contains(body, "rule:"+rule) &&
		strings.Contains(body, "is disallowed by policy")
}

// personaFixtures are the resources of the test project the steps read and write to. The member's: a
// network (whose subnets' second octet is octet) with a subnet, a security group with a rule, a router,
// a port, a floating IP, an RBAC policy, a trunk, an address scope and a subnet pool. The
// administrator's: an external network for floating IPs (externalPrefix is its subnet's first three
// octets), a QoS policy and a metering label of the test project, and another project, whose quota a
// manager reads. Each read step shows one of them by id, so a reader its rule refuses gets 404, where a
// filtered list would answer 200 without it.
type personaFixtures struct {
	network, subnet, group, rule, router, port, floatingIP, rbacPolicy, trunk, addressScope, subnetPool string
	external, externalPrefix, qosPolicy, meteringLabel, otherProject                                    string
	octet                                                                                               int
}

func newPersonaFixtures(t *testing.T, admin, member *gophercloud.ServiceClient) personaFixtures {
	t.Helper()
	f := personaFixtures{octet: 10 + rand.IntN(200)}
	adminFixtures(t, admin, &f)
	memberNetworkFixtures(t, admin, member, &f)
	memberFixtures(t, admin, member, &f)
	return f
}

// deleteWhenDone deletes the resource at the admin's url when the test ends.
func deleteWhenDone(t *testing.T, admin *gophercloud.ServiceClient, path ...string) {
	t.Cleanup(func() { _, _ = admin.Delete(admin.ServiceURL(path...), nil) })
}

// adminFixtures are the administrator's: the external network and its subnet, the QoS policy, the
// metering label and the other project.
func adminFixtures(t *testing.T, admin *gophercloud.ServiceClient, f *personaFixtures) {
	t.Helper()
	tag := uuid.NewString()[:8]
	isExternal := true
	ext, err := networks.Create(admin, external.CreateOptsExt{
		CreateOptsBuilder: networks.CreateOpts{Name: "persona-ext-" + tag},
		External:          &isExternal,
	}).Extract()
	require.NoError(t, err, "the administrator creates an external network")
	deleteWhenDone(t, admin, "networks", ext.ID)
	f.external, f.externalPrefix = ext.ID, fmt.Sprintf("100.%d.%d", 64+rand.IntN(20), rand.IntN(250))
	extSubnet, err := subnets.Create(admin, subnets.CreateOpts{
		NetworkID: ext.ID, CIDR: f.externalPrefix + ".0/24", IPVersion: gophercloud.IPv4,
	}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "subnets", extSubnet.ID)

	qos, err := policies.Create(admin, policies.CreateOpts{Name: "persona-qos-" + tag}).Extract()
	require.NoError(t, err, "the administrator creates a QoS policy of the test project")
	deleteWhenDone(t, admin, "qos", "policies", qos.ID)
	f.qosPolicy = qos.ID

	label, err := createMeteringLabel(t, admin, admin, "persona-label-"+tag)
	require.NoError(t, err, "the administrator creates a metering label of the test project")
	f.meteringLabel = label
	f.otherProject = contract.NewProject(t)
}

// createMeteringLabel creates a metering label as c, deleted by admin when the test ends, and returns
// its id. gophercloud v1 has no metering client.
func createMeteringLabel(t *testing.T, c, admin *gophercloud.ServiceClient, name string) (string, error) {
	t.Helper()
	var out struct {
		Label struct {
			ID string `json:"id"`
		} `json:"metering_label"`
	}
	_, err := c.Post(c.ServiceURL("metering", "metering-labels"), map[string]any{"metering_label": map[string]any{"name": name}}, &out, nil)
	if err == nil {
		deleteWhenDone(t, admin, "metering", "metering-labels", out.Label.ID)
	}
	return out.Label.ID, err
}

// memberNetworkFixtures are the member's network, subnet, security group and its rule, router and port.
func memberNetworkFixtures(t *testing.T, admin, member *gophercloud.ServiceClient, f *personaFixtures) {
	t.Helper()
	tag := uuid.NewString()[:8]
	net, err := networks.Create(member, networks.CreateOpts{Name: "persona-net-" + tag}).Extract()
	require.NoError(t, err, "a member creates a network (create_network, member)")
	deleteWhenDone(t, admin, "networks", net.ID)
	sub, err := subnets.Create(member, subnets.CreateOpts{
		NetworkID: net.ID, CIDR: fmt.Sprintf("10.%d.1.0/24", f.octet), IPVersion: gophercloud.IPv4,
	}).Extract()
	require.NoError(t, err, "a member creates a subnet on its network (create_subnet, member(net))")
	deleteWhenDone(t, admin, "subnets", sub.ID)
	group, err := groups.Create(member, groups.CreateOpts{Name: "persona-sg-" + tag}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "security-groups", group.ID)
	rule, err := rules.Create(member, rules.CreateOpts{
		SecGroupID: group.ID, Direction: rules.DirIngress, EtherType: rules.EtherType4,
		Protocol: rules.ProtocolTCP, PortRangeMin: 22, PortRangeMax: 22,
	}).Extract()
	require.NoError(t, err)
	router, err := routers.Create(member, routers.CreateOpts{Name: "persona-router-" + tag}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "routers", router.ID)
	f.network, f.subnet, f.group, f.rule, f.router = net.ID, sub.ID, group.ID, rule.ID, router.ID
	f.port = memberPort(t, admin, member, f.network, "persona-port-"+tag)
}

// memberPort creates a port on network as the member, deleted by the administrator when the test ends.
func memberPort(t *testing.T, admin, member *gophercloud.ServiceClient, network, name string) string {
	t.Helper()
	port, err := ports.Create(member, ports.CreateOpts{NetworkID: network, Name: name}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "ports", port.ID)
	return port.ID
}

// memberFixtures are the member's floating IP, RBAC policy, trunk (on a port of its own), address scope
// and subnet pool, on the network memberNetworkFixtures made.
func memberFixtures(t *testing.T, admin, member *gophercloud.ServiceClient, f *personaFixtures) {
	t.Helper()
	tag := uuid.NewString()[:8]
	fip, err := floatingips.Create(member, floatingips.CreateOpts{FloatingNetworkID: f.external}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "floatingips", fip.ID)
	rbac, err := rbacpolicies.Create(member, rbacpolicies.CreateOpts{
		Action: rbacpolicies.ActionAccessShared, ObjectType: "network", ObjectID: f.network, TargetTenant: uuid.NewString(),
	}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "rbac-policies", rbac.ID)
	trunk, err := trunks.Create(member, trunks.CreateOpts{
		Name: "persona-trunk-" + tag, PortID: memberPort(t, admin, member, f.network, "persona-trunk-port-"+tag),
	}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "trunks", trunk.ID)
	scope, err := addressscopes.Create(member, addressscopes.CreateOpts{Name: "persona-scope-" + tag, IPVersion: 4}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "address-scopes", scope.ID)
	pool, err := subnetpools.Create(member, subnetpools.CreateOpts{
		Name: "persona-pool-" + tag, Prefixes: []string{fmt.Sprintf("172.%d.0.0/16", 16+rand.IntN(16))},
		DefaultPrefixLen: 24, MinPrefixLen: 16, MaxPrefixLen: 28,
	}).Extract()
	require.NoError(t, err)
	deleteWhenDone(t, admin, "subnetpools", pool.ID)
	f.floatingIP, f.rbacPolicy, f.trunk, f.addressScope, f.subnetPool = fip.ID, rbac.ID, trunk.ID, scope.ID, pool.ID
}

func TestNeutronPersonas_Contract(t *testing.T) {
	contract.SkipIfLightstackNotRunning(t)
	admin := contract.SetupNetworkV2Client(t)
	reader := contract.CallerClients(t, "reader")
	member := contract.CallerClients(t, "member")
	manager := contract.CallerClients(t, "manager")
	f := newPersonaFixtures(t, admin, member.Network)
	name := func() string { return "persona-" + uuid.NewString()[:8] }

	// A write both the member and the manager pass consumes a resource of its own, which the
	// administrator makes in the test project: a subnet to attach to the router, a port to trunk.
	nextSubnet := 2
	freshSubnet := func() string {
		sub, err := subnets.Create(admin, subnets.CreateOpts{
			NetworkID: f.network, CIDR: fmt.Sprintf("10.%d.%d.0/24", f.octet, nextSubnet), IPVersion: gophercloud.IPv4,
		}).Extract()
		require.NoError(t, err)
		nextSubnet++
		t.Cleanup(func() { _ = subnets.Delete(admin, sub.ID).ExtractErr() })
		return sub.ID
	}
	freshPort := func() string {
		p, err := ports.Create(admin, ports.CreateOpts{NetworkID: f.network, Name: name()}).Extract()
		require.NoError(t, err)
		t.Cleanup(func() { _ = ports.Delete(admin, p.ID).ExtractErr() })
		return p.ID
	}

	steps := []contract.PersonaStep[*gophercloud.ServiceClient]{
		{Family: "networks", Rule: "get_network", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return networks.Get(c, f.network).Err
		}},
		{Family: "networks", Rule: "create_network", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			n, err := networks.Create(c, networks.CreateOpts{Name: name()}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = networks.Delete(admin, n.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "subnets", Rule: "get_subnet", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return subnets.Get(c, f.subnet).Err
		}},
		{Family: "subnets", Rule: "update_subnet", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			n := name()
			return subnets.Update(c, f.subnet, subnets.UpdateOpts{Name: &n}).Err
		}},
		{Family: "ports", Rule: "get_port", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return ports.Get(c, f.port).Err
		}},
		{Family: "ports", Rule: "create_port", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			p, err := ports.Create(c, ports.CreateOpts{NetworkID: f.network, Name: name()}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = ports.Delete(admin, p.ID).ExtractErr() })
			}
			return err
		}},
		// The manager's: a port's MAC address, on its network's project (manager(net)). gophercloud v1's
		// port update has no MAC address.
		{Family: "ports", Rule: "update_port:mac_address", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			mac := fmt.Sprintf("fa:16:3e:%02x:%02x:%02x", rand.IntN(256), rand.IntN(256), rand.IntN(256))
			_, err := c.Put(c.ServiceURL("ports", f.port), map[string]any{"port": map[string]any{"mac_address": mac}}, nil,
				&gophercloud.RequestOpts{OkCodes: []int{http.StatusOK}})
			return err
		}},
		{Family: "security groups", Rule: "get_security_group", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return groups.Get(c, f.group).Err
		}},
		{Family: "security groups", Rule: "update_security_group", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			return groups.Update(c, f.group, groups.UpdateOpts{Name: name()}).Err
		}},
		{Family: "security group rules", Rule: "get_security_group_rule", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return rules.Get(c, f.rule).Err
		}},
		{Family: "security group rules", Rule: "create_security_group_rule", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			port := 1024 + rand.IntN(60000)
			r, err := rules.Create(c, rules.CreateOpts{
				SecGroupID: f.group, Direction: rules.DirEgress, EtherType: rules.EtherType4,
				Protocol: rules.ProtocolTCP, PortRangeMin: port, PortRangeMax: port,
			}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = rules.Delete(admin, r.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "routers", Rule: "get_router", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return routers.Get(c, f.router).Err
		}},
		// A member action upstream's served stack does not police; Lightstack enforces its registered
		// rule (FR-017b).
		{Family: "routers", Rule: "add_router_interface", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			subnet := freshSubnet()
			_, err := routers.AddInterface(c, f.router, routers.AddInterfaceOpts{SubnetID: subnet}).Extract()
			if err == nil {
				t.Cleanup(func() {
					_, _ = routers.RemoveInterface(admin, f.router, routers.RemoveInterfaceOpts{SubnetID: subnet}).Extract()
				})
			}
			return err
		}},
		{Family: "floating IPs", Rule: "get_floatingip", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return floatingips.Get(c, f.floatingIP).Err
		}},
		{Family: "floating IPs", Rule: "create_floatingip", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			fip, err := floatingips.Create(c, floatingips.CreateOpts{FloatingNetworkID: f.external}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = floatingips.Delete(admin, fip.ID).ExtractErr() })
			}
			return err
		}},
		// The manager's: choosing the address.
		{Family: "floating IPs", Rule: "create_floatingip:floating_ip_address", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			fip, err := floatingips.Create(c, floatingips.CreateOpts{
				FloatingNetworkID: f.external, FloatingIP: f.externalPrefix + ".200",
			}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = floatingips.Delete(admin, fip.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "QoS policies", Rule: "get_policy", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return policies.Get(c, f.qosPolicy).Err
		}},
		// The manager's.
		{Family: "QoS policies", Rule: "create_policy", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			p, err := policies.Create(c, policies.CreateOpts{Name: name()}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = policies.Delete(admin, p.ID).ExtractErr() })
			}
			return err
		}},
		// The manager's, on the policy's project (manager(parent)).
		{Family: "QoS policies", Rule: "create_policy_bandwidth_limit_rule", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			r, err := qosrules.CreateBandwidthLimitRule(c, f.qosPolicy, qosrules.CreateBandwidthLimitRuleOpts{MaxKBps: 1000}).ExtractBandwidthLimitRule()
			if err == nil {
				t.Cleanup(func() { _ = qosrules.DeleteBandwidthLimitRule(admin, f.qosPolicy, r.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "RBAC policies", Rule: "get_rbac_policy", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return rbacpolicies.Get(c, f.rbacPolicy).Err
		}},
		{Family: "RBAC policies", Rule: "create_rbac_policy", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			p, err := rbacpolicies.Create(c, rbacpolicies.CreateOpts{
				Action: rbacpolicies.ActionAccessShared, ObjectType: "network", ObjectID: f.network, TargetTenant: uuid.NewString(),
			}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = rbacpolicies.Delete(admin, p.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "trunks", Rule: "get_trunk", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return trunks.Get(c, f.trunk).Err
		}},
		{Family: "trunks", Rule: "create_trunk", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			tr, err := trunks.Create(c, trunks.CreateOpts{Name: name(), PortID: freshPort()}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = trunks.Delete(admin, tr.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "address scopes", Rule: "get_address_scope", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return addressscopes.Get(c, f.addressScope).Err
		}},
		{Family: "address scopes", Rule: "create_address_scope", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			s, err := addressscopes.Create(c, addressscopes.CreateOpts{Name: name(), IPVersion: 4}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = addressscopes.Delete(admin, s.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "subnet pools", Rule: "get_subnetpool", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return subnetpools.Get(c, f.subnetPool).Err
		}},
		{Family: "subnet pools", Rule: "create_subnetpool", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			p, err := subnetpools.Create(c, subnetpools.CreateOpts{
				// The prefix lengths named: Lightstack answers default_prefixlen null without them,
				// which gophercloud cannot decode (a gap of its own, not the policy's).
				Name: name(), Prefixes: []string{fmt.Sprintf("10.%d.0.0/16", 100+rand.IntN(100))},
				DefaultPrefixLen: 24, MinPrefixLen: 16, MaxPrefixLen: 28,
			}).Extract()
			if err == nil {
				t.Cleanup(func() { _ = subnetpools.Delete(admin, p.ID).ExtractErr() })
			}
			return err
		}},
		{Family: "metering labels", Rule: "get_metering_label", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := c.Get(c.ServiceURL("metering", "metering-labels", f.meteringLabel), nil, nil)
			return err
		}},
		// The manager's.
		{Family: "metering labels", Rule: "create_metering_label", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			_, err := createMeteringLabel(t, c, admin, name())
			return err
		}},
		// Another project's quota: the manager's of the caller's own project (its own needs no rule).
		{Family: "quotas", Rule: "get_quota", Needs: "manager", Call: func(c *gophercloud.ServiceClient) error {
			return quotas.Get(c, f.otherProject).Err
		}},
	}
	contract.CheckPersonas(t, steps, contract.Personas[*gophercloud.ServiceClient]{
		Reader: reader.Network, Member: member.Network, Manager: manager.Network,
	}, refusedWith)
}

// TestNeutronPersonasListsFilter_Contract: a list is filtered, never refused (§1.3): a reader lists the
// project's private network; a user holding only an operator-defined role gets 200 without it.
func TestNeutronPersonasListsFilter_Contract(t *testing.T) {
	contract.SkipIfLightstackNotRunning(t)
	admin := contract.SetupNetworkV2Client(t)
	member := contract.CallerClients(t, "member")
	reader := contract.CallerClients(t, "reader")

	net, err := networks.Create(member.Network, networks.CreateOpts{Name: "persona-list-" + uuid.NewString()[:8]}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = networks.Delete(admin, net.ID).ExtractErr() })

	ids := func(c *gophercloud.ServiceClient) []string {
		pages, err := networks.List(c, networks.ListOpts{ID: net.ID}).AllPages()
		require.NoError(t, err, "a list is never refused")
		all, err := networks.ExtractNetworks(pages)
		require.NoError(t, err)
		var out []string
		for _, n := range all {
			out = append(out, n.ID)
		}
		return out
	}
	require.Equal(t, []string{net.ID}, ids(reader.Network), "a reader lists the project's private network")

	// A user holding only an operator-defined role: no persona of the rule, so the private network is
	// filtered out, and the list still answers.
	identity := contract.SetupIdentityV3Client(t)
	role, err := roles.Create(identity, roles.CreateOpts{Name: "persona-operator-" + uuid.NewString()[:8]}).Extract()
	require.NoError(t, err, "the administrator creates an operator-defined role")
	t.Cleanup(func() { _ = roles.Delete(identity, role.ID).ExtractErr() })
	operator := contract.CallerClients(t, role.Name)
	require.Empty(t, ids(operator.Network), "a caller without reader does not list the private network")
}

// TestNeutronAdminOverride_Contract: an administrator reads and deletes another project's network by
// id; a member of the administrator's project cannot see it (404), and that project's own member can.
func TestNeutronAdminOverride_Contract(t *testing.T) {
	contract.SkipIfLightstackNotRunning(t)
	admin := contract.SetupNetworkV2Client(t)
	other, _ := memberNetworkClient(t) // a member of a project of its own

	net, err := networks.Create(other, networks.CreateOpts{Name: "persona-other-" + uuid.NewString()[:8]}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { _ = networks.Delete(admin, net.ID).ExtractErr() })

	stranger := contract.CallerClients(t, "member") // a member of the administrator's project, not the other's
	err = networks.Get(stranger.Network, net.ID).Err
	var notFound gophercloud.ErrDefault404
	require.True(t, errors.As(err, &notFound), "a member of another project sees the network: %v", err)

	require.NoError(t, networks.Get(other, net.ID).Err, "the network's own member reads it")
	require.NoError(t, networks.Get(admin, net.ID).Err, "the administrator reads another project's network by id")
	require.NoError(t, networks.Delete(admin, net.ID).ExtractErr(), "the administrator deletes it")
}
