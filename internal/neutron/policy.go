package neutron

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// Network's policy: upstream Neutron's default rules (neutron/conf/policies/, both releases apply the
// new defaults), each check string written as checks (data-model.md *Check*). contracts/network-policy.md
// §2 lists every route's rule and §7 its check string. Shows hide what the caller may not read (a bare
// 404); updates, deletes and the four member actions answer 404 unless the caller may read the resource,
// else 403; lists are filtered, never refused (§1.3). Every rule here is identical in 2026.1 and 2026.2
// except create_port and delete_port, whose Hibiscus forms belong to #676: both releases serve the
// Gazpacho form until then.

// The check strings of neutron-lib's policy/rules.py, as checks.
var (
	// anyCaller is a check string that holds for everyone.
	anyCaller = []common.Check{{Persona: common.Any, On: common.None}}
	// adminOnly is rule:admin_only.
	adminOnly = common.AdminOr()
	// adminOrService is ADMIN or SERVICE.
	adminOrService = common.AdminOr(service)
	// readerAnywhere is role:reader, bound to no project (get_availability_zone, get_service_provider).
	readerAnywhere = common.AdminOr(common.Check{Persona: common.Reader, On: common.None})
	// projectReader, projectMember and projectManager are ADMIN or role:X on the target's project —
	// the resource's own, or the related project its rule names (network_owner, sg_owner,
	// ext_parent_owner): the handler puts that project in the target.
	projectReader  = common.AdminOr(reader)
	projectMember  = common.AdminOr(member)
	projectManager = common.AdminOr(manager)
	// adminOrOwner is oslo's default rule for an unregistered name: any role on the target's project.
	adminOrOwner = common.AdminOr(common.Check{Persona: common.Any, On: common.Project})

	reader  = common.Check{Persona: common.Reader, On: common.Project}
	member  = common.Check{Persona: common.Member, On: common.Project}
	manager = common.Check{Persona: common.Manager, On: common.Project}
	service = common.Check{Persona: common.Service, On: common.None}
	// shared is rule:shared, rule:external and the shared_* rules: any caller, when the target is
	// shared or external.
	shared = common.Check{Persona: common.Any, On: common.Shared}
)

// show is a get_* rule: refused, the resource is hidden (§1.3 404b).
func show(name string, checks ...[]common.Check) common.Rule {
	var all []common.Check
	for _, c := range checks {
		all = append(all, c...)
	}
	return common.Rule{Name: name, Checks: all, Hide: true}
}

// write is an update, delete or member-action rule: refused, 404 unless the caller passes its
// resource's get_* rule, else 403 (§1.3 403/404).
func write(name string, checks []common.Check, get common.Rule) common.Rule {
	return common.Rule{Name: name, Checks: checks, Show: &get}
}

// plain is a rule refused with 403: a create, an attribute, a read checked before any lookup.
func plain(name string, checks []common.Check) common.Rule {
	return common.Rule{Name: name, Checks: checks}
}

// Discovery, networks, subnets, ports.
var (
	ruleGetAvailabilityZone = plain("get_availability_zone", readerAnywhere)
	ruleGetServiceProvider  = plain("get_service_provider", readerAnywhere)

	ruleGetNetwork    = show("get_network", projectReader, []common.Check{service, shared})
	ruleCreateNetwork = plain("create_network", projectMember)
	ruleUpdateNetwork = write("update_network", projectMember, ruleGetNetwork)
	ruleDeleteNetwork = write("delete_network", projectMember, ruleGetNetwork)
	ruleGetDHCPAgents = plain("get_dhcp-agents", adminOnly)

	// The subnet rules bind to the subnet's project or its network's (network_owner): the handlers put
	// both in the target.
	ruleGetSubnet    = show("get_subnet", projectReader, []common.Check{shared, service})
	ruleCreateSubnet = plain("create_subnet", projectMember)
	ruleUpdateSubnet = write("update_subnet", projectMember, ruleGetSubnet)
	ruleDeleteSubnet = write("delete_subnet", projectMember, ruleGetSubnet)

	ruleGetPort = show("get_port", adminOrService, []common.Check{reader})
	// create_port and delete_port in 2026.1's form, for both releases (#676 owns 2026.2's).
	ruleCreatePort = plain("create_port", common.AdminOr(member, service))
	ruleUpdatePort = write("update_port", common.AdminOr(service, member), ruleGetPort)
	ruleDeletePort = write("delete_port", common.AdminOr(service, member), ruleGetPort)
)

// Security groups, routers, floating IPs, port forwardings.
var (
	ruleGetSecurityGroup    = show("get_security_group", projectReader, []common.Check{shared})
	ruleCreateSecurityGroup = plain("create_security_group", projectMember)
	ruleUpdateSecurityGroup = write("update_security_group", projectMember, ruleGetSecurityGroup)
	ruleDeleteSecurityGroup = write("delete_security_group", projectMember, ruleGetSecurityGroup)
	// create_default_security_group: no route's rule; a group or rule listing ensures the listed
	// project's default only for a caller who passes it (securitygroups_db.py _ensure_default_security_group).
	ruleCreateDefaultSecurityGroup = plain("create_default_security_group", common.AdminOr(service, reader))
	// The rule rules bind to the group's project (sg_owner).
	ruleGetSecurityGroupRule    = show("get_security_group_rule", projectReader)
	ruleCreateSecurityGroupRule = plain("create_security_group_rule", projectMember)
	ruleDeleteSecurityGroupRule = write("delete_security_group_rule", projectMember, ruleGetSecurityGroupRule)

	ruleGetRouter             = show("get_router", projectReader)
	ruleCreateRouter          = plain("create_router", projectMember)
	ruleUpdateRouter          = write("update_router", projectMember, ruleGetRouter)
	ruleDeleteRouter          = write("delete_router", projectMember, ruleGetRouter)
	ruleAddRouterInterface    = write("add_router_interface", projectMember, ruleGetRouter)
	ruleRemoveRouterInterface = write("remove_router_interface", projectMember, ruleGetRouter)
	ruleGetL3Agents           = plain("get_l3-agents", adminOnly)
	// POST …/l3-agents has no upstream operation; scheduling a router is create_l3-router.
	ruleCreateL3Router = plain("create_l3-router", adminOnly)

	ruleGetFloatingIP    = show("get_floatingip", projectReader)
	ruleCreateFloatingIP = plain("create_floatingip", projectMember)
	ruleUpdateFloatingIP = write("update_floatingip", projectMember, ruleGetFloatingIP)
	ruleDeleteFloatingIP = write("delete_floatingip", projectMember, ruleGetFloatingIP)
	// The port-forwarding rules bind to the floating IP's project (ext_parent_owner, §1.6).
	ruleGetPortForwarding    = show("get_floatingip_port_forwarding", projectReader)
	ruleCreatePortForwarding = plain("create_floatingip_port_forwarding", projectMember)
	ruleUpdatePortForwarding = write("update_floatingip_port_forwarding", projectMember, ruleGetPortForwarding)
	ruleDeletePortForwarding = write("delete_floatingip_port_forwarding", projectMember, ruleGetPortForwarding)
)

// Quotas, QoS, RBAC policies, trunks.
var (
	// get_quota binds to the caller's own project, whichever project the path names (quotasv2.py:51-54).
	ruleGetQuota = plain("get_quota", projectManager)

	ruleGetQoSPolicy    = show("get_policy", projectReader, []common.Check{shared})
	ruleCreateQoSPolicy = plain("create_policy", projectManager)
	ruleUpdateQoSPolicy = write("update_policy", projectManager, ruleGetQoSPolicy)
	ruleDeleteQoSPolicy = write("delete_policy", projectManager, ruleGetQoSPolicy)
	// The bandwidth-limit rule rules bind to the policy's project (ext_parent_owner, §1.6).
	ruleGetBandwidthLimitRule    = show("get_policy_bandwidth_limit_rule", projectReader)
	ruleCreateBandwidthLimitRule = plain("create_policy_bandwidth_limit_rule", projectManager)
	ruleUpdateBandwidthLimitRule = write("update_policy_bandwidth_limit_rule", projectManager, ruleGetBandwidthLimitRule)
	ruleDeleteBandwidthLimitRule = write("delete_policy_bandwidth_limit_rule", projectManager, ruleGetBandwidthLimitRule)

	ruleGetRBACPolicy    = show("get_rbac_policy", projectReader)
	ruleCreateRBACPolicy = plain("create_rbac_policy", projectMember)
	ruleUpdateRBACPolicy = write("update_rbac_policy", projectMember, ruleGetRBACPolicy)
	ruleDeleteRBACPolicy = write("delete_rbac_policy", projectMember, ruleGetRBACPolicy)

	ruleGetTrunk       = show("get_trunk", projectReader)
	ruleCreateTrunk    = plain("create_trunk", projectMember)
	ruleUpdateTrunk    = write("update_trunk", projectMember, ruleGetTrunk)
	ruleDeleteTrunk    = write("delete_trunk", projectMember, ruleGetTrunk)
	ruleAddSubports    = write("add_subports", projectMember, ruleGetTrunk)
	ruleRemoveSubports = write("remove_subports", projectMember, ruleGetTrunk)
)

// Address scopes, subnet pools, auto-allocated topology, IP availability, metering, agents.
var (
	ruleGetAddressScope    = show("get_address_scope", projectReader, []common.Check{shared})
	ruleCreateAddressScope = plain("create_address_scope", projectMember)
	ruleUpdateAddressScope = write("update_address_scope", projectMember, ruleGetAddressScope)
	ruleDeleteAddressScope = write("delete_address_scope", projectMember, ruleGetAddressScope)

	ruleGetSubnetPool    = show("get_subnetpool", projectReader, []common.Check{shared})
	ruleCreateSubnetPool = plain("create_subnetpool", projectMember)
	ruleUpdateSubnetPool = write("update_subnetpool", projectMember, ruleGetSubnetPool)
	ruleDeleteSubnetPool = write("delete_subnetpool", projectMember, ruleGetSubnetPool)

	ruleGetAutoAllocatedTopology    = show("get_auto_allocated_topology", projectReader)
	ruleDeleteAutoAllocatedTopology = write("delete_auto_allocated_topology", projectMember, ruleGetAutoAllocatedTopology)
	// POST …/auto-allocated-topology has no upstream operation (upstream's GET provisions): Lightstack's
	// own name, member as the nearest rule, delete_auto_allocated_topology, has it.
	ruleCreateAutoAllocatedTopology = plain("create_auto_allocated_topology", projectMember)

	ruleGetNetworkIPAvailability = show("get_network_ip_availability", adminOrService)

	ruleGetMeteringLabel        = show("get_metering_label", projectReader)
	ruleCreateMeteringLabel     = plain("create_metering_label", projectManager)
	ruleDeleteMeteringLabel     = write("delete_metering_label", projectManager, ruleGetMeteringLabel)
	ruleGetMeteringLabelRule    = show("get_metering_label_rule", projectReader)
	ruleCreateMeteringLabelRule = plain("create_metering_label_rule", projectManager)
	ruleDeleteMeteringLabelRule = write("delete_metering_label_rule", projectManager, ruleGetMeteringLabelRule)

	ruleGetAgent = show("get_agent", adminOnly)
)

// Attribute rules: a request that sets the attribute adds the rule to its match rule, after the
// resource's (§1.4, §3.1). The port rules are portRules', the gateway's gatewayRules', RBAC's the
// functions below.
var (
	ruleCreateNetworkShared   = plain("create_network:shared", adminOnly)
	ruleCreateNetworkExternal = plain("create_network:router:external", adminOnly)
	ruleUpdateNetworkExternal = plain("update_network:router:external", adminOnly)

	ruleCreateRouterHA          = plain("create_router:ha", adminOnly)
	ruleCreateRouterDistributed = plain("create_router:distributed", adminOnly)

	ruleCreateFloatingIPAddress = plain("create_floatingip:floating_ip_address", projectManager)

	ruleCreateSubnetPoolDefault = plain("create_subnetpool:is_default", adminOnly)
	ruleCreateSubnetPoolShared  = plain("create_subnetpool:shared", adminOnly)

	ruleCreateAddressScopeShared = plain("create_address_scope:shared", adminOnly)
	ruleUpdateAddressScopeShared = plain("update_address_scope:shared", adminOnly)

	// create_rbac_policy's object_type and object_id have no rule of their own: oslo's default.
	ruleCreateRBACObjectType = plain("create_rbac_policy:object_type", adminOrOwner)
	ruleCreateRBACObjectID   = plain("create_rbac_policy:object_id", adminOrOwner)
)

// Read-side attribute rules: a view strips the field from a caller who fails them (§3.1,
// policy_enforcement.py:223-261). They bind to no project.
var (
	ruleGetPortHost          = plain("get_port:binding:host_id", adminOrService)
	ruleGetPortVIFType       = plain("get_port:binding:vif_type", adminOrService)
	ruleGetRouterHA          = plain("get_router:ha", adminOnly)
	ruleGetRouterDistributed = plain("get_router:distributed", adminOnly)
)

// shows reports whether the caller passes a read-side attribute rule.
func shows(c *gin.Context, r common.Rule) bool {
	return networkEnforcer.Allowed(c, r, common.Target{})
}

// portAttributes are the attributes with rules a port create or update sets (§3.1): mac_address,
// fixed_ips with each entry's keys in the request's order (nil when not given), device_id,
// device_owner, binding:host_id.
type portAttributes struct {
	mac         bool
	fixedIPs    [][]string
	deviceID    bool
	deviceOwner *string
	host        bool
}

// portRules are the attribute rules of a port create or update (action create_port or update_port),
// in §3.2's order. mac_address and fixed_ips bind to the port's network (network_owner; fixed_ips and
// its subnet_id also to the network being shared), so they are decided on network; device_id and
// binding:host_id bind as the action's own rule does.
func portRules(c *gin.Context, action string, a portAttributes, network common.Target) []common.Rule {
	var rules []common.Rule
	if a.mac {
		rules = append(rules, macRule(c, action, network))
	}
	if a.fixedIPs != nil {
		rules = append(rules, createFixedIPRules(c, a.fixedIPs, network)...)
	}
	if a.deviceID {
		rules = append(rules, plain(action+":device_id", common.AdminOr(member, service)))
	}
	if a.deviceOwner != nil {
		rules = append(rules, deviceOwnerRule(c, action, *a.deviceOwner, network))
	}
	if a.host {
		rules = append(rules, plain(action+":binding:host_id", adminOrService))
	}
	return rules
}

// macRule is <action>:mac_address, decided on the port's network: a member there may set it on create,
// a manager on update.
func macRule(c *gin.Context, action string, network common.Target) common.Rule {
	owner := member
	if action == "update_port" {
		owner = manager
	}
	return decided(c, plain(action+":mac_address", common.AdminOr(service, owner)), network)
}

// createFixedIPRules are create_port:fixed_ips and, for each entry's keys in the request's order,
// create_port:fixed_ips:<key>, decided on the port's network: a shared network grants fixed_ips and a
// subnet_id, never an ip_address. A port update takes no fixed_ips (portState.attributes); update_port's
// rules have no rule:shared.
func createFixedIPRules(c *gin.Context, entries [][]string, network common.Target) []common.Rule {
	rules := []common.Rule{decided(c, plain("create_port:fixed_ips", common.AdminOr(service, member, shared)), network)}
	for _, keys := range entries {
		for _, key := range keys {
			checks := common.AdminOr(service, member, shared)
			if key == "ip_address" {
				checks = common.AdminOr(service, member)
			}
			rules = append(rules, decided(c, plain("create_port:fixed_ips:"+key, checks), network))
		}
	}
	return rules
}

// rbacTargetTenantRule is <action>:target_tenant on a value: rule:admin_only or (not
// field:rbac_policy:target_tenant=* and not field:rbac_policy:target_project=*).
func rbacTargetTenantRule(action, target string) common.Rule {
	if target == "*" {
		return plain(action+":target_tenant", adminOnly)
	}
	return plain(action+":target_tenant", anyCaller)
}

// rbacActionRule is create_rbac_policy:action on a value: not rule:rbac_access_as_external or
// rule:admin_only.
func rbacActionRule(action string) common.Rule {
	if action == "access_as_external" {
		return plain("create_rbac_policy:action", adminOnly)
	}
	return plain("create_rbac_policy:action", anyCaller)
}

// gatewayRules are <action>:external_gateway_info and its sub-attribute rules, for the gateway keys a
// router request sets, in the validator's order (§3.2): network_id and external_gateway_info are the
// router's member form, external_fixed_ips and enable_snat administrator-only.
func gatewayRules(action string, keys []string) []common.Rule {
	base := action + ":external_gateway_info"
	rules := []common.Rule{plain(base, projectMember)}
	for _, key := range []string{"network_id", "external_fixed_ips", "enable_snat"} {
		if !slices.Contains(keys, key) {
			continue
		}
		checks := adminOnly
		if key == "network_id" {
			checks = projectMember
		}
		rules = append(rules, plain(base+":"+key, checks))
	}
	return rules
}

// deviceOwnerRule is <action>:device_owner for a value, decided on the port's network: not
// rule:network_device or ADMIN or SERVICE or (role:member and rule:network_owner). It binds to the
// network's project where the action's own rule binds to the port's, so it is decided here, on the
// network, and joins the match rule as a rule that holds or not (decided).
func deviceOwnerRule(c *gin.Context, action, deviceOwner string, network common.Target) common.Rule {
	r := plain(action+":device_owner", common.AdminOr(service, member))
	if !trustedOwner(deviceOwner) {
		r.Checks = anyCaller
	}
	return decided(c, r, network)
}

// decided is r evaluated on its own target t, as a rule that holds for everyone or no one, so it can
// join a match rule evaluated on another target. A refusal still logs r's checks.
func decided(c *gin.Context, r common.Rule, t common.Target) common.Rule {
	holds := networkEnforcer.Allowed(c, r, t)
	r.Required = r.Checks
	r.Checks = nil
	if holds {
		r.Checks = anyCaller
	}
	return r
}

// The refusal bodies (§1.3): the policy hook's 404 for a hidden show has no NeutronError wrapper
// (pecan_wsgi/hooks/policy_enforcement.py:196-207); every other refusal has it.
const hiddenMessage = "The resource could not be found."

// networkEnforcer is Network's enforcer: the new defaults (both releases), upstream's
// PolicyNotAuthorized with the whole match rule, and the two 404 bodies.
var networkEnforcer = common.Enforcer{
	NewDefaults: true,
	Forbidden: func(c *gin.Context, rules []common.Rule, _ int) {
		common.SendError(c, common.NewNeutronError(http.StatusForbidden, "PolicyNotAuthorized",
			matchRule(rules)+" is disallowed by policy"))
	},
	NotFound: func(c *gin.Context, r common.Rule) {
		if r.Hide {
			c.JSON(http.StatusNotFound, gin.H{"type": "HTTPNotFound", "message": hiddenMessage, "detail": ""})
			return
		}
		common.SendError(c, common.NewNeutronError(http.StatusNotFound, "HTTPNotFound", hiddenMessage))
	},
}

// matchRule is str() of neutron's match rule for a request's rules — the resource's rule, then one per
// attribute the request sets, each followed by its sub-attribute rules (a rule named after it) —
// as neutron/policy.py _build_match_rule composes it and oslo.policy prints it: `rule:<action>`, each
// attribute AND-ed on the left, every AndCheck parenthesised, an attribute with sub-attributes as
// `(rule:<attr> and (<sub> and …))` (§1.4).
func matchRule(rules []common.Rule) string {
	match := "rule:" + rules[0].Name
	for i := 1; i < len(rules); {
		attr := "rule:" + rules[i].Name
		prefix := rules[i].Name + ":"
		i++
		var subs []string
		for ; i < len(rules) && strings.HasPrefix(rules[i].Name, prefix); i++ {
			subs = append(subs, "rule:"+rules[i].Name)
		}
		if len(subs) > 0 {
			attr = "(" + attr + " and (" + strings.Join(subs, " and ") + "))"
		}
		match = "(" + match + " and " + attr + ")"
	}
	return match
}

// errRefused is what a lookup inside a transaction returns once authorize refused: the refusal is
// answered, and the transaction rolls back. sendChangeError answers nothing more for it.
var errRefused = errors.New("refused by policy")

// RouteRecord is every user route Network serves and its rule (FR-019a).
func (svc *Service) RouteRecord() []common.RouteEntry { return svc.routes.Record() }

// authorize checks the route's rule on t right after the handler's lookup, then the attribute rules
// the request sets (§1.4). Refused, it has answered.
func (svc *Service) authorize(c *gin.Context, t common.Target, attributes ...common.Rule) bool {
	return svc.routes.Authorize(c, t, nil, attributes...)
}

// authorized is authorize for a lookup inside a transaction: errRefused once refused.
func (svc *Service) authorized(c *gin.Context, t common.Target, attributes ...common.Rule) error {
	if svc.authorize(c, t, attributes...) {
		return nil
	}
	return errRefused
}

// check evaluates rules outside the route's on t — a create's own rule and its attributes, an
// unenforced route's conditional rule. Refused, it has answered.
func check(c *gin.Context, t common.Target, rules ...common.Rule) bool {
	return networkEnforcer.Authorize(c, t, rules...)
}

// targetOf is the target of a resource of one project: its own, or the related project its rule names.
func targetOf(projects ...string) common.Target {
	return common.Target{Projects: projects}
}

// sharedTarget is the target of a resource that is shared or external to its readers.
func sharedTarget(isShared bool, projects ...string) common.Target {
	return common.Target{Projects: projects, Shared: isShared}
}

// mayRead reports whether a list keeps the caller's own-project clauses: the caller passes the list's
// get_* rule on its own project (§1.3 filter). A caller who fails it keeps the shared and external
// clauses only.
func mayRead(c *gin.Context, rule common.Rule) bool {
	return networkEnforcer.Filter(c, rule, common.CallerTarget(c))
}

// resourceKind is a resource a request looks up by id through resourceTarget: its table, its name in
// the 404, and whether it is shared — has a shared column, so that every project reads it once it is
// set, as upstream's plugin query returns a resource shared to every project (RBAC access_as_shared).
type resourceKind struct {
	table, name string
	shareable   bool
}

var (
	addressScopeKind  = resourceKind{table: "address_scopes", name: "address scope", shareable: true}
	subnetPoolKind    = resourceKind{table: "subnet_pools", name: "subnet pool", shareable: true}
	qosPolicyKind     = resourceKind{table: "qos_policies", name: "policy", shareable: true}
	meteringLabelKind = resourceKind{table: "metering_labels", name: "metering label"}
	rbacPolicyKind    = resourceKind{table: "rbac_policies", name: "RBAC policy"}
	trunkKind         = resourceKind{table: "trunks", name: "trunk"}
)

// lookup is the statement reading a resource of the kind by id ($1) as its read scope returns it, given
// the caller's project ($2) and whether the caller's reads reach every project ($3, globalScope): its
// project and whether it is shared.
func (k resourceKind) lookup() string {
	scope, shared := common.OwnerOrAdmin("project_id", "$2", "$3"), "false"
	if k.shareable {
		scope, shared = scopeOrAdmin(ownedOrShared("$2"), "$3"), "shared"
	}
	return "SELECT COALESCE(project_id::text, ''), " + shared + " FROM " + k.table + " WHERE id::text = $1 AND " + scope
}

// resourceTarget looks a resource of kind up by id as upstream's plugin query returns it — any
// project's for an administrator or a service (globalScope), else the caller's project's and, for a shared kind, the shared ones
// — and returns what its rules bind to: its project, and whether it is shared. A write's rule then
// answers 403 to a caller who may read the resource and 404 to one who may not (§1.3). A resource it
// does not return is kind's 404, answered here, as is a failed read.
func (svc *Service) resourceTarget(c *gin.Context, kind resourceKind, id string) (common.Target, bool) {
	var owner string
	var isShared bool
	err := svc.pool.QueryRow(c.Request.Context(), kind.lookup(), id, c.GetString("project_id"), globalScope(c)).Scan(&owner, &isShared)
	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, common.NewNotFoundError(kind.name))
		return common.Target{}, false
	}
	if err != nil {
		log.Error().Err(err).Str("table", kind.table).Str("id", id).Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to read "+kind.name))
		return common.Target{}, false
	}
	return sharedTarget(isShared, owner), true
}

// authorizeResource is resourceTarget, then the route's rule and the attribute rules the request sets
// on what it read. It reports whether the request may go on; otherwise it has answered.
func (svc *Service) authorizeResource(c *gin.Context, kind resourceKind, id string, attributes ...common.Rule) bool {
	t, ok := svc.resourceTarget(c, kind, id)
	return ok && svc.authorize(c, t, attributes...)
}
