# Contract: Network policy per route (SPEC-039)

Upstream Neutron's default policy for every user route Lightstack registers in
`internal/neutron/network.go:156` (`RegisterRoutes`; the node-token route of `RegisterNodeRoutes`,
`network.go:145`, is excluded). Both releases apply the new defaults (`enforce_new_defaults = True`).

## 1. Ground rules

### 1.1 Sources

| What | Where (read as text, never imported) |
|---|---|
| Rules, 2026.1 / 2026.2 | `neutron-2026.{1,2}/neutron/conf/policies/*.py`, constants from `neutron-lib-2026.{1,2}/neutron_lib/policy/rules.py`; extracted by an AST read (a throwaway script, not in the repository): 348 rules (2026.1) and 375 (2026.2) |
| Served stack | Pecan: `neutron/api/v2/router.py:21` → `neutron/pecan_wsgi/app.py:31-39` (hooks), enforcement in `pecan_wsgi/hooks/policy_enforcement.py` |
| Match-rule composition | `neutron/policy.py:122-134` (`_is_attribute_explicitly_set`), `:137-187` (sub-attribute rules), `:200-251` (`_build_match_rule`) |
| Message | `oslo.policy-2026.2/oslo_policy/policy.py:307` (`'%(rule)s is disallowed by policy'`), `_checks.py:170-172, 207-209, 248-250` (`__str__`) |
| Attribute flags | `neutron-lib-2026.{1,2}/neutron_lib/api/definitions/*.py`, `neutron/extensions/rbac.py:82-115`; extracted the same way |
| Error envelope | `neutron/api/api_common.py:449-532`, `neutron_lib/api/faults.py:19-29` |

### 1.2 Personas

Every persona includes the administrator (`rule:admin_only` = `role:admin`, any project). Lightstack tokens
carry the implied chain admin → manager → member → reader, so each persona below is one role test.

| Code | Upstream check | Holds when |
|---|---|---|
| `none` | no policy | always |
| `reader*` | `role:reader` | caller holds reader on any project (no project match) |
| `reader` / `member` / `manager` | `(rule:admin_only) or (role:X and project_id:%(project_id)s)` | role X on the resource's own project |
| `reader(net)` / `member(net)` / `manager(net)` | `role:X and rule:network_owner` | role X on the project of the resource's **network** |
| `reader(sg)` / `member(sg)` | `role:X and rule:sg_owner` | role X on the project of the rule's **security group** |
| `reader(parent)` / `member(parent)` / `manager(parent)` | `role:X and rule:ext_parent_owner` | role X on the project of the **parent** (floating IP, QoS policy) |
| `admin` | `rule:admin_only` | administrator only |
| `service` | `rule:service_api` = `role:service` | a token holding `service` (Lightstack issues none, but the role can be assigned). Its lookups reach every project, as an administrator's: upstream's `model_query_scope_is_project` is false for `is_service_role`, and `can_set_project_id` lets it name `project_id` on a create (neutron-lib `db/utils.py`, `context.py`); Lightstack's `globalScope`. A listing keeps only the rows its rule grants, as upstream's policy hook filters each listed item (`pecan_wsgi/hooks/policy_enforcement.py`): it widens to every project only where the list's rule holds without a project (`listsEveryProject`) — networks, subnets, ports. Checks upstream makes on `context.is_admin` alone stay the administrator's (`isAdmin`) |
| `+shared` | `field:<collection>:shared=True` | **any caller, no role needed**, when the resource (for ports/subnets: its network, `policy.py:438-451`) is shared |
| `+external` | `field:networks:router:external=True` / `field:subnets:router:external=True` | any caller, when the network is external |
| `+advsvc` | `role:advsvc` | not issued by Lightstack; listed for completeness |
| `default` | no registered rule → oslo default rule `default` = `rule:admin_or_owner` | **any role** on the resource's project (`oslo_policy/policy.py:423-444`) |

### 1.3 Refusal shapes (pecan, both releases)

| Code | Operation | Upstream answer | Source |
|---|---|---|---|
| `filter` | list | `200`, items failing the `get_*` rule dropped; never `403` | `policy_enforcement.py:177-191` |
| `404b` | show | `404`, body **without** the `NeutronError` wrapper: `{"type": "HTTPNotFound", "message": "The resource could not be found.", "detail": ""}` | `policy_enforcement.py:177, 196-207`; pinned by `tests/functional/pecan_wsgi/test_hooks.py:260-282` |
| `403` | create | `403 {"NeutronError": {"type": "PolicyNotAuthorized", "message": "<match rule> is disallowed by policy", "detail": ""}}` | `policy_enforcement.py:126-146` (create re-raises), `faults.py:27` |
| `403/404` | update, delete | `403` as above if the caller passes the resource's `get_*` rule, else `404 {"NeutronError": {"type": "HTTPNotFound", "message": "The resource could not be found.", "detail": ""}}` | `policy_enforcement.py:136-146` |
| `403e` | agent-scheduler reads | `policy.enforce(ctx, rule, {})` before any lookup: `403` "rule:<rule> is disallowed by policy", even for an absent parent | `extensions/l3agentscheduler.py:111-113`, `dhcpagentscheduler.py:72-74` |
| `act` | member action (`add_router_interface`, `remove_router_interface`, `add_subports`, `remove_subports`) | rule registered, **not evaluated** by the pecan stack (see 1.5); the plugin's project-scoped lookup answers `404 RouterNotFound`/`TrunkNotFound` for another project's resource | `policy_enforcement.py:89-90`, `pecan_wsgi/controllers/resource.py:94-110, 217-231` |

A resource the plugin's project-scoped query does not return (another project's private resource, for a
caller neither administrator nor `service`) answers the plugin's own `404` (`"Network <id> could not be
found."`, type `NetworkNotFound`) before any policy runs;
`404b` and the `404` of `403/404` are for resources the query returns but the rule refuses.

The plugin's query returns what the caller may read, so an update or delete looks its resource up with the
resource's read scope, as a show does (`fetch_resource`, `policy_enforcement.py:41-69`, with the caller's
context): another project's shared or external network, a subnet on one, a shared QoS policy, address scope
or subnet pool, and another project's port or subnet on the caller's network
(`db_base_plugin_v2.py:117-131`) all reach the rule, which answers `403` (the caller passes `get_*`) or the
wrapped `404` (it does not — a bandwidth-limit rule of another project's shared QoS policy, whose
`get_policy_bandwidth_limit_rule` has no shared clause). The network owner deleting another project's port
on its network passes 2026.1's `delete_port` (`204`); updating it fails `update_port`, which binds to the
port's project only, while `get_port` passes (`network_owner`): `403`.

### 1.4 Message composition

The message is `str(match_rule) + " is disallowed by policy"`. `_build_match_rule` (`policy.py:200-251`):

1. Start with `RuleCheck('rule', action)` → `rule:create_network` — **no parentheses** (`_checks.py:170-172`).
2. `get_*` and `delete_*` actions stop there (`policy.py:105`).
3. Otherwise, iterate the resource's attribute map **in its insertion order** (core definition order, then
   extension attributes in extension-processing order, `neutron/api/extensions.py:327-386`). An attribute
   enters when it carries `enforce_policy` and is explicitly set:
   - create: key present, value not `ATTR_NOT_SPECIFIED`, and value ≠ the attribute's `default` (so
     `shared: false` does **not** enter; `distributed: false` does, its default being `ATTR_NOT_SPECIFIED`);
   - update: key present in the body (`ATTRIBUTES_TO_UPDATE`), any value, `null` included.
4. Each entering attribute is `rule:<action>:<attr>`; if its validator is `type:dict…`/`type:list_of_dict…`,
   it becomes `(rule:<action>:<attr> and (<sub rules>))`, one `rule:<action>:<attr>:<sub>` per sub-key
   present, in the validator's key order; if its value is a list of dicts, one sub rule per key per entry,
   in request order, duplicates kept (`policy.py:179-187`).
5. Each attribute wraps the rule so far: `match = AndCheck([match, attr_rule])` — **left-nested**, every
   `AndCheck` parenthesised (`_checks.py:207-209`), a one-element `AndCheck` too (`(rule:x)`).

Worked examples (message after `"message": `):

| Caller and request | Message |
|---|---|
| reader-only, `POST /v2.0/networks {"network": {"name": "n"}}` | `rule:create_network is disallowed by policy` |
| member, `POST /v2.0/networks {"network": {"name": "n", "shared": true, "router:external": true}}` | `((rule:create_network and rule:create_network:shared) and rule:create_network:router:external) is disallowed by policy` |
| member, `POST /v2.0/routers {"router": {"name": "r", "external_gateway_info": {"network_id": "<ext>", "enable_snat": false}}}` | `(rule:create_router and (rule:create_router:external_gateway_info and (rule:create_router:external_gateway_info:network_id and rule:create_router:external_gateway_info:enable_snat))) is disallowed by policy` |
| member of another project, `POST /v2.0/ports {"port": {"network_id": "<shared>", "fixed_ips": [{"subnet_id": "S", "ip_address": "A"}], "device_owner": "compute:nova"}}` | `((rule:create_port and (rule:create_port:fixed_ips and (rule:create_port:fixed_ips:subnet_id and rule:create_port:fixed_ips:ip_address))) and rule:create_port:device_owner) is disallowed by policy` (fails on `…:fixed_ips:ip_address`) |

The whole match rule is printed, not the failing part. **FR-005's Network form "(rule:<rule>) is
disallowed by policy" is wrong for the plain case**: no attribute set gives `rule:<rule> is disallowed by
policy`, without parentheses.

### 1.5 Member actions are not evaluated by the served stack

`PolicyHook.before` returns for a `MemberActionController` (`policy_enforcement.py:89-90`), and
`MemberActionController.put` calls the plugin directly (`controllers/resource.py:217-231`). No other non-test
caller enforces `add_router_interface`, `remove_router_interface`, `add_subports` or `remove_subports`
(`grep -rn 'policy\.\(enforce\|check\)(' neutron | grep -v /tests/`: only the pecan hook, `base.py`,
`tagging.py`, `quotasv2.py`, the two agent schedulers, `securitygroups_db.py:1186`). The legacy
`api/v2/base.py:224-271` path that would enforce them (404 if `get_*` fails, then 403) is not served.
Upstream therefore lets a reader of the router's/trunk's project run these actions; the registered rule
says member. This contract follows the registered rule (FR-016), the stricter side.

### 1.6 Parent-owner rules

`ext_parent_owner` resolves `ext_parent_<resource>_id` from the target (`policy.py:369-376`); the only
setter is the legacy `base.py:798-828`. The pecan path sets none (grep for `ext_parent` outside tests:
`policy.py` only). How upstream resolves parent ownership for port forwardings and QoS rules on the served
stack is not established from source; this contract uses the registered rule (parent's project).

## 2. Routes

Rule names and check strings are identical in 2026.1 and 2026.2 for every rule in these tables except
`create_port` and `delete_port` (section 4). Check strings: section 7.

### 2.1 Discovery

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/` | none | `none` | — |
| GET | `/v2.0` | none | `none` | — |
| GET | `/v2.0/extensions` | none (`policy_enforcement.py:157` skips `extension`) | `none` | — |
| GET | `/v2.0/availability_zones` | `get_availability_zone` | `reader*` | `filter` |
| GET | `/v2.0/service-providers` | `get_service_provider` | `reader*` | `filter` |

### 2.2 Networks

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/networks` | `get_network` | `reader` +service +shared +external +advsvc | `filter` |
| POST | `/v2.0/networks` | `create_network` (+ attribute rules, 3.1) | `member` | `403` |
| GET | `/v2.0/networks/:id` | `get_network` | `reader` +service +shared +external +advsvc | `404b` |
| DELETE | `/v2.0/networks/:id` | `delete_network` | `member` | `403/404` |
| PUT | `/v2.0/networks/:id` | `update_network` (+ 3.1) | `member` | `403/404` |
| PATCH | `/v2.0/networks/:id` | none upstream: `PATCH` → `405` (`controllers/resource.py:53-56`); as `update_network` here | `member` | `403/404` |
| GET | `/v2.0/networks/:id/dhcp-agents` | `get_dhcp-agents` | `admin` | `403e` |

### 2.3 Subnets

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/subnets` | `get_subnet` | `reader`, `reader(net)` +service +shared +external | `filter` |
| POST | `/v2.0/subnets` | `create_subnet` | `member(net)` — the network's project, not the subnet's | `403` |
| GET | `/v2.0/subnets/:id` | `get_subnet` | `reader`, `reader(net)` +service +shared +external | `404b` |
| DELETE | `/v2.0/subnets/:id` | `delete_subnet` | `member`, `member(net)` | `403/404` |
| PUT | `/v2.0/subnets/:id` | `update_subnet` | `member`, `member(net)` | `403/404` |
| PATCH | `/v2.0/subnets/:id` | none upstream (`405`); as `update_subnet` | `member`, `member(net)` | `403/404` |

### 2.4 Ports

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/ports` | `get_port` | `reader`, `reader(net)` +service | `filter` |
| POST | `/v2.0/ports` | `create_port` (+ 3.1) — **differs per release, #676** | 2026.1: `member` +service; 2026.2: `member(net)` +service +shared | `403` |
| GET | `/v2.0/ports/:id` | `get_port` | `reader`, `reader(net)` +service | `404b` |
| DELETE | `/v2.0/ports/:id` | `delete_port` — **differs per release, #676** | 2026.1: `member`, `member(net)` +service; 2026.2: same, but not a `compute:`/`baremetal:`/`manila:` port without a service token | `403/404` |
| PUT | `/v2.0/ports/:id` | `update_port` (+ 3.1) | `member` +service | `403/404` |
| PATCH | `/v2.0/ports/:id` | none upstream (`405`); as `update_port` | `member` +service | `403/404` |

### 2.5 Security groups and rules

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/security-groups` | `get_security_group` | `reader` +shared | `filter` |
| POST | `/v2.0/security-groups` | `create_security_group` | `member` | `403` |
| GET | `/v2.0/security-groups/:id` | `get_security_group` | `reader` +shared | `404b` |
| DELETE | `/v2.0/security-groups/:id` | `delete_security_group` | `member` | `403/404` |
| PUT | `/v2.0/security-groups/:id` | `update_security_group` | `member` | `403/404` |
| PATCH | `/v2.0/security-groups/:id` | none upstream (`405`); as `update_security_group` | `member` | `403/404` |
| GET | `/v2.0/security-group-rules` | `get_security_group_rule` | `reader(sg)` (no shared clause) | `filter` |
| GET | `/v2.0/security-group-rules/:id` | `get_security_group_rule` | `reader(sg)` | `404b` |
| POST | `/v2.0/security-group-rules` | `create_security_group_rule` | `member(sg)` | `403` |
| DELETE | `/v2.0/security-group-rules/:id` | `delete_security_group_rule` | `member(sg)` | `403/404` |

### 2.6 Routers

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/routers` | `get_router` | `reader` | `filter` |
| POST | `/v2.0/routers` | `create_router` (+ 3.1) | `member` | `403` |
| GET | `/v2.0/routers/:id` | `get_router` | `reader` | `404b` |
| DELETE | `/v2.0/routers/:id` | `delete_router` | `member` | `403/404` |
| PUT | `/v2.0/routers/:id` | `update_router` (+ 3.1) | `member` | `403/404` |
| PUT | `/v2.0/routers/:id/add_router_interface` | `add_router_interface` | `member` | `act` (enforce as legacy: `404` unless `get_router`, else `403`) |
| PUT | `/v2.0/routers/:id/remove_router_interface` | `remove_router_interface` | `member` | `act` (as above) |
| GET | `/v2.0/routers/:id/l3-agents` | `get_l3-agents` | `admin` | `403e` |
| POST | `/v2.0/routers/:id/l3-agents` | none: upstream serves only `GET` here (`l3agentscheduler.py:110-115`); scheduling is `POST /v2.0/agents/{id}/l3-routers` = `create_l3-router` | `admin` (nearest rule) | no upstream operation |

### 2.7 Floating IPs and port forwardings

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/floatingips` | `get_floatingip` | `reader` | `filter` |
| POST | `/v2.0/floatingips` | `create_floatingip` (+ 3.1) | `member` | `403` |
| GET | `/v2.0/floatingips/:id` | `get_floatingip` | `reader` | `404b` |
| PUT | `/v2.0/floatingips/:id` | `update_floatingip` | `member` | `403/404` |
| DELETE | `/v2.0/floatingips/:id` | `delete_floatingip` | `member` | `403/404` |
| GET | `/v2.0/floatingips/:id/port_forwardings` | `get_floatingip_port_forwarding` | `reader(parent)` | `filter` |
| POST | `/v2.0/floatingips/:id/port_forwardings` | `create_floatingip_port_forwarding` | `member(parent)` | `403` |
| GET | `/v2.0/floatingips/:id/port_forwardings/:pf_id` | `get_floatingip_port_forwarding` | `reader(parent)` | `404b` |
| PUT | `/v2.0/floatingips/:id/port_forwardings/:pf_id` | `update_floatingip_port_forwarding` | `member(parent)` | `403/404` |
| DELETE | `/v2.0/floatingips/:id/port_forwardings/:pf_id` | `delete_floatingip_port_forwarding` | `member(parent)` | `403/404` |

### 2.8 Quotas

Served by the legacy `QuotaSetsController` through pecan's shim; the target is always
`{'project_id': <caller's project>}` (`extensions/quotasv2.py:51-54`).

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/quotas/:id` | own project: none; another: `get_quota` (`quotasv2.py:121-124`) | own: any authenticated caller; another: `manager` **of the caller's own project**, for any `:id` | `403` "rule:get_quota is disallowed by policy" |
| GET | `/v2.0/quotas/:id/details` | own: none; another: `context.is_admin` (`quotasv2_detail.py:54-60`), no policy rule | own: any; another: `admin` | `403 AdminRequired` "User does not have admin privileges: Only admin is authorized to access quotas for another project." |
| GET | `/v2.0/quotas/:id/default` | as show (`quotasv2.py:82-90`) | own: any; another: `manager` of the caller's project | `403` "rule:get_quota is disallowed by policy" |
| GET | `/v2.0/quotas/:id/details.json` | as `details` | as `details` | as `details` |
| GET | `/v2.0/quotas/:id/default.json` | as `default` | as `default` | as `default` |

### 2.9 QoS

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/qos/policies` | `get_policy` | `reader` +shared | `filter` |
| POST | `/v2.0/qos/policies` | `create_policy` | `manager` | `403` |
| GET | `/v2.0/qos/policies/:id` | `get_policy` | `reader` +shared | `404b` |
| PUT | `/v2.0/qos/policies/:id` | `update_policy` | `manager` | `403/404` |
| DELETE | `/v2.0/qos/policies/:id` | `delete_policy` | `manager` | `403/404` |
| GET | `/v2.0/qos/policies/:id/bandwidth_limit_rules` | `get_policy_bandwidth_limit_rule` | `reader(parent)` (no shared clause) | `filter` |
| POST | `/v2.0/qos/policies/:id/bandwidth_limit_rules` | `create_policy_bandwidth_limit_rule` | `manager(parent)` | `403` |
| GET | `/v2.0/qos/policies/:id/bandwidth_limit_rules/:rule_id` | `get_policy_bandwidth_limit_rule` | `reader(parent)` | `404b` |
| PUT | `/v2.0/qos/policies/:id/bandwidth_limit_rules/:rule_id` | `update_policy_bandwidth_limit_rule` | `manager(parent)` | `403/404` |
| DELETE | `/v2.0/qos/policies/:id/bandwidth_limit_rules/:rule_id` | `delete_policy_bandwidth_limit_rule` | `manager(parent)` | `403/404` |

### 2.10 RBAC policies, trunks

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| POST | `/v2.0/rbac-policies` | `create_rbac_policy` (+ 3.1) | `member` | `403` |
| GET | `/v2.0/rbac-policies` | `get_rbac_policy` | `reader` | `filter` |
| GET | `/v2.0/rbac-policies/:id` | `get_rbac_policy` | `reader` | `404b` |
| PUT | `/v2.0/rbac-policies/:id` | `update_rbac_policy` (+ 3.1) | `member` | `403/404` |
| DELETE | `/v2.0/rbac-policies/:id` | `delete_rbac_policy` | `member` | `403/404` |
| GET | `/v2.0/trunks` | `get_trunk` | `reader` | `filter` |
| POST | `/v2.0/trunks` | `create_trunk` | `member` | `403` |
| GET | `/v2.0/trunks/:id` | `get_trunk` | `reader` | `404b` |
| PUT | `/v2.0/trunks/:id` | `update_trunk` | `member` | `403/404` |
| DELETE | `/v2.0/trunks/:id` | `delete_trunk` | `member` | `403/404` |
| PUT | `/v2.0/trunks/:id/add_subports` | `add_subports` | `member` | `act` (enforce as legacy) |
| PUT | `/v2.0/trunks/:id/remove_subports` | `remove_subports` | `member` | `act` (enforce as legacy) |

### 2.11 Address scopes, subnet pools, auto-allocated topology, IP availability

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/address-scopes` | `get_address_scope` | `reader` +shared | `filter` |
| POST | `/v2.0/address-scopes` | `create_address_scope` (+ 3.1) | `member` | `403` |
| GET | `/v2.0/address-scopes/:id` | `get_address_scope` | `reader` +shared | `404b` |
| PUT | `/v2.0/address-scopes/:id` | `update_address_scope` (+ 3.1) | `member` | `403/404` |
| DELETE | `/v2.0/address-scopes/:id` | `delete_address_scope` | `member` | `403/404` |
| GET | `/v2.0/subnetpools` | `get_subnetpool` | `reader` +shared | `filter` |
| POST | `/v2.0/subnetpools` | `create_subnetpool` (+ 3.1) | `member` | `403` |
| GET | `/v2.0/subnetpools/:id` | `get_subnetpool` | `reader` +shared | `404b` |
| PUT | `/v2.0/subnetpools/:id` | `update_subnetpool` | `member` | `403/404` |
| DELETE | `/v2.0/subnetpools/:id` | `delete_subnetpool` | `member` | `403/404` |
| GET | `/v2.0/auto-allocated-topology/:project` | `get_auto_allocated_topology`; first the plugin refuses a non-admin naming another project (`services/auto_allocate/db.py:206-217`) | `reader` | another project: `403 NotAuthorized` "Not authorized."; else `404b` |
| POST | `/v2.0/auto-allocated-topology/:project` | none: no upstream route (upstream's `GET` provisions) | `member` (nearest: the `GET`'s side effect) | no upstream operation |
| DELETE | `/v2.0/auto-allocated-topology/:project` | `delete_auto_allocated_topology`; same plugin check | `member` | another project: `403 NotAuthorized`; else `403/404` |
| GET | `/v2.0/network-ip-availabilities` | `get_network_ip_availability` | `admin` +service | `filter` (non-admin: `200`, empty list) |
| GET | `/v2.0/network-ip-availabilities/:id` | `get_network_ip_availability` | `admin` +service | `404b` |

### 2.12 Metering, agents

| Method | Path | Upstream rule | Persona | Refusal |
|---|---|---|---|---|
| GET | `/v2.0/metering/metering-labels` | `get_metering_label` | `reader` (no shared clause) | `filter` |
| POST | `/v2.0/metering/metering-labels` | `create_metering_label` | `manager` | `403` |
| GET | `/v2.0/metering/metering-labels/:id` | `get_metering_label` | `reader` | `404b` |
| DELETE | `/v2.0/metering/metering-labels/:id` | `delete_metering_label` | `manager` | `403/404` |
| GET | `/v2.0/metering/metering-label-rules` | `get_metering_label_rule` | `reader` | `filter` |
| POST | `/v2.0/metering/metering-label-rules` | `create_metering_label_rule` | `manager` | `403` |
| DELETE | `/v2.0/metering/metering-label-rules/:id` | `delete_metering_label_rule` | `manager` | `403/404` |
| GET | `/v2.0/agents` | `get_agent` | `admin` | `filter` (non-admin: `200`, empty list) |
| GET | `/v2.0/agents/:id` | `get_agent` | `admin` | `404b` |

## 3. Field-level rules

### 3.1 Attributes Lightstack accepts that carry `enforce_policy`

"Enters when" is step 3 of 1.4. "Lightstack today" is the branch's base, `18aea63`: it cites the check
there, or names where the value is taken unchecked, at that commit's line numbers; "accepted since T067"
notes what this feature changed.

| Resource.op | Attribute | Rule | Persona | In match rule when | Lightstack today |
|---|---|---|---|---|---|
| network.create | `shared` | `create_network:shared` | `admin` | `true` | `network.go:561` (admin; own text) |
| network.create | `router:external` | `create_network:router:external` | `admin` | `true` | `network.go:575` (admin; own text) |
| network.update | `router:external` | `update_network:router:external` | `admin` | key given, any value | `network.go:1227` (admin; own text) |
| port.create | `mac_address` | `create_port:mac_address` | `member(net)` +service | key given | dropped by `ShouldBindJSON`, a MAC generated; accepted since T067 (validated, `400`; `409 MacAddressInUse` within the network), in every form netaddr parses, stored as `xx:xx:xx:xx:xx:xx` |
| port.create | `fixed_ips` | `create_port:fixed_ips` | `member(net)` +service +shared | key given (`[]` included) | none (`ports.go:45`) |
| port.create | `fixed_ips[].subnet_id` | `create_port:fixed_ips:subnet_id` | `member(net)` +service +shared | per entry naming it | none |
| port.create | `fixed_ips[].ip_address` | `create_port:fixed_ips:ip_address` | `member(net)` +service — **shared does not grant** | per entry naming it | none |
| port.create | `device_id` | `create_port:device_id` | `member` +service | non-empty | none |
| port.create | `device_owner` | `create_port:device_owner` | anyone unless it matches `^network:`; then `member(net)` +service | non-empty | `ports.go:110` → `ports.go:936-942` (admin or network's project, any role; no service) |
| port.create | `binding:host_id` | `create_port:binding:host_id` | `admin` +service | key given | dropped by `ShouldBindJSON`; accepted since T067, stored in `ports.binding_host_id` |
| port.update | `mac_address` | `update_port:mac_address` | `manager(net)` +service | key given | dropped by `ShouldBindJSON`; accepted since T067 (validated, `400`; then `409 PortBound` on a bound port, `UnsupportedPortDeviceOwner` on a `network:*` port, `MacAddressInUse` within the network, upstream's order) |
| port.update | `device_id` | `update_port:device_id` | `member` +service | key given | none (`ports.go:621`) |
| port.update | `device_owner` | `update_port:device_owner` | as create, on the merged value | key given | `ports.go:799` → `ports.go:936-942` |
| port.update | `binding:host_id` | `update_port:binding:host_id` | `admin` +service | key given | dropped by `ShouldBindJSON`; accepted since T067, stored, the binding converged as Compute's (`convergeBinding`) |
| router.create | `external_gateway_info` | `create_router:external_gateway_info` | `member` | non-null | main rule only |
| router.create | `…:network_id` | `create_router:external_gateway_info:network_id` | `member` | key in the gateway | — |
| router.create | `…:external_fixed_ips` | `create_router:external_gateway_info:external_fixed_ips` | `admin` | key in the gateway | `router.go:280` → `router_gateway.go:83-89` (null counts as absent) |
| router.create | `…:enable_snat` | `create_router:external_gateway_info:enable_snat` | `admin` | key in the gateway | same |
| router.create | `ha` | `create_router:ha` | `admin` | key given, any value | none (`router.go:268-270` stores it) |
| router.create | `distributed` | `create_router:distributed` | `admin` | key given, any value | none (`router.go:263-265` stores it) |
| router.update | `external_gateway_info` | `update_router:external_gateway_info` | `member` | key given (`null` too; no sub rules then) | main rule only |
| router.update | `…:network_id` / `…:external_fixed_ips` / `…:enable_snat` | `update_router:external_gateway_info:<sub>` | `member` / `admin` / `admin` | key in the gateway | `router.go:388` → `router_gateway.go:83-89` |
| floatingip.create | `floating_ip_address` | `create_floatingip:floating_ip_address` | `manager` | non-null | `floatingip.go:229-232` |
| subnetpool.create | `is_default` | `create_subnetpool:is_default` | `admin` | `true` | none (`subnet_pools.go:142-144`) |
| subnetpool.create | `shared` | `create_subnetpool:shared` | `admin` | `true` | none (`subnet_pools.go:137-139`) |
| address_scope.create | `shared` | `create_address_scope:shared` | `admin` | `true` | none (`address_scopes.go:97-99`) |
| address_scope.update | `shared` | `update_address_scope:shared` | `admin` | key given | none (`address_scopes.go:208`) |
| rbac_policy.create | `object_type` | none registered → `default` | `default` | always (non-null) | — |
| rbac_policy.create | `object_id` | none registered → `default` | `default` | always | — |
| rbac_policy.create | `target_tenant` | `create_rbac_policy:target_tenant` | `admin`, or anyone when not `*` | always | none (`rbac.go:15`) |
| rbac_policy.create | `action` | `create_rbac_policy:action` | `admin`, or anyone when not `access_as_external` | always | none (`rbac.go:15`) |
| rbac_policy.update | `target_tenant` | `update_rbac_policy:target_tenant` | as create | key given | none (`rbac.go:137`) |

`allowed_address_pairs` is not accepted: Lightstack does not load the `allowed-address-pairs` extension
(`internal/apiversion/table.go`), so a port create or update carrying it is refused before any policy with
upstream's `400 {"NeutronError": {"type": "HTTPBadRequest", "message": "Unrecognized attribute(s)
'allowed_address_pairs'", "detail": ""}}` (`neutron_lib/api/attributes.py:286-289`
`verify_attributes`, called from `api/v2/base.py:763` `prepare_request_body`).

No other accepted field carries `enforce_policy`: subnets (`shared`, `router:external` are
`allow_post: False`), security groups (`shared` read-only; `stateful` has none), QoS policies and metering
labels (`shared` has none), bandwidth-limit rules, metering rules, port forwardings, trunks (Lightstack's
create takes no `sub_ports`), floating-IP update, subnet-pool update.

Read-side attribute rules on fields Lightstack returns (stripped from the view when the caller fails them,
`policy_enforcement.py:223-261`):

| Field | Rule | Persona | Lightstack today |
|---|---|---|---|
| port `binding:host_id` | `get_port:binding:host_id` | `admin` +service | `ports.go:442-448` (admin only) |
| router `distributed` | `get_router:distributed` | `admin` | shown to every caller (`router.go:203`) |
| router `ha` | `get_router:ha` | `admin` | shown to every caller (`router.go:204`) |

### 3.2 `enforce_policy` attributes in match-rule order, per resource Lightstack serves

Core attributes in definition order; extension attributes follow in extension-processing order, which
depends on the loaded extension set. **Bold** = Lightstack accepts it.

| Resource | Order |
|---|---|
| networks | **`shared`** (core, `network.py`), then **`router:external`** (`external_net`), then `provider:network_type`, `provider:physical_network`, `provider:segmentation_id`, `segments`, `port_security_enabled`, `is_default`, `mtu`, `qos_policy_id` (extension order) |
| ports | **`mac_address`**, **`fixed_ips`**, **`device_id`**, **`device_owner`** (core, `port.py`), then `binding:vnic_type`, **`binding:host_id`**, `binding:profile` (`binding:vif_type`/`vif_details` read-only), `port_security_enabled`, `allowed_address_pairs`, `qos_policy_id`, `hints`, `trusted`, `hardware_offload_type`, `data_plane_status` (update), `trunk_details` (read-only) |
| subnets | `shared`, `router:external` — both read-only, never in a write rule |
| routers | **`external_gateway_info`** (core; sub-keys in validator order **`network_id`**, **`external_fixed_ips`**, **`enable_snat`**, `qos_policy_id`), then **`ha`**, then **`distributed`**: `dvr.py` sorts before `l3.py` and requires `router`, so it is processed one pass after `l3_ext_ha_mode` (`neutron/api/extensions.py:342-375`); then `flavor_id`, `enable_default_route_bfd`, `enable_default_route_ecmp`, `ha_chassis_priority`, `evpn_vni` (2026.2) |
| floatingips | **`floating_ip_address`** (core), `qos_policy_id` |
| subnetpools | **`is_default`**, **`shared`** (core order) |
| address_scopes | **`shared`** |
| security_groups | `shared` (read-only) |
| trunks | `sub_ports` |
| rbac_policies | **`object_type`**, **`object_id`**, **`target_tenant`**, **`action`** (`neutron/extensions/rbac.py:85-115`) |
| QoS policies, bandwidth-limit rules, metering labels and rules, port forwardings, auto-allocated topology | none |

Two releases' `enforce_policy` sets differ only in `evpn_vni`, `ha_chassis_priority`, `leak_routes`
(2026.2 only) and two validator spellings (`diff enf1.tsv enf2.tsv`); none is a field Lightstack accepts.

## 4. Release differences

`comm`/`join` over `n1.tsv` and `n2.tsv`: 2 rules change, 27 are added, none removed.

| Rule | 2026.1 | 2026.2 | Owner |
|---|---|---|---|
| `create_port` | `(rule:admin_only) or (role:member and project_id:%(project_id)s) or rule:service_api` | `(rule:admin_only) or (rule:service_api) or role:member and rule:network_owner or rule:shared` — member of the **network's** project, or any caller on a shared network | #676 |
| `delete_port` | `(rule:admin_only) or (rule:service_api) or role:member and rule:network_owner or role:member and project_id:%(project_id)s` | adds: a member (own or network owner) may delete a port whose `device_owner` starts `compute:`, `baremetal:` or `manila:` only with `service_roles:service` (a service token, which Lightstack does not issue) | #676 |

The 27 added rules touch resources or fields Lightstack does not serve: address groups (`create_/update_/
delete_address_group`, `add_/remove_addresses`), PVLAN (`*:pvlan`, `*:pvlan_type`, `*:pvlan_community`),
EVPN (`create_router:evpn_vni`, `get_router:evpn_vni`), `security_groups_default_statefulness` (4),
`update_l3-router`, `update_subnet:leak_routes`, the device-owner helpers `compute_device`,
`baremetal_device`, `manila_device` (used by `delete_port`), and `create_/update_floatingip:router_id` —
which never evaluate: `floatingip_router_writable.py:50-56` gives `router_id` no `enforce_policy`.

## 5. Lightstack today vs upstream

"Lightstack" is the branch's base, `18aea63`, its line numbers that commit's; the right column is what
this feature implements. Rows where Lightstack differs, beyond the general one: Network checks no
reader/member/manager role anywhere except `floatingip.go:229` (manager) — `isAdmin`
(`list_scope.go:32`) and the project predicate (`common.OwnerOrAdmin`) are the only gates, so a
reader-only user passes every member and manager row (FR-016).

| Route / field | Lightstack (file:line) | Upstream |
|---|---|---|
| `GET /v2.0/agents`, `/agents/:id` | every caller, every agent (`agents.go:13`, `:67`) | `admin`; others `200 []` / `404b` |
| `GET /v2.0/routers/:id/l3-agents` | router owner (`agents.go:148-160`) | `admin`, `403e` |
| `POST /v2.0/routers/:id/l3-agents` | router owner (`agents.go:227-244`) | no operation |
| `GET /v2.0/networks/:id/dhcp-agents` | network readers (`agents.go:120-136`) | `admin`, `403e` |
| `GET /v2.0/network-ip-availabilities[/:id]` | own networks, any role (`network_ip_availability.go:15`, `:82`) | `admin` +service; others `200 []` / `404b` |
| Lookups and listings of a `service` caller | its own project's only (`isAdmin` widened scope) | every project's, as an administrator's (`model_query_scope_is_project`); `project_id` on a create (`can_set_project_id`) |
| QoS policy writes | owner, any role (`qos.go:75`, `:172`, `:237`) | `manager` |
| Bandwidth-limit rule writes | policy owner, any role (`qos.go:327`, `:440`, `:517`) | `manager(parent)` |
| Metering label and rule writes | owner, any role (`metering.go:71`, `:161`, `:239`, `:298`) | `manager` |
| Metering label reads | own **or shared** (`metering.go:18`, `:137`) | own only (`reader`) |
| `GET /v2.0/quotas/:id[/default]` of another project | admin only, "Policy doesn't allow reading another project's quota. Admin role required." (`common/project.go:95-98`) | `manager` of the caller's own project, any `:id`; `403` "rule:get_quota is disallowed by policy" |
| `GET /v2.0/quotas/:id/details` of another project | as above | admin; `403 AdminRequired` (2.8) |
| `GET /v2.0/auto-allocated-topology/:project` | `:project` ignored, token's project used (`auto_allocated_topology.go:19`) | `None` is the caller's own (`services/auto_allocate/db.py:206-212`); non-admin naming another: `403 NotAuthorized`; admin: that project |
| Router `distributed`, `ha` on create | stored for any owner (`router.go:263-270`) | `admin` (`403`) |
| Router `distributed`, `ha` in views | shown to all (`router.go:203-204`) | stripped for non-admin |
| Subnet-pool `shared`, `is_default`; address-scope `shared` | any owner (`subnet_pools.go:137-144`, `address_scopes.go:97`, `:208`) | `admin` |
| RBAC `target_tenant: "*"`, `action: access_as_external` | any owner (`rbac.go:15`) | `admin` |
| Port `fixed_ips[].ip_address` on another project's shared network | accepted (`ports.go:45`) | `403` both releases |
| Subnet create on another project's shared network | `403` "only the owner of a network may add subnets to it" (`network.go:1450-1452`) | `403` "rule:create_subnet is disallowed by policy"; on an external one the same |
| Update or delete of a readable resource of another project (shared or external network, subnet on one, shared QoS policy, address scope, subnet pool; another project's port or subnet on the caller's network) | the plugin's `404` (`OwnerOrAdmin` lookups) | `403` per §1.3; the network owner's port delete `204` |
| Address scope reads | own only (`address_scopes.go:19`, `:150`) | own **or shared** (`rule:shared_address_scopes`) |
| Metering label rule list | rules of own **or shared** labels (`metering.go:193`) | own labels' only (`reader`, no shared clause) |
| PATCH on networks, subnets, ports, security groups | served (`network.go:197`, `:205`, `:213`, `:221`) | `405` |
| Refusal texts | `floatingip.go:231` "(rule:create_floatingip:floating_ip_address) is disallowed by policy" | `(rule:create_floatingip and rule:create_floatingip:floating_ip_address) is disallowed by policy` (no other accepted FIP field enters) |
| | `router_gateway.go:87` "(rule:create_router:external_gateway_info:<key>) …", first of `external_fixed_ips`, `enable_snat` | the whole rule, e.g. example 3 of 1.4; `ha`/`distributed` appended when given, ha first; `update_router` alike |
| | `ports.go:941` "(rule:create_port:device_owner) …" | at least `(rule:create_port and rule:create_port:device_owner)`; `fixed_ips`/`device_id` parts precede it when given (example 4); update: `(rule:update_port and rule:update_port:device_owner)` |
| | `network.go:562`, `:576`, `:1228` Lightstack sentences | example 2 form; update `(rule:update_network and rule:update_network:router:external)` |
| Show refused by policy | `NeutronError`-wrapped bodies | `404b`: bare `{"type", "message", "detail"}` |
| Port `mac_address` | dropped silently, a MAC generated | accepted since T067: `create_port:mac_address` `member(net)`, `update_port:mac_address` `manager(net)`, +service; every EUI-48 form netaddr parses (`a:b:c:d:e:f`, `aabb.ccdd.eeff`, `aabbcc:ddeeff`, twelve bare hex digits, …), stored as netaddr's `mac_unix_expanded`; `400` invalid MAC; `409 MacAddressInUse` / `PortBound` / `UnsupportedPortDeviceOwner` |
| Port `binding:host_id` | dropped silently | accepted since T067: `admin` +service, stored in `ports.binding_host_id`; shown to `admin` +service with `binding:vif_type` (`get_port:binding:vif_type`, same persona). A host that is no Lightstack node (no `compute_nodes` row; on a single node, any name but its own) holds nothing: nothing is converged, the record stands, and the port reports upstream's failed binding — `binding:vif_type` `binding_failed`, `status` `DOWN` (`neutron/plugins/ml2/managers.py:884-885`, `plugin.py:385-388`); on a node `bridge`, unbound `unbound`. A port list's `?status=` compares the reported status |
| Port `allowed_address_pairs` | dropped silently, `201`/`200` | `400 HTTPBadRequest` "Unrecognized attribute(s) 'allowed_address_pairs'" for every caller, before any policy: the `allowed-address-pairs` extension is not loaded (§3.1) |
| Admin-only fields Lightstack does not declare (`provider:*`, `segments`, network `is_default`, `binding:vnic_type`, `binding:profile`, `port_security_enabled`, `qos_policy_id`, `mtu`, `hints`, `trusted`) | dropped silently by `ShouldBindJSON`, `201`/`200` | `403` for a non-admin (or `400` where the extension is not loaded) |

None of Lightstack's three existing PolicyNotAuthorized texts matches upstream: each prints the
attribute rule alone in parentheses, upstream prints the whole left-nested match rule.

## 6. Counts

| Count | Value | Command |
|---|---|---|
| User routes | 104 (48 GET, 18 POST, 17 PUT, 4 PATCH, 17 DELETE), no duplicate, the same under both values | `awk '/^func \(svc \*Service\) RegisterRoutes/,/^}/' internal/neutron/network.go \| grep -E '^\s*(p\|v2)\.(GET\|POST\|PUT\|PATCH\|DELETE)\('` then `sort \| uniq -c` / `uniq -d`; `engine.Routes()` of `neutronPolicyEngine` under each value agrees |
| Route rows in section 2 | 104, each registered route exactly once | `grep -E '^\| (GET\|POST\|PUT\|PATCH\|DELETE) \| ' contracts/network-policy.md`, compared with the line above (`comm`, both sides empty) |
| Rules, 2026.1 / 2026.2 | 348 / 375 | `wc -l n1.tsv n2.tsv` |
| Changed / added / removed | 2 / 27 / 0 | `LC_ALL=C join`, `comm -13`, `comm -23` on rule names |
| Rules used in section 2, identical across releases | all but `create_port`, `delete_port` | loop over names, `awk '$2==r'` in both files |
| `enforce_policy` attributes (neutron-lib 2026.2 definitions) | 87 | `wc -l enf2.tsv` |
| Rows in 3.1 | 32 (network 3, port 11, router 8, floating IP 1, subnet pool 2, address scope 2, RBAC 5) | `grep -c '^\| [a-z_]*\.\(create\|update\) \|'` |

Persona tally of section 2 (first persona of the row; `grep` of the route rows, column 5):

| Persona | Routes |
|---|---|
| `none` | 3 |
| `reader*` | 2 |
| `reader` family (`reader`, `reader(net)`, `reader(sg)`, `reader(parent)`) | 32 |
| `member` family (`member`, `member(net)`, `member(sg)`, `member(parent)`) | 43 |
| release-dependent (`POST /ports`, `DELETE /ports/:id`, #676) | 2 |
| `manager` family (incl. `manager(parent)`) | 10 |
| quotas (own: any; another: manager of the caller's project, or admin for `details`) | 5 |
| `admin` | 7 |
| total | 104 |

## 7. Check strings (identical in 2026.1 and 2026.2)

| Rule | Check string |
|---|---|
| `get_network` | `(rule:admin_only) or (role:reader and project_id:%(project_id)s) or rule:service_api or rule:shared or rule:external or rule:context_is_advsvc` |
| `create_/update_/delete_network`, `*_router`, `*_floatingip`, `*_security_group`, `*_trunk`, `*_rbac_policy`, `*_address_scope`, `*_subnetpool`, `add_/remove_router_interface`, `add_/remove_subports`, `delete_auto_allocated_topology` | `(rule:admin_only) or (role:member and project_id:%(project_id)s)` |
| `get_router`, `get_floatingip`, `get_trunk`, `get_rbac_policy`, `get_metering_label`, `get_metering_label_rule`, `get_auto_allocated_topology` | `(rule:admin_only) or (role:reader and project_id:%(project_id)s)` |
| `get_security_group` | `(rule:admin_only) or (role:reader and project_id:%(project_id)s) or rule:shared_security_group` |
| `get_address_scope` | `rule:admin_only or role:reader and project_id:%(project_id)s or rule:shared_address_scopes` |
| `get_subnetpool` | `(rule:admin_only) or (role:reader and project_id:%(project_id)s) or rule:shared_subnetpools` |
| `get_policy` | `(rule:admin_only) or (role:reader and project_id:%(project_id)s) or rule:shared_qos_policy` |
| `create_/update_/delete_policy`, `create_/delete_metering_label[_rule]`, `get_quota` | `(rule:admin_only) or (role:manager and project_id:%(project_id)s)` |
| `get_subnet` | `role:reader and project_id:%(project_id)s or rule:shared or rule:external_network or (rule:admin_only) or (role:reader and rule:network_owner) or rule:service_api` |
| `create_subnet` | `(rule:admin_only) or (role:member and rule:network_owner)` |
| `update_subnet`, `delete_subnet` | `role:member and project_id:%(project_id)s or (rule:admin_only) or (role:member and rule:network_owner)` |
| `get_port` | `(rule:admin_only) or (rule:service_api) or role:reader and rule:network_owner or role:reader and project_id:%(project_id)s` |
| `update_port` | `(rule:admin_only) or (rule:service_api) or role:member and project_id:%(project_id)s` |
| `get_security_group_rule` | `(rule:admin_only) or (role:reader and rule:sg_owner)` |
| `create_/delete_security_group_rule` | `(rule:admin_only) or (role:member and rule:sg_owner)` |
| `get_floatingip_port_forwarding` | `(rule:admin_only) or (role:reader and rule:ext_parent_owner)` |
| `create_/update_/delete_floatingip_port_forwarding` | `(rule:admin_only) or (role:member and rule:ext_parent_owner)` |
| `get_policy_bandwidth_limit_rule` | `(rule:admin_only) or (role:reader and rule:ext_parent_owner)` |
| `create_/update_/delete_policy_bandwidth_limit_rule` | `(rule:admin_only) or (role:manager and rule:ext_parent_owner)` |
| `get_network_ip_availability` | `(rule:admin_only) or (rule:service_api)` |
| `get_agent`, `get_l3-agents`, `get_dhcp-agents`, `create_l3-router` | `rule:admin_only` |
| `get_availability_zone`, `get_service_provider` | `role:reader` |
| attribute rules of 3.1 | `create_network:shared`, `create_/update_network:router:external`, `create_router:ha`, `create_router:distributed`, `*_router:external_gateway_info:enable_snat`/`:external_fixed_ips`, `create_subnetpool:shared`/`:is_default`, `create_/update_address_scope:shared`: `rule:admin_only`; `*_router:external_gateway_info[:network_id]`, `create_/update_port:device_id` (+ `rule:service_api`): member form; `create_floatingip:floating_ip_address`: manager form; `create_port:fixed_ips`, `:fixed_ips:subnet_id`: `(rule:admin_only) or (rule:service_api) or role:member and rule:network_owner or rule:shared`; `create_port:fixed_ips:ip_address`: the same without `or rule:shared`; `create_/update_port:device_owner`: `not rule:network_device or (rule:admin_only) or (rule:service_api) or role:member and rule:network_owner`; `create_/update_rbac_policy:target_tenant`: `rule:admin_only or (not field:rbac_policy:target_tenant=* and not field:rbac_policy:target_project=*)`; `create_rbac_policy:action`: `not rule:rbac_access_as_external or rule:admin_only`; `get_port:binding:host_id`: `(rule:admin_only) or (rule:service_api)`; `get_router:distributed`/`:ha`: `rule:admin_only` |
| `default` (unregistered names) | `rule:admin_or_owner` = `rule:context_is_admin or rule:owner` (`project_id:%(project_id)s`) |
