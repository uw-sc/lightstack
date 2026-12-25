# Contract: Compute policy per route and action

Upstream Nova's default policy (its new defaults; the deprecated ones are not used) mapped onto every
route and action key Lightstack's Compute API serves. **Identical under `actual` and `previous`**: the
214 rule rows read from `nova/policies/*.py` are byte-identical in both releases, and the
controllers' policy checks match statement for statement (see *Counts*).

## Sources

- Upstream: nova `stable/2026.1` (Gazpacho) and `stable/2026.2` (Hibiscus),
  `nova/policies/*.py` (rules), `nova/api/openstack/compute/*.py` (the `context.can(...)` calls
  and where they sit), `nova/api/openstack/compute/views/servers.py`, `nova/compute/api.py`,
  `nova/network/neutron.py`. The only differences in `nova/api/openstack/compute/` between the
  releases are `PUT /servers/{id}`'s `pinned_availability_zone` (2.104, no policy), a keypair schema
  and an argument order in `flavors.get_flavor_by_flavor_id`; `nova/policies/base.py` differs in
  comments and alias order only.
- Lightstack: `RegisterRoutes` (`internal/nova/handlers.go`); the action tables `consoleActions`,
  `serverActions` and `lifecycleActions` (`handlers.go`), whose keys equal `serverActionRules`'
  (`policy.go`; `TestServerActionTablesMatchTheRules`); `FlavorAction` (`flavors.go`),
  `AggregateAction` (`aggregates.go`), `ServerMigrationAction` (`migrations.go`).

## Personas

Upstream's check strings (`nova/policies/base.py`):

| Persona | Check string | Notation below |
|---|---|---|
| any | `@` | any |
| reader | `role:reader and project_id:%(project_id)s` **or** `role:admin` | reader(T) |
| member | `role:member and project_id:%(project_id)s` **or** `role:admin` | member(T) |
| manager | `role:manager and project_id:%(project_id)s` **or** `role:admin` | manager(T) |
| admin | `role:admin` (`context_is_admin`; no project match) | admin |
| self | `role:admin` **or** `user_id:%(user_id)s` (any role, no project match) | self |
| service | `role:service` **or** `role:admin` | service |
| nobody | `!` | nobody |

T names the project the rule binds to, from the target the controller passes:
**inst** = the instance's `project_id`; **own** = the token's project (an explicit
`{'project_id': context.project_id}`, or no target, which `nova/policy.py:183` fills with the
token's project and user); **path** = the `{id}`/`{tenant_id}` path segment; **grp** = the server
group's `project_id`. Lightstack's tokens carry implied roles (admin → manager → member → reader), so
each check tests one role.

**When**: `before` = checked with no resource lookup, so a refused caller gets 403 whether or not the
resource exists. `after-lookup` = the resource is fetched first through a project-scoped query
(`common.get_instance` → `_build_instance_get`, `project_only=True`; a non-administrator never sees
another project's instance), so an invisible or absent one answers 404 and only a visible one reaches
the policy check. `after-lookup (unscoped)` = the lookup is **not** project-scoped, so another
project's resource answers **403**, not 404.

**Refusal**: `403`, Compute's envelope, message
`Policy doesn't allow <rule> to be performed.` (`nova/exception.py:208`, `PolicyNotAuthorized`),
e.g. `Policy doesn't allow os_compute_api:servers:create to be performed.` A `fatal=False` check
never refuses; it only decides what the answer contains, or raises its own exception (noted where it
does).

## Routes (77)

### Version documents

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/` | none | — | none (unauthenticated) |
| GET | `/v2.1` | none | — | none (unauthenticated) |

All paths below are under `/v2.1`.

### Servers

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/servers` | `os_compute_api:servers:index`; then `…:servers:index:get_all_tenants` if `all_tenants` | before | reader(own) |
| GET | `/servers/detail` | `os_compute_api:servers:detail`; then `…:servers:detail:get_all_tenants` if `all_tenants` | before | reader(own) |
| POST | `/servers` | `os_compute_api:servers:create` (target own project); then the field rules of *Sub-rules* | before | member(own) |
| GET | `/servers/:id` | `os_compute_api:servers:show` | after-lookup | reader(inst) |
| PATCH | `/servers/:id` | none: upstream routes no `PATCH` on a server (`routes.py`); Lightstack's alias of `PUT` takes `PUT`'s rule | after-lookup | member(inst) |
| PUT | `/servers/:id` | `os_compute_api:servers:update` | after-lookup | member(inst) |
| DELETE | `/servers/:id` | `os_compute_api:servers:delete` | after-lookup | member(inst) |
| POST | `/servers/:id/action` | per action key, *Server actions* | per key | per key |
| GET | `/servers/:id/diagnostics` | `os_compute_api:os-server-diagnostics` | after-lookup | admin |
| GET | `/servers/:id/os-instance-actions` | `os_compute_api:os-instance-actions:list` | after-lookup (deleted servers too from 2.21) | reader(inst) |
| GET | `/servers/:id/os-instance-actions/:request_id` | `os_compute_api:os-instance-actions:show`; `…:events`, `…:events:details` `fatal=False` | after-lookup | reader(inst) |

### Server metadata and tags

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/servers/:id/metadata` | `os_compute_api:server-metadata:index` | after-lookup | reader(inst) |
| POST | `/servers/:id/metadata` | `os_compute_api:server-metadata:create` | after-lookup | member(inst) |
| PUT | `/servers/:id/metadata` | `os_compute_api:server-metadata:update_all` | after-lookup | member(inst) |
| GET | `/servers/:id/tags` | `os_compute_api:os-server-tags:index` | after-lookup (unscoped) | reader(inst) |
| PUT | `/servers/:id/tags` | `os_compute_api:os-server-tags:update_all` | after-lookup (unscoped) | member(inst) |
| DELETE | `/servers/:id/tags` | `os_compute_api:os-server-tags:delete_all` | after-lookup (unscoped) | member(inst) |
| PUT | `/servers/:id/tags/:tag` | `os_compute_api:os-server-tags:update` | after-lookup (unscoped) | member(inst) |
| DELETE | `/servers/:id/tags/:tag` | `os_compute_api:os-server-tags:delete` | after-lookup (unscoped) | member(inst) |

Tags look the server up through `InstanceMapping.get_by_instance_uuid` (`server_tags.py:36`), which
filters on nothing but the uuid: another project's server answers 403 naming the tag rule, an absent
one 404.

### Flavors, extra specs, access

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/flavors` | none | — | any |
| GET | `/flavors/detail` | none; `os_compute_api:os-flavor-extra-specs:index` `fatal=False` (2.61+) | — | any |
| POST | `/flavors` | `os_compute_api:os-flavor-manage:create`; `…:os-flavor-extra-specs:index` `fatal=False` | before | admin |
| GET | `/flavors/:id` | none; `os_compute_api:os-flavor-extra-specs:index` `fatal=False` (2.61+) | — | any |
| DELETE | `/flavors/:id` | `os_compute_api:os-flavor-manage:delete` | before | admin |
| GET | `/flavors/:id/os-extra_specs` | `os_compute_api:os-flavor-extra-specs:index` | before | reader(own) |
| POST | `/flavors/:id/os-extra_specs` | `os_compute_api:os-flavor-extra-specs:create` | before | admin |
| GET | `/flavors/:id/os-extra_specs/:key` | `os_compute_api:os-flavor-extra-specs:show` | before | reader(own) |
| PUT | `/flavors/:id/os-extra_specs/:key` | `os_compute_api:os-flavor-extra-specs:update` | before | admin |
| DELETE | `/flavors/:id/os-extra_specs/:key` | `os_compute_api:os-flavor-extra-specs:delete` | before | admin |
| POST | `/flavors/:id/action` | per action key, *Flavor actions* | before | admin |
| GET | `/flavors/:id/os-flavor-access` | `os_compute_api:os-flavor-access` | before | admin |

### Images proxy, key pairs

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/images` | none (proxy; no policy) | — | any |
| GET | `/images/detail` | none (proxy; no policy) | — | any |
| GET | `/os-keypairs` | `os_compute_api:os-keypairs:index` (target `user_id`: `?user_id` from 2.10, else the caller) | before | self |
| POST | `/os-keypairs` | `os_compute_api:os-keypairs:create` (target body `user_id` from 2.10, else the caller) | before | self |
| GET | `/os-keypairs/:id` | `os_compute_api:os-keypairs:show` | before | self |
| DELETE | `/os-keypairs/:id` | `os_compute_api:os-keypairs:delete` | before | self |

### Deployment views

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/os-hypervisors` | `os_compute_api:os-hypervisors:list` | before | admin |
| GET | `/os-hypervisors/detail` | `os_compute_api:os-hypervisors:list-detail` | before | admin |
| GET | `/os-hypervisors/statistics` | `os_compute_api:os-hypervisors:statistics` | before | admin |
| GET | `/os-availability-zone` | `os_compute_api:os-availability-zone:list` | before | any |
| GET | `/os-availability-zone/detail` | `os_compute_api:os-availability-zone:detail` | before | admin |
| GET | `/limits` | `os_compute_api:limits`; `…:limits:other_project` if `?tenant_id` | before | any |
| GET | `/os-services` | `os_compute_api:os-services:list` | before | admin |
| GET | `/os-simple-tenant-usage` | `os_compute_api:os-simple-tenant-usage:list` | before | admin |
| GET | `/os-simple-tenant-usage/:id` | `os_compute_api:os-simple-tenant-usage:show` (target path) | before | reader(path) |

### Server groups

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/os-server-groups` | `os_compute_api:os-server-groups:index`; `…:index:all_projects` only for an administrator passing `all_projects` | before | reader(own) |
| POST | `/os-server-groups` | `os_compute_api:os-server-groups:create` | before | member(own) |
| GET | `/os-server-groups/:id` | `os_compute_api:os-server-groups:show` | after-lookup (group query filtered by project for non-administrators, `instance_group.py:46`) | reader(grp) |
| DELETE | `/os-server-groups/:id` | `os_compute_api:os-server-groups:delete` | after-lookup (as show) | member(grp) |

### Migrations

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/os-migrations` | `os_compute_api:os-migrations:index`; then `…:index:all_projects` unless `?project_id` equals the token's; `…:index:host` `fatal=False` | before | manager(own) with `?project_id`=own; admin otherwise |
| GET | `/servers/:id/migrations` | `os_compute_api:servers:migrations:index`; `…:migrations:index:host` `fatal=False` | after-lookup | manager(inst) |
| GET | `/servers/:id/migrations/:migration_id` | `os_compute_api:servers:migrations:show` | after-lookup (server); the migration is read after the check | admin |
| DELETE | `/servers/:id/migrations/:migration_id` | `os_compute_api:servers:migrations:delete` | after-lookup | manager(inst) |
| POST | `/servers/:id/migrations/:migration_id/action` | per action key, *Migration actions* | after-lookup | manager(inst) |

### Volume and interface attachments

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/servers/:id/os-volume_attachments` | `os_compute_api:os-volumes-attachments:index` | after-lookup | reader(inst) |
| GET | `/servers/:id/os-volume_attachments/:volume_id` | `os_compute_api:os-volumes-attachments:show` | after-lookup | reader(inst) |
| POST | `/servers/:id/os-volume_attachments` | `os_compute_api:os-volumes-attachments:create` | after-lookup | member(inst) |
| DELETE | `/servers/:id/os-volume_attachments/:volume_id` | `os_compute_api:os-volumes-attachments:delete` | after-lookup | member(inst) |
| GET | `/servers/:id/os-interface` | `os_compute_api:os-attach-interfaces:list` | after-lookup | reader(inst) |
| POST | `/servers/:id/os-interface` | `os_compute_api:os-attach-interfaces:create`; `network:attach_external_network` `fatal=False` (*Sub-rules*) | after-lookup | member(inst) |
| DELETE | `/servers/:id/os-interface/:port_id` | `os_compute_api:os-attach-interfaces:delete` | after-lookup | member(inst) |

### Quotas

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/os-quota-sets/:id` | `os_compute_api:os-quota-sets:show` (target path) | before | reader(path) |
| PUT | `/os-quota-sets/:id` | `os_compute_api:os-quota-sets:update` | before | admin |
| DELETE | `/os-quota-sets/:id` | `os_compute_api:os-quota-sets:delete` | before | admin |
| GET | `/os-quota-sets/:id/defaults` | `os_compute_api:os-quota-sets:defaults` | before | any |
| GET | `/os-quota-sets/:id/detail` | `os_compute_api:os-quota-sets:detail` (target path) | before | reader(path) |

### Consoles

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| POST | `/servers/:id/remote-consoles` | 2.6+ only: below, `404` before anything else (`@wsgi.api_version("2.6")`); body schema `400` before the lookup; `os_compute_api:os-remote-consoles`; a console not served is `400` after it (`remote_consoles.py:152-185`) | after-lookup | member(inst) |
| GET | `/os-console-auth-tokens/:token` | `os_compute_api:os-console-auth-tokens` | before | admin |

### Host aggregates

| Method | Path | Upstream rule(s) checked | When | Persona |
|---|---|---|---|---|
| GET | `/os-aggregates` | `os_compute_api:os-aggregates:index` | before | admin |
| POST | `/os-aggregates` | `os_compute_api:os-aggregates:create` | before | admin |
| GET | `/os-aggregates/:id` | `os_compute_api:os-aggregates:show` | before | admin |
| PUT | `/os-aggregates/:id` | `os_compute_api:os-aggregates:update` | before | admin |
| DELETE | `/os-aggregates/:id` | `os_compute_api:os-aggregates:delete` | before | admin |
| POST | `/os-aggregates/:id/action` | per action key, *Aggregate actions* | before | admin |

## Server actions (34 rows, 33 served)

`POST /servers/:id/action`. Upstream refuses an unknown key with `400` "There is no such action:
<key>" before any lookup (`wsgi.py:538`), and a body naming no key or several with `400` "Malformed
request body" (`wsgi.py` `action_peek`); Lightstack's four action routes answer both through one
dispatcher check (`common.Router.POSTActions`, `actionRule`). A body above 114688 bytes is refused
`413`, as oslo's `sizelimit` in upstream's pipeline: a `Content-Length` over the limit before
authentication (`middleware.ContentLengthLimitMiddleware`), a body without one after it
(`middleware.RequestBodyLimitMiddleware`).
Then each action's body is checked against upstream's schema for the action and the request's
microversion (`@validation.schema`; `checkActionBody`, `internal/nova/action_schema.go`) before the
lookup and the rule, so a malformed body is `400` for every caller, whether or not the server is
theirs — the legacy console actions' `type` (required, the action's enum, no other key),
`os-resetState`'s `active`/`error`, `createBackup`'s `rotation`, a migration's `host`,
`os-getConsoleOutput`'s `length` among them. An action's record in `os-instance-actions` is written
only once its work begins (`startAction`) or it succeeds, as upstream's `_record_action_start` after
its checks; a refusal leaves none.

| Action key | Upstream rule | When | Persona |
|---|---|---|---|
| `os-getVNCConsole` | `os_compute_api:os-remote-consoles` (no target) | **before** (lookup follows) | member(own) |
| `os-getConsoleOutput` | `os_compute_api:os-console-output` | after-lookup | member(inst) |
| `os-getSerialConsole` | `os_compute_api:os-remote-consoles` (no target) | **before** | member(own) |
| `os-getSPICEConsole` | `os_compute_api:os-remote-consoles` (no target) | **before** | member(own) |
| `os-getRDPConsole` | none: removed in 29.0.0, answers `400` unconditionally (`remote_consoles.py:104`) | — | any |
| `suspend` | `os_compute_api:os-suspend-server:suspend` | after-lookup | member(inst) |
| `resume` | `os_compute_api:os-suspend-server:resume` | after-lookup | member(inst) |
| `shelve` | `os_compute_api:os-shelve:shelve` | after-lookup | member(inst) |
| `shelveOffload` | `os_compute_api:os-shelve:shelve_offload` | after-lookup | admin |
| `unshelve` | `os_compute_api:os-shelve:unshelve`; `…:unshelve_to_host` if `host` | after-lookup | member(inst) |
| `confirmResize` | `os_compute_api:servers:confirm_resize` | after-lookup | member(inst) |
| `revertResize` | `os_compute_api:servers:revert_resize` | after-lookup | member(inst) |
| `evacuate` | `os_compute_api:os-evacuate` | after-lookup | admin |
| `migrate` | `os_compute_api:os-migrate-server:migrate`, or **instead** `…:migrate:host` if `host` | after-lookup | manager(inst); admin with `host` |
| `restore` | `os_compute_api:os-deferred-delete:restore` | after-lookup | member(inst) |
| `resize` | `os_compute_api:servers:resize`; `compute:servers:resize:cross_cell` `fatal=False`; `…:create:zero_disk_flavor` `fatal=False` (*Sub-rules*) | after-lookup | member(inst) |
| `createImage` | `os_compute_api:servers:create_image`; `…:create_image:allow_volume_backed` if volume-backed | after-lookup | member(inst) |
| `rebuild` | `os_compute_api:servers:rebuild`; `…:rebuild:trusted_certs` if `trusted_image_certificates`; `…:create:zero_disk_flavor` `fatal=False` (*Sub-rules*) | after-lookup | member(inst) |
| `rescue` | `os_compute_api:os-rescue` | after-lookup | member(inst) |
| `pause` | `os_compute_api:os-pause-server:pause` | after-lookup | member(inst) |
| `unpause` | `os_compute_api:os-pause-server:unpause` | after-lookup | member(inst) |
| `lock` | `os_compute_api:os-lock-server:lock` | after-lookup | member(inst) |
| `unlock` | `os_compute_api:os-lock-server:unlock`; `…:unlock:unlock_override` if locked by the other side | after-lookup | member(inst) |
| `forceDelete` | `os_compute_api:os-deferred-delete:force` | after-lookup | member(inst) |
| `os-migrateLive` | `os_compute_api:os-migrate-server:migrate_live`, or **instead** `…:migrate_live:host` if `host` non-null | after-lookup | manager(inst); admin with `host` |
| `addSecurityGroup` | `os_compute_api:os-security-groups:add` | after-lookup | member(inst) |
| `removeSecurityGroup` | `os_compute_api:os-security-groups:remove` | after-lookup | member(inst) |
| `changePassword` | `os_compute_api:os-admin-password` | after-lookup | member(inst) |
| `createBackup` | `os_compute_api:os-create-backup` | after-lookup | member(inst) |
| `os-resetState` | `os_compute_api:os-admin-actions:reset_state` | after-lookup | admin |
| `os-resetNetwork` | none: not an upstream key (upstream's was `resetNetwork`, removed in 23.0.0, `410`); `400` "There is no such action: os-resetNetwork" | before | — |
| `reboot` | `os_compute_api:servers:reboot` | after-lookup | member(inst) |
| `os-stop` | `os_compute_api:servers:stop` | after-lookup | member(inst) |
| `os-start` | `os_compute_api:servers:start` | after-lookup | member(inst) |

The three console actions marked **before** call `context.can(rc_policies.BASE_POLICY_NAME)` with no
target, then `common.get_instance` (`remote_consoles.py:48`, `:81`, `:122`): a reader is refused 403
even for a server that does not exist. All four are microversion 2.1–2.5 only upstream.

### Flavor actions (2) — `POST /flavors/:id/action`

| Action key | Upstream rule | When | Persona |
|---|---|---|---|
| `addTenantAccess` | `os_compute_api:os-flavor-access:add_tenant_access` | before (flavor read after) | admin |
| `removeTenantAccess` | `os_compute_api:os-flavor-access:remove_tenant_access` | before | admin |

### Aggregate actions (3) — `POST /os-aggregates/:id/action`

| Action key | Upstream rule | When | Persona |
|---|---|---|---|
| `add_host` | `os_compute_api:os-aggregates:add_host` | before | admin |
| `remove_host` | `os_compute_api:os-aggregates:remove_host` | before | admin |
| `set_metadata` | `os_compute_api:os-aggregates:set_metadata` | before | admin |

### Migration actions (1) — `POST /servers/:id/migrations/:migration_id/action`

| Action key | Upstream rule | When | Persona |
|---|---|---|---|
| `force_complete` | `os_compute_api:servers:migrations:force_complete` | after-lookup (server) | manager(inst) |

## Sub-rules and field-level rules

| Trigger (field/param) | Rule | Effect | Persona | Lightstack accepts? |
|---|---|---|---|---|
| `GET /servers?all_tenants` (present and empty, or a true value) | `os_compute_api:servers:index:get_all_tenants` | **403** (`servers.py:310`; `all_tenants` survives `remove_invalid_options` for every caller, `servers.py:1505`) | admin | yes — honoured for administrators, refused `403` naming the rule for others, after the query's filters are checked (`serverListFilter`, `server_filter.go`; upstream's `query_schema` runs first, so a malformed filter is `400` for every caller) |
| `GET /servers/detail?all_tenants` | `os_compute_api:servers:detail:get_all_tenants` | **403** (`servers.py:308`) | admin | yes — as above |
| any list filter outside upstream's allow-list for the request's microversion — `reservation_id, name, status, image, flavor, ip, changes-since, all_tenants`, +`ip6` 2.5, tag filters 2.26, `changes-before` 2.66, `locked` 2.73, `availability_zone, config_drive, key_name, created_at, launched_at, terminated_at, power_state, task_state, vm_state, progress, user_id` 2.83, `hostname` 2.90 (`_get_server_search_options`, `servers.py:1505-1521`) | `os_compute_api:servers:allow_all_filters` `fatal=False` | output only: dropped silently for others (`servers.py:1603`) | admin | yes — of the filters Lightstack serves, `locked` from 2.73 and `user_id`, `key_name`, `task_state`, `power_state` from 2.83 are honoured for every caller; `project_id`, `tenant_id` (and those below their microversion) are ignored for callers the rule refuses (`attributeListFilters`, `server_filter.go`) |
| `POST /servers` with a non-empty `block_device_mapping(_v2)` | `os_compute_api:servers:create:attach_volume` | 403 | member(own) | yes (`block_device_mapping_v2`); same check string as `create`, so never refuses on its own |
| `POST /servers` with `networks` naming a network (not `none`) | `os_compute_api:servers:create:attach_network` | 403 | member(own) | yes (`networks[].uuid`); same as above |
| `POST /servers` `trusted_image_certificates` | `os_compute_api:servers:create:trusted_certs` | 403 | member(own) | no (n/a) |
| `POST /servers` `availability_zone` of form `zone:host[:node]` | `os_compute_api:servers:create:forced_host` | 403 | admin | no — no `availability_zone` field (n/a) |
| `POST /servers` `host` or `hypervisor_hostname` (2.74+) | `compute:servers:create:requested_destination` | 403 | admin | no (n/a) |
| `POST /servers` image-backed root with a flavor of `disk` 0 | `os_compute_api:servers:create:zero_disk_flavor` `fatal=False` | **403** with its own text, "Only volume-backed servers are allowed for flavors with zero disk." (`compute/api.py:892`, `BootFromVolumeRequiredForZeroDiskFlavor`) | admin | yes — `refuseZeroDisk` (`handlers.go`) |
| `resize` of an image-backed server onto a flavor of `disk` 0 | `os_compute_api:servers:create:zero_disk_flavor` `fatal=False` (`compute/api.py:4430-4433` → `_validate_flavor_image_nostatus`), reached only from a flavor of `disk` 0: from one with disk, `CannotResizeDisk` comes first (`compute/api.py:4366-4376`), `400` "Server disk was unable to be resized because: Resize to zero disk flavor is not allowed." for every caller | 403, as above; a volume-backed server is exempt | admin | yes — the `400` first, then `refuseZeroDisk` (`advanced_actions.go`) |
| `rebuild` of an image-backed server whose flavor has `disk` 0 | `os_compute_api:servers:create:zero_disk_flavor` `fatal=False` (`compute/api.py:3803` → `_validate_flavor_image`) | 403, as above; a volume-backed server is exempt | admin | yes — `refuseZeroDisk` (`handlers.go`) |
| `POST /servers` `networks[].uuid` naming an unshared external network | `network:attach_external_network` `fatal=False` | **403** with its own text, "It is not allowed to create an interface on external network <id>" (`neutron.py:590`) | admin | yes — `ruleAttachExternalNetwork` through the enforcer (`handlers.go`), decided by `neutron.GuestMayAttach` |
| `POST /servers/:id/os-interface` `net_id` naming an unshared external network | `network:attach_external_network` `fatal=False` | 403, as above | admin | yes — `ruleAttachExternalNetwork` through the enforcer (`interface_attach.go`) |
| `migrate` with `migrate.host` (2.56+) | `os_compute_api:os-migrate-server:migrate:host` (replaces `migrate`) | 403 | admin | yes — the rule replaces `migrate` from 2.56 (`actionRuleInstead`, `policy.go`); the host itself is not used, the migration picks its own |
| `os-migrateLive` with non-null `host` | `os_compute_api:os-migrate-server:migrate_live:host` (replaces `migrate_live`) | 403 | admin | yes — the rule replaces `migrate_live` (`actionRuleInstead`, `policy.go`); the host itself is not used |
| `unshelve` with `host` (2.91+) | `os_compute_api:os-shelve:unshelve_to_host` (`compute/api.py:4786`) | 403 | admin | no — above the highest microversion served (2.90), and the body is discarded (n/a) |
| `unlock` of a server whose `locked_by` is not the caller's side (`owner` for the server's project, `admin` otherwise) | `os_compute_api:os-lock-server:unlock:unlock_override` | 403 | admin | no — only a `locked` boolean is stored, no `locked_by` (n/a) |
| `createImage` of a volume-backed server | `os_compute_api:servers:create_image:allow_volume_backed` | 403 | member(inst) | applies; same check string as `create_image` |
| `rebuild` `trusted_image_certificates` | `os_compute_api:servers:rebuild:trusted_certs` | 403 | member(inst) | no (n/a) |
| `resize` across cells | `compute:servers:resize:cross_cell` `fatal=False` | decides only whether a cross-cell move is allowed | nobody | n/a (one cell) |
| `GET /os-migrations` without `project_id`, or another project's | `os_compute_api:os-migrations:index:all_projects` | 403 | admin | yes — `project_id` naming the caller's own project needs only the base rule (`ListMigrations`, `migrations.go`) |
| `GET /os-migrations` | `os_compute_api:os-migrations:index:host` `fatal=False` | output only: `dest_compute`, `dest_host`, `dest_node`, `source_compute`, `source_node` set to `null` for others (`migrations.py:89`) | admin | yes — emits `source_node`, `dest_node`, null for others (`ListMigrations`, `migrations.go`) |
| `GET /servers/:id/migrations` | `os_compute_api:servers:migrations:index:host` `fatal=False` | output only: the same five keys set to `null` for others; the keys stay (`server_migrations.py:47-81`, `include_host`) | admin | yes — emits `source_node`, `dest_node`, null for others (`ListServerMigrations`, `migrations.go`) |
| `GET /os-server-groups?all_projects` | `os_compute_api:os-server-groups:index:all_projects` | checked only when the caller is an administrator; others get their own project's groups, no refusal (`server_groups.py:185`) | admin | yes — matches (`servergroups.go`) |
| `GET /limits?tenant_id` | `os_compute_api:limits:other_project` | 403 | admin | no (n/a) |
| `?user_id` / body `user_id` on key pairs (2.10+) | `os_compute_api:os-keypairs:*` target `user_id` | 403 | self | no (n/a) |
| server show/detail/update/rebuild bodies | `os_compute_api:servers:show:host_status`, `…:host_status:unknown-only` `fatal=False` | output only: `host_status` (2.16+) | admin | n/a — not emitted |
| server show/detail/update/rebuild bodies | `os_compute_api:os-extended-server-attributes` `fatal=False` | output only: `OS-EXT-SRV-ATTR:*` | admin | n/a — not emitted |
| server show/detail/update/rebuild bodies | `os_compute_api:servers:show:flavor-extra-specs` `fatal=False` | output only: `flavor.extra_specs` (2.47+) | reader(inst) | n/a — server `flavor` is `{id}` only |
| flavor bodies | `os_compute_api:os-flavor-extra-specs:index` `fatal=False` | output only: `extra_specs` (2.61+) | reader(own) | n/a — not emitted |
| instance-action show | `os_compute_api:os-instance-actions:events`, `…:events:details` `fatal=False` | output only: `events`, and their `host`/`hostId`/`details` | admin | n/a — no events emitted |
| `PUT /servers/:id/os-volume_attachments/:volume_id` (swap) | `os_compute_api:os-volumes-attachments:swap` | 403 | service | n/a — no `PUT` route |

Not policy rules, so outside this contract: `context.is_admin` checks in `_get_servers` refusing a
non-administrator `vm_state=deleted` (`servers.py:280`) and `sort_key=host|node`
(`servers.py:1634`). Lightstack accepts neither parameter.

## Lightstack at the branch's base vs upstream

The change list this feature implemented: one line per difference, the branch's base (`18aea63`) left
of each arrow and its line numbers, what the code does now right of it. "owner" =
`resolveServerOr404`/`targetInstance` (`authz.go:44`): any role in the instance's project, or `admin`,
404 otherwise. Rows absent here already matched in persona and order; every Lightstack-worded refusal
changed text (FR-005).

**Routes**

- `GET /servers`, `/servers/detail` (`handlers.go:1597`, `:1707`): no role check → reader(own).
- `?all_tenants` from a non-administrator: ignored (`server_filter.go:90`) → 403 `…:get_all_tenants`.
- `POST /servers` (`handlers.go:848`): no role check → member(own). Zero-disk flavor: unchecked → admin, on resize
  and rebuild too.
- `GET /servers/:id` (`handlers.go:2107`): owner → reader(inst).
- `PATCH`/`PUT /servers/:id` (`server_update.go:17`): owner → member(inst). `PATCH` has no upstream route.
- `DELETE /servers/:id` (`handlers.go:2235`): owner → member(inst).
- `GET /servers/:id/diagnostics` (`diagnostics.go:18`): owner → admin.
- `GET …/os-instance-actions[/:request_id]` (`diagnostics.go:125`, `:203`): owner → reader(inst).
- Metadata `GET`/`POST`/`PUT` (`handlers.go:3614`, `:3663`, `:3728`): owner → reader / member.
- Tags, five routes (`tags.go:13`, `:50`, `:93`, `:115`, `:142`): owner, **404** for another project's
  server → reader / member, and **403** for another project's server (unscoped lookup).
- `GET /flavors/:id/os-extra_specs[/:key]` (`flavors.go:142`, `:213`): no check → reader(own).
- Flavor manage, extra-spec writes, access, actions (`flavors.go:19`, `:109`, `:179`, `:236`, `:277`,
  `:308`, `:381`): admin, matches; texts `flavor-create`, `flavor-access-modify`, … → upstream rule
  names. `FlavorAction` refuses before reading the body; upstream resolves the key first (unknown key
  `400` before `403`).
- `GET /os-hypervisors[/detail|/statistics]` (`handlers.go:3261`, `:3287`, `:3316`): admin, matches;
  names `os-hypervisors:index`/`:detail` → `…:list`/`…:list-detail`.
- `GET /os-availability-zone/detail` (`handlers.go:3391`): no check → admin.
- `GET /os-services` (`handlers.go:3564`): admin, matches; `os-services:index` → `…:os-services:list`.
- `GET /os-simple-tenant-usage/:id` (`tenant_usage.go:51`): any role in the path project or admin →
  reader(path).
- `GET /os-server-groups` (`servergroups.go:17`): no role check → reader(own).
- `POST /os-server-groups` (`servergroups.go:132`): no role check → member(own).
- `GET /os-server-groups/:id` (`servergroups.go:216`): owner-or-admin → reader(grp).
- `DELETE /os-server-groups/:id` (`servergroups.go:242`): owner-or-admin → member(grp).
- `GET /os-migrations` (`migrations.go:21`): admin only, no parameters → manager(own) with
  `?project_id`=own, admin otherwise; host fields hidden from non-administrators.
- `GET /servers/:id/migrations` (`migrations.go:91`): owner → manager(inst); host fields hidden from
  non-administrators.
- `GET /servers/:id/migrations/:migration_id` (`migrations.go:156`): owner → admin.
- `DELETE /servers/:id/migrations/:migration_id` (`migrations.go:203`): owner → manager(inst).
- `POST …/migrations/:migration_id/action` (`migrations.go:234`): owner → manager(inst).
- Volume attachments (`volume_attachment.go:421`, `:282`, `:124`, `:317`): owner → reader / member.
- Interfaces (`interface_attach.go:421`, `:31`, `:347`): owner → reader / member.
- `GET /os-quota-sets/:id`, `/detail` (`quotas.go:28`, `:209` → `common/project.go:89`): any role in the
  path project or admin → reader(path); text "Policy doesn't allow reading another project's quota.
  Admin role required." → upstream's.
- `PUT`/`DELETE /os-quota-sets/:id` (`quotas.go:136`, `:188`): admin, matches; texts → upstream's.
- `POST /servers/:id/remote-consoles` (`console.go:162`): owner → member(inst).
- `GET /os-console-auth-tokens/:token` (`console.go:384`), aggregates (`aggregates.go:29`, `:95`,
  `:158`, `:214`, `:280`, `:312`): admin, matches; the three aggregate actions share one name,
  `os-aggregates:action` → `…:add_host` / `…:remove_host` / `…:set_metadata`; `AggregateAction`
  refuses before reading the body (unknown key: 403 here, 400 upstream).

**Server actions** (all resolved once by `ServerAction`, `handlers.go:2734`: owner)

- Every member action in the table: owner → member(inst).
- `shelveOffload` (`handlers.go:2566`): shares `ShelveInstance`, owner → admin.
- `migrate` (`handlers.go:2571`), `os-migrateLive` (`handlers.go:2590`): owner → manager(inst);
  `host` ignored → admin when present.
- `evacuate` (`advanced_actions.go:574`), `os-resetState` (`advanced_actions.go:1304`): admin, matches;
  texts "Policy doesn't allow evacuate / os-resetState to be performed" → `os_compute_api:os-evacuate` /
  `…:os-admin-actions:reset_state`. Both are refused **after** `recordInstanceAction`
  (`handlers.go:2745`), so a refused request is written to the server's action history.
- `os-getVNCConsole` (`console.go:113` → `:162`): owner after lookup → member(own) **before** lookup.
- `os-getConsoleOutput` (`console.go:433`): owner → member(inst).
- `os-getSerialConsole`, `os-getSPICEConsole` (`console.go:478`, `:483`): `400` with no lookup or check
  → member(own) before lookup, then 404, then the type refusal.
- `os-resetNetwork` (`handlers.go:2615`): served (owner) → not an upstream key; `400`.

### Lightstack refusal texts to replace (FR-005)

Every row answers upstream's `403 {"forbidden": {"code": 403, "message": "Policy doesn't allow <rule> to
be performed."}}` (`nova/exception.py:209`), `<rule>` as the table names it, instead of Lightstack's
text. The operation names in the second column are what Lightstack passes to `common.RequireAdmin`,
which renders "Policy doesn't allow <name> to be performed. Admin role required." Line numbers are
the branch's base (`18aea63`).

| Lightstack file:line | Lightstack text | Upstream rule in the message |
|---|---|---|
| `flavors.go:19` | flavor-create | `os_compute_api:os-flavor-manage:create` |
| `flavors.go:109` | flavor-delete | `os_compute_api:os-flavor-manage:delete` |
| `flavors.go:179` | flavor-extra-specs-create | `os_compute_api:os-flavor-extra-specs:create` |
| `flavors.go:236` | flavor-extra-specs-update | `os_compute_api:os-flavor-extra-specs:update` |
| `flavors.go:277` | flavor-extra-specs-delete | `os_compute_api:os-flavor-extra-specs:delete` |
| `flavors.go:308` | flavor-access-modify | `os_compute_api:os-flavor-access:add_tenant_access` / `…:remove_tenant_access` |
| `flavors.go:381` | flavor-access-list | `os_compute_api:os-flavor-access` |
| `handlers.go:3261` | os-hypervisors:index | `os_compute_api:os-hypervisors:list` |
| `handlers.go:3287` | os-hypervisors:detail | `os_compute_api:os-hypervisors:list-detail` |
| `handlers.go:3316` | os-hypervisors:statistics | `os_compute_api:os-hypervisors:statistics` |
| `handlers.go:3564` | os-services:index | `os_compute_api:os-services:list` |
| `tenant_usage.go:34` | os-simple-tenant-usage:index | `os_compute_api:os-simple-tenant-usage:list` |
| `tenant_usage.go:57` | os-simple-tenant-usage:show | `os_compute_api:os-simple-tenant-usage:show` |
| `common/project.go:107` | reading another project's quota (show, detail) | `os_compute_api:os-quota-sets:show` / `…:detail` |
| `quotas.go:137` | quota updates | `os_compute_api:os-quota-sets:update` |
| `quotas.go:189` | quota deletes | `os_compute_api:os-quota-sets:delete` |
| `migrations.go:21` | os-migrations:index | `os_compute_api:os-migrations:index` |
| `console.go:384` | os-console-auth-tokens:show | `os_compute_api:os-console-auth-tokens` |
| `aggregates.go:29` | os-aggregates:index | `os_compute_api:os-aggregates:index` |
| `aggregates.go:95` | os-aggregates:create | `os_compute_api:os-aggregates:create` |
| `aggregates.go:158` | os-aggregates:show | `os_compute_api:os-aggregates:show` |
| `aggregates.go:214` | os-aggregates:update | `os_compute_api:os-aggregates:update` |
| `aggregates.go:280` | os-aggregates:delete | `os_compute_api:os-aggregates:delete` |
| `aggregates.go:312` | os-aggregates:action | `os_compute_api:os-aggregates:add_host` / `…:remove_host` / `…:set_metadata` |
| `advanced_actions.go:575` | Policy doesn't allow evacuate … | `os_compute_api:os-evacuate` |
| `advanced_actions.go:1305` | Policy doesn't allow os-resetState … | `os_compute_api:os-admin-actions:reset_state` |

**Microversion bounds of the console actions.** `os-getVNCConsole`, `os-getSPICEConsole`,
`os-getRDPConsole` and `os-getSerialConsole` exist at 2.1–2.5 only (`remote_consoles.py:41`, `:73`,
`:102`, `:114`). At 2.6 and above upstream answers `404 {"itemNotFound": {"code": 404, "message": "The
resource could not be found."}}` before any lookup or policy (`api/openstack/wsgi.py:663-667`,
`VersionNotFoundForAPIMethod`); `POST /servers/{id}/remote-consoles` is the 2.6+ form. Lightstack
served the four at every microversion at the branch's base → upstream's bounds.

## Counts

Derived by command, worktree `feature/677`:

- Routes: `awk '/^func \(svc \*Service\) RegisterRoutes/,/^}/' internal/nova/handlers.go | grep -cE '^\s*[A-Za-z0-9_.()]*\b(GET|POST|PUT|PATCH|DELETE|POSTActions)\("'`
  → **77**; the engine `novaPolicyEngine` builds serves 77 under both values (`engine.Routes()`,
  equal to `RouteRecord()`), no duplicate method+path. Each appears exactly once in the route
  tables above (2 + 11 + 8 + 12 + 6 + 9 + 4 + 5 + 7 + 5 + 2 + 6 = 77).
- Server actions: `sed -n '/^var <table> = /,/^}/p' internal/nova/handlers.go | grep -cP '^\t"[^"]+":'`
  → `consoleActions` **5**, `serverActions` **25**; `lifecycleActions` **3**, counted from its
  one-line literal (`grep -o '"[^"]*": true' <<< "$(grep '^var lifecycleActions' internal/nova/handlers.go)"`) →
  **33** served, the keys of `serverActionRules` (`policy.go`) and of the route's `RouteRecord()`
  entry. The table above has 34 rows: the 34th, `os-resetNetwork`, is not served, and the route
  answers it `400` "There is no such action: os-resetNetwork".
- Flavor actions **2** (`addTenantAccess`, `removeTenantAccess`), aggregate actions **3**
  (`add_host`, `remove_host`, `set_metadata`), migration actions **1** (`force_complete`):
  `grep -oE 'req\["[A-Za-z_]+"\]'` over `flavors.go`, `aggregates.go`, `migrations.go`.
- Upstream rules: an AST read of `nova/policies/*.py` (a throwaway script, not in the repository), **214**
  rows each (203 operation rules + 11 base rules), `cmp` identical. Controller checks:
  an AST listing of every `context.can` and instance lookup per controller method, both releases,
  differs in line numbers only.
