# Feature Specification: Block Storage — API of the actual and previous OpenStack release, and reader enforcement

**Feature Branch**: `feature/677`
**Created**: 2026-12-18
**Status**: Draft
**Input**: GitHub issue cobaltcore-dev/cloud-storage#677, "[FEAT] - lightstack - Block Storage: API of the
actual and previous OpenStack release, and reader enforcement" (part of epic #672, depends on #673 / SPEC-036)

## Context

SPEC-036 gave Lightstack one setting, `api_version`, that picks the OpenStack release the APIs
present, and one version table every service reads. This feature brings Block Storage to the API of
both releases, records the evidence, and makes the `reader` role mean what it means upstream — in
Block Storage and in every other service.

| `api_version` | OpenStack release | Block Storage microversions | Block Storage policy defaults |
|---|---|---|---|
| `actual` | 2026.2 Hibiscus | `3.0` – `3.71` | new defaults (reader, member, admin personas) |
| `previous` | 2026.1 Gazpacho | `3.0` – `3.71` | old defaults (any role on the project owns its resources) |

Lightstack seeds `admin`, `member` and `reader` (baseline `001`) and checks only `admin`: today a
user holding nothing but `reader` on a project can create, change and delete everything in it, in
every service.

### How each endpoint was checked

Source, not release notes. Each service was cloned at the release branches and diffed pairwise;
policy files were parsed statically (never imported) and every check string resolved to its
personas.

| Repository | `stable/2025.2` (Flamingo, baseline) | `stable/2026.1` (Gazpacho) | `stable/2026.2` (Hibiscus) |
|---|---|---|---|
| `openstack/cinder` | `1969502dde40f8936c291f2eacb1af2bc3b1620c` | `59d3f9a11cfa0880eae66136802acd14f1585054` | `b871a89bb4d4088e2ec2d68c2120d6e725f785ed` |
| `openstack/nova`, `neutron`, `neutron-lib`, `glance`, `keystone`, `oslo.policy` | — | `stable/2026.1` | `stable/2026.2` |

Flamingo → Gazpacho is the change `previous` must carry; Gazpacho → Hibiscus is what `actual` adds.
A difference Lightstack already had against Flamingo is an existing gap and goes to the epic's
separate bug ticket, unless this ticket names it (*Known findings*) or it is a value of the table
entry this ticket owns.

**Cinder, Flamingo → Gazpacho.** Most of the `cinder/api` diff is the `v2` package folded into `v3`
and hand-written body checks replaced by request schemas; compared method by method, both preserve
behaviour. `3.0`–`3.71` and `updated` (`2023-08-31T00:00:00Z`) are unchanged in all three branches,
and so are the policy files. API-visible on Lightstack's surface:

| Release | Upstream change | Source (2026.1) | Applies to Lightstack |
|---|---|---|---|
| Gazpacho | Snapshot metadata bodies validated by schema: `metadata` (create) must be an object; keys match `^[a-zA-Z0-9-_:. ]{1,255}$` (no `/`, unlike volume metadata); values are strings of at most 255 characters; `meta` (update one key) has exactly one property. Over-long keys and values answer `400` (were `413`) | `api/schemas/snapshot_metadata.py:13-52`, `api/v3/snapshot_metadata.py:49,61,81` | **Yes** — both values (FR-014) |
| Gazpacho | Quota reservation refuses a change that would push usage of a resource above `2147483647`, even with an unlimited quota: `413`, "Quota usage would overflow for resources: […]" (bug 2137642) | `db/sqlalchemy/api.py:1712-1735`, `exception.py:660-663` | **Yes** — both values (FR-015) |
| Gazpacho | `os-volume-manage` renders through the v3 view | `api/contrib/volume_manage.py:155-158` | No — same body for a managed volume |

**Cinder, Gazpacho → Hibiscus.** One change: `cinder/policy.py` stops forcing
`enforce_new_defaults = False` and `enforce_scope = False`, so oslo.policy's defaults (`True`) apply
(release notes `enable-secure-rbac-by-default`, `remove-disabling-rbac-scope-enforcement`). The
policy files are identical text in both releases; the other 15 differing API files are import moves
and two behaviours outside Lightstack's surface (`DELETE /default-types/{project}` of a deleted
project; a keystone client built without a token under noauth). Cinder's rules carry no scope type a
project-scoped token fails, so scope enforcement changes nothing for Lightstack.

What the flip means, per Cinder rule (`cinder/policies/base.py`):

| Persona in this spec | Hibiscus (`actual`): new default | Gazpacho (`previous`): new **or** deprecated default |
|---|---|---|
| **reader** — 27 rules | `role:admin` or (`role:reader` and the resource's project) | the same, or `admin_or_owner`: any role on the resource's project — **owner** |
| **member** — 56 rules | `role:admin` or (`role:member` and the resource's project) | the same, or `admin_or_owner` — **owner**; for creates the deprecated rule is empty — **any** caller |
| **admin** — 78 rules | `admin_api` | the same: these rules have no deprecated default |

A few reader rules had an empty deprecated rule (volume types, type extra specs: any caller under
Gazpacho). Upstream's bootstrap makes `admin` imply `manager`, `manager` imply `member` and `member`
imply `reader`, and tokens carry the implied roles; so `role:reader` passes for a member, manager or
administrator. Lightstack has no implied roles (FR-007).

**The other services.** Nova, Neutron, Glance and Keystone leave `enforce_new_defaults` at
oslo.policy's default, `True`, in both releases: their new defaults apply under both values. Their
policy files differ between the releases only as follows:

| Service | Gazpacho → Hibiscus policy difference | Effect on what Lightstack implements |
|---|---|---|
| Compute | `nova/policies/base.py` drops two aliases no rule uses; enforcer creation takes a lock | none — 214 resolved rules byte-identical |
| Network | persona constants move to `neutron-lib`, values identical; 27 rules added for resources Lightstack does not serve; `create_port` and `delete_port` change | `POST /ports`, `DELETE /ports/{id}` — owned by #676 (see Assumptions) |
| Image | `cache_clean`, `cache_prune`, `list_cached_nodes`, `download_from_store` added (SPEC-038 serves them); metadef `operations` documentation fixed | none beyond SPEC-038 |
| Identity | `revoke_tokens_for_user` added (SPEC-037 serves it) | none |

Where each service's upstream applies the reader persona, it does so in **both** releases. The
per-route personas are recorded in *Reader enforcement across services* below.

### Per-endpoint result — Block Storage

Both route forms are listed: `[/{project_id}]` marks a path Lightstack registers with and without the
project segment; a path without it is registered in the flat form only (the missing project-scoped
twins are an existing gap, see Assumptions). Persona columns use the table above; "unchanged" means
the upstream source for path, method, parameters, bodies, status codes and policy text is identical
to the release before. 147 route entries: the 143 routes `RegisterRoutes` registered before this
feature, 12 of them removed (FR-012), and the 4 it adds (restore, the project-scoped volume `PUT`, the
two snapshot-metadata `PUT`s). After it `RegisterRoutes` (`internal/cinder/volumes.go:85`) registers
135, counted from the engine (`contracts/block-storage-policy.md`, *Counts*).

**Version discovery**

| Endpoint | Upstream rule | Gazpacho (`previous`) | Hibiscus (`actual`) |
|---|---|---|---|
| `GET /` | none | unchanged; `updated` corrected (FR-002) | unchanged; FR-002 |
| `GET /v3` | none | unchanged; FR-002 | unchanged; FR-002 |

**Volumes** (26 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `POST /v3[/{project_id}]/volumes` | `volume:create`, `volume:create_from_image`, `volume:multiattach` | unchanged — any / owner | **changed** — member |
| `GET /v3[/{project_id}]/volumes`, `…/volumes/detail` | `volume:get_all` | unchanged — owner | **changed** — reader |
| `GET /v3[/{project_id}]/volumes/{volume_id}` | `volume:get` | unchanged — owner | **changed** — reader |
| `PUT /v3[/{project_id}]/volumes/{volume_id}` | `volume:update` | unchanged — owner; project-scoped form **added** | **changed** — member; project-scoped form **added** |
| `PATCH /v3[/{project_id}]/volumes/{volume_id}` | none — no upstream route | **removed** (FR-012) | **removed** (FR-012) |
| `DELETE /v3[/{project_id}]/volumes/{volume_id}` | `volume:delete` | unchanged — owner | **changed** — member |
| `POST /v3[/{project_id}]/volumes/{volume_id}/action` | per action, below | per action | per action |
| `GET /v3[/{project_id}]/volumes/{volume_id}/metadata`, `…/metadata/{key}` | `volume:get_volume_metadata` | unchanged — owner | **changed** — reader |
| `POST /v3[/{project_id}]/volumes/{volume_id}/metadata` | `volume:create_volume_metadata` | unchanged — owner; merges (was replace) | **changed** — member; merges (was replace) |
| `PUT /v3[/{project_id}]/volumes/{volume_id}/metadata/{key}` | `volume:update_volume_metadata` | unchanged — owner | **changed** — member |
| `DELETE /v3[/{project_id}]/volumes/{volume_id}/metadata/{key}` | `volume:delete_volume_metadata` | unchanged — owner | **changed** — member |

**Volume actions** (`POST /v3[/{project_id}]/volumes/{volume_id}/action`, `VolumeAction`)

| Action | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `os-attach` | `volume_extension:volume_actions:attach` | unchanged — owner | **changed** — member |
| `os-detach` | `…:volume_actions:detach` | unchanged — owner | **changed** — member |
| `os-force_detach` | `…:volume_admin_actions:force_detach` | **admin** — Lightstack lets any owner run it today (FR-011) | **admin** (FR-011) |
| `os-extend` | `volume:extend`, `volume:extend_attached_volume`; quota overflow (FR-015) | owner; FR-015 | **changed** — member; FR-015 |
| `os-reimage` | `volume:reimage`, `volume:reimage_reserved` (no deprecated rule) | member — Lightstack lets any owner run it today | member |
| `os-retype` | `volume:retype` | unchanged — owner | **changed** — member |
| `os-reset_status` | `…:volume_admin_actions:reset_status` | unchanged — admin | unchanged — admin |
| `os-set_bootable` | `volume:update` | unchanged — owner | **changed** — member |
| `os-set_image_metadata` | `…:volume_image_metadata:set` | unchanged — owner | **changed** — member |
| `os-unset_image_metadata` | `…:volume_image_metadata:remove` | unchanged — owner | **changed** — member |
| `os-update_readonly_flag` | `volume:update_readonly_flag` | unchanged — owner | **changed** — member |
| `os-unmanage` | `volume_extension:volume_unmanage` | unchanged — admin | unchanged — admin |

**Snapshots** (28 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3[/{project_id}]/snapshots`, `…/snapshots/detail` | `volume:get_all_snapshots` | unchanged — owner | **changed** — reader |
| `POST /v3[/{project_id}]/snapshots` | `volume:create_snapshot`; quota overflow (FR-015) | owner; FR-015 | **changed** — member; FR-015 |
| `GET /v3[/{project_id}]/snapshots/{snapshot_id}` | `volume:get_snapshot` | unchanged — owner | **changed** — reader |
| `PUT /v3[/{project_id}]/snapshots/{snapshot_id}` | `volume:update_snapshot` | unchanged — owner | **changed** — member |
| `PATCH /v3[/{project_id}]/snapshots/{snapshot_id}` | none — no upstream route | **removed** (FR-012) | **removed** (FR-012) |
| `DELETE /v3[/{project_id}]/snapshots/{snapshot_id}` | `volume:delete_snapshot` | unchanged — owner | **changed** — member |
| `POST /v3[/{project_id}]/snapshots/{snapshot_id}/action` — `os-reset_status` | `…:snapshot_admin_actions:reset_status` | unchanged — admin | unchanged — admin |
| `GET /v3[/{project_id}]/snapshots/{snapshot_id}/metadata`, `…/metadata/{key}` | `volume:get_snapshot_metadata` | unchanged — owner | **changed** — reader |
| `POST /v3[/{project_id}]/snapshots/{snapshot_id}/metadata` | `volume:update_snapshot_metadata` | **changed** — body schema, merges (FR-014); owner | **changed** — FR-014; member |
| `PUT /v3[/{project_id}]/snapshots/{snapshot_id}/metadata` *(added)* | `volume:update_snapshot_metadata` | **added** — replace-all, FR-014; owner | **added** — FR-014; member |
| `PUT /v3[/{project_id}]/snapshots/{snapshot_id}/metadata/{key}` | `volume:update_snapshot_metadata` | **changed** — FR-014; owner | **changed** — FR-014; member |
| `DELETE /v3[/{project_id}]/snapshots/{snapshot_id}/metadata/{key}` | `volume:delete_snapshot_metadata` | **changed** — `200`, a missing key `404` before the rule; owner | **changed** — the same; member |

**Volume types** (26 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3[/{project_id}]/types`, `…/types/{volume_type_id}`, `…/types/default` | `volume_extension:type_get_all`, `type_get`; `access_types_extra_specs` (field) | unchanged — any; `extra_specs` field reader | **changed** — reader; field reader |
| `POST /v3[/{project_id}]/types` | `volume_extension:type_create` | unchanged — admin | unchanged — admin |
| `PUT`, `DELETE /v3[/{project_id}]/types/{volume_type_id}` | `type_update`, `type_delete` | unchanged — admin | unchanged — admin |
| `POST /v3[/{project_id}]/types/{volume_type_id}/action` — `addProjectAccess`, `removeProjectAccess` | `volume_type_access:addProjectAccess`, `:removeProjectAccess` | unchanged — admin | unchanged — admin |
| `GET /v3[/{project_id}]/types/{volume_type_id}/os-volume-type-access` | `volume_type_access:get_all_for_type` | **admin** — open to every caller today (FR-011) | **admin** (FR-011) |
| `GET /v3[/{project_id}]/types/{volume_type_id}/extra_specs`, `…/{key}` | `types_extra_specs:index`, `:show` | unchanged — any | **changed** — reader |
| `POST`, `PUT …/{key}`, `DELETE …/{key}` on `/v3[/{project_id}]/types/{volume_type_id}/extra_specs` | `types_extra_specs:create`, `:update`, `:delete` | unchanged — admin; create merges (was replace) | unchanged — admin; create merges (was replace) |

**Volume transfers** (11 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3/os-volume-transfer`, `GET /v3[/{project_id}]/os-volume-transfer/detail`, `GET /v3[/{project_id}]/os-volume-transfer/{transfer_id}` | `volume:get_all_transfers`, `volume:get_transfer` | unchanged — owner | **changed** — reader |
| `POST /v3[/{project_id}]/os-volume-transfer` | `volume:create_transfer` | unchanged — owner | **changed** — member |
| `POST /v3[/{project_id}]/os-volume-transfer/{transfer_id}/accept` | `volume:accept_transfer`; quota overflow (FR-015) | any; FR-015 | **changed** — member of the accepting project; FR-015 |
| `DELETE /v3[/{project_id}]/os-volume-transfer/{transfer_id}` | `volume:delete_transfer` | unchanged — owner | **changed** — member |

**Groups** (12 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3[/{project_id}]/groups`, `…/groups/detail`, `…/groups/{group_id}` | `group:get_all`, `group:get` | unchanged — owner | **changed** — reader |
| `POST /v3[/{project_id}]/groups` | `group:create` | unchanged — any | **changed** — member |
| `PUT`, `DELETE /v3[/{project_id}]/groups/{group_id}` | `group:update`, `group:delete` (upstream deletes through the `delete` group action; a `DELETE` reaches it) | unchanged — owner | **changed** — member |

**QoS specs** (5 routes, flat only)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3/qos-specs`, `GET /v3/qos-specs/{qos_specs_id}` | `qos_specs_manage:get_all`, `:get` | **admin** — open to every caller today (FR-011) | **admin** (FR-011) |
| `POST`, `PUT`, `DELETE` on `/v3/qos-specs[/{qos_specs_id}]` | `qos_specs_manage:create`, `:update`, `:delete` | unchanged — admin | unchanged — admin |

**Backups** (7 routes, flat only)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3/backups`, `/v3/backups/detail`, `/v3/backups/{backup_id}` | `backup:get_all`, `backup:get` | unchanged — owner | **changed** — reader |
| `POST /v3/backups` | `backup:create`; quota overflow (FR-015) | any; FR-015 | **changed** — member; FR-015 |
| `DELETE /v3/backups/{backup_id}` | `backup:delete` | unchanged — owner | **changed** — member |
| `POST /v3/backups/{backup_id}/action` | admin actions only upstream (`os-reset_status`, `os-force_delete`); `restore` is no action | **changed** — `{"restore": …}` refused as upstream (FR-013) | **changed** — FR-013 |
| `POST /v3/backups/{backup_id}/restore` *(added)* | `backup:restore`; quota overflow into a new volume (FR-015) | **added** (FR-013) — owner; FR-015 | **added** (FR-013) — member; FR-015 |

**Manage / unmanage** (6 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `POST /v3[/{project_id}]/os-volume-manage`, `GET /v3[/{project_id}]/manageable_volumes`, `POST /v3[/{project_id}]/os-snapshot-manage` | `volume_extension:volume_manage`, `:list_manageable`, `snapshot_extension:snapshot_manage`; quota overflow on the two manages (FR-015) | admin; FR-015 | admin; FR-015 |

**Quota sets** (16 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3[/{project_id}]/os-quota-sets/{project_id}`, `…/defaults` | `volume_extension:quotas:show` | unchanged — owner of the named project | **changed** — reader of the named project |
| `PUT`, `DELETE /v3[/{project_id}]/os-quota-sets/{project_id}` | `:update`, `:delete` | unchanged — admin | unchanged — admin |
| `GET`, `PUT`, `DELETE` on `/v3[/{project_id}]/quota-sets/{project_id}[/defaults]` (8 routes) | none — no upstream path | **removed** (FR-012) | **removed** (FR-012) |

**Limits, services, extensions, availability zones** (8 routes)

| Endpoint | Upstream rule | Gazpacho | Hibiscus |
|---|---|---|---|
| `GET /v3[/{project_id}]/limits` | none on the route; `limits_extension:used_limits` (non-fatal) adds the `total*Used` fields | unchanged — any; usage fields for owner | unchanged — any; usage fields **changed** — reader |
| `GET /v3[/{project_id}]/os-services` | `volume_extension:services:index` | **admin** — open to every caller today (FR-011) | **admin** (FR-011) |
| `GET /v3[/{project_id}]/extensions` | none | unchanged — any | unchanged — any |
| `GET /v3[/{project_id}]/os-availability-zone` | none | unchanged — any | unchanged — any |

## Reader enforcement across services

Per route, the persona upstream's default policy requires; identical under both values unless
marked. "reader", "member", "manager", "admin" as defined above, always including the administrator;
"owner" here means the resource's project (or, where named, the network's, security group's or parent
resource's project); "self" means the owning user, any role. Every row is brought to upstream,
the manager and admin rows included (FR-017).

**Compute** — 77 routes (`internal/nova/handlers.go:390`), 33 server actions; 214 rules, identical in
both releases.

| Lightstack routes / actions | Persona |
|---|---|
| server list, detail, show; metadata, tags, volume attachments, interfaces, instance actions (reads); server groups (reads); `os-quota-sets/{id}` and `/detail`; `os-simple-tenant-usage/{id}`; flavor extra specs (reads) | reader |
| server create, update, delete; metadata, tags, volume attachment and interface writes; every server action except those below, `os-getConsoleOutput` and the console actions included; `remote-consoles`; server group create/delete | member |
| actions `migrate`, `os-migrateLive`; `GET`/`DELETE /servers/{id}/migrations[/{m}]` list and delete, `force_complete`; `GET /os-migrations` for the caller's own project | manager |
| `os-server-diagnostics`, `os-availability-zone/detail`, actions `evacuate`, `os-resetState`, `shelveOffload`; `GET /servers/{id}/migrations/{m}`; flavors manage/extra-spec writes/access; aggregates; hypervisors; `os-services`; console auth tokens; quota update/delete; tenant-usage list | admin |
| flavors list/show, `os-availability-zone`, `limits`, quota defaults, images proxy | any authenticated caller |
| key pairs | self |

**Network** — 104 user routes (`internal/neutron/network.go:156`).

| Lightstack routes | Persona |
|---|---|
| reads of networks, subnets, ports (+ network owner), security groups, rules (security-group owner), routers, floating IPs, port forwardings (parent owner), QoS policies and rules, RBAC policies, trunks, address scopes, subnet pools, metering, auto-allocated topology; shared and external resources also to any caller | reader |
| writes of networks, subnets (network owner), ports, security groups, rules (security-group owner), routers and interfaces, floating IPs, port forwardings (parent owner), RBAC policies, trunks, address scopes, subnet pools; `DELETE /auto-allocated-topology` | member |
| QoS policy and bandwidth-rule writes; metering writes; quotas of another project | manager |
| agents, router l3-agents, network dhcp-agents; IP availability (admin or service); attribute rules already admin-only (`shared`, `router:external`, `provider:*`, `binding:host_id`, …) | admin |
| availability zones, service providers (any reader, no project match); version documents, extensions | any |

**Image** — 51 / 48 routes (`actual` / `previous`) + 2 version routes.

| Lightstack routes | Persona |
|---|---|
| image list and show; member list and show; metadef namespace list/show, resource types | reader |
| image create, update, delete, upload, stage, import, tags, deactivate/reactivate, member add/delete; **download**; `PUT …/members/{member_id}` (member of the consumer project — the owner cannot accept or reject) | member |
| tasks; metadef namespace writes; cache API; publicizing an image | admin |
| `GET /v2/info/stores/detail` | admin or service |
| schemas, `info/import`, `info/stores`, version documents | any |

**Identity** — 66 / 65 routes (`actual` / `previous`) + `GET /`. For a project-scoped token every rule
is admin-only, self, or "any role on the target", except:

| Lightstack routes | Persona |
|---|---|
| create and delete one's own EC2 credential (`POST`, `DELETE /v3/users/{user_id}/credentials/OS-EC2[/{access}]`) | member and owner of the credential |
| `GET /v3/roles/{role_id}` for the `manager`, `member` and `reader` roles | manager (administrator for any other role) |
| `GET /v3/projects/{project_id}` | any role on that project (administrator-only today) |
| `GET /v3/domains/{domain_id}` | any role on a project of that domain (administrator-only today) |
| `GET`, `DELETE /v3/auth/tokens` | an authenticated caller: administrator, service, or the subject token's own user (no caller token is required today) |
| `PATCH /v3/users/{user_id}` | administrator (a user may edit their own record today) |
| `POST /v3/users/{user_id}/application_credentials` | the user themself only — an administrator acting for another user is refused |

## Known findings

Confirmed against the source:

- **A create whose own undo fails stays `creating` while the process lives.** A volume or snapshot
  create reserves its row in `creating`; when the backing or the finalise fails, the request deletes
  its row (`internal/cinder/volumes.go`, `abandonVolume`, `abandonSnapshot`). That delete can fail
  too — a database outage, a SQLite write lock held past the 5 s busy timeout — and then the row stays
  `creating`, reserved by this live process. The reservation sweep skips this process's own rows by
  design (`internal/cinder/sweep.go`, `reserved_owner <> $self`), so only a restart or an
  administrator's `os-reset_status` repairs it. Meanwhile the user cannot delete it (`400` for
  `creating`) and it counts against `volumes`/`snapshots` and `gigabytes`. Upstream has the same window
  (a failed revert stays `creating` until the volume service restarts, `CleanableManager.init_host`);
  it is still a defect here, and constitution Article II's reservation exception (limit 4, refined
  2026-12-21) already requires the correction (FR-015a). Only volume and snapshot creates hold a
  transitional status: extend, retype, reimage, attach, backup create and restore write their final
  state in one statement.
- **Network member actions are not policed upstream.** Neutron registers `add_router_interface`,
  `remove_router_interface`, `add_subports` and `remove_subports` as member rules, but its served
  (pecan) stack returns before evaluating policy for member actions
  (`pecan_wsgi/hooks/policy_enforcement.py:89-90`) and the controller calls the plugin directly
  (`pecan_wsgi/controllers/resource.py:217-231`). A reader of the project may run them upstream.
  Lightstack enforces the registered rule (FR-017b, register entry 9).

- **Backup restore.** Upstream restores with `POST /v3[/{project_id}]/backups/{backup_id}/restore`
  (`backup:restore`). Its `…/action` serves only `os-reset_status` and `os-force_delete`; any other key
  answers `400` "There is no such action: restore. Verify the request body and Content-Type header and
  try again." (`cinder/api/openstack/wsgi.py:863`). Lightstack restores through `…/action` and has no
  `…/restore` route (FR-013).
- **`PATCH` on volumes and snapshots.** Upstream maps volumes and snapshots with `resource()`, which
  creates `GET`/`POST`/`PUT`/`DELETE` only; a `PATCH` matches no route and answers `404`. Lightstack
  registers `PATCH` on both, flat and project-scoped (FR-012).
- **`quota-sets`.** Upstream's only quota path is `os-quota-sets` (`contrib/quotas.py:169`). Lightstack
  also serves `quota-sets`, 8 routes (FR-012).
- **Admin-only endpoints open to non-administrators**, in both releases: `os-force_detach`,
  `GET /qos-specs[/{id}]`, `GET /os-services`, `GET /types/{id}/os-volume-type-access` (FR-011).

## Clarifications

### Session 2026-12-18

- Q: Where does the role chain `admin` → `manager` → `member` → `reader` live? → A: In the tokens, as
  upstream Keystone: every token and token validation lists the roles the assigned ones imply,
  `manager` is seeded beside the other three, and every service's checks see the expanded list
  (FR-007, FR-007a).
- Q: In Compute, Network, Image and Identity, reader vs. member only, or every persona row? → A: Every
  row, as upstream: reader, member, manager and administrator. The admin-only gaps found are closed and
  manager-only operations are gated on manager (FR-017).
- Q: Do FR-017's rows include upstream's field-level and sub-rules (a rule tied to a request field)?
  → A: Yes — every field-level and sub-rule upstream applies to a field Lightstack accepts, under both
  values (FR-017a).
- Q: What does a refusal say? → A: Upstream's exact message per service, naming upstream's rule;
  Lightstack's own refusal texts are replaced (FR-005).
- Q: How completely are the personas verified? → A: Every registered route and action key is tested
  in-process against its persona table (reader, member, manager, administrator; both values), a route
  without an entry fails the build; contract tests cover one read and one write per resource family
  and persona (FR-019, FR-019a).

### Session 2026-12-21

- Q: Upstream Neutron defines router-interface and trunk-subport actions as member rules, but its
  served stack never evaluates them. Enforce the defined rule, or follow the served behaviour? → A:
  Enforce the defined rule, a recorded divergence under Article I's security ground (constitution
  v2.2.0, register entry 9; FR-017b).
- Q: `/v3/s3tokens` and `/v3/ec2tokens` are public and self-validating since SPEC-014; upstream
  (both releases) checks `identity:s3tokens_validate` / `identity:ec2tokens_validate` =
  `rule:service_or_admin`. Keep them public? → A: No, enforce upstream's rule: the caller needs a
  token holding `admin` or `service`. Lightstack's RGW wiring already authenticates RGW as the admin
  user before calling them (`deployments/rgw-keystone-entrypoint.sh`, `deployments/rook/setup-rook-rgw.sh`).
- Q: A non-administrator's `all_tenants` on a server list: upstream's `403`, reversing SPEC-023's
  silent ignore? → A: Yes, `403` as upstream (FR-006, FR-017a); `CLAUDE.md` changes with it.
- Q: Identity's rows that change behaviour existing users see — user update administrator-only, token
  validation and revocation requiring a caller token, project and domain show opened to members — as
  upstream? → A: Yes, all three (FR-017).
- Q: A volume or snapshot create whose own undo fails stays `creating` until the process restarts —
  in scope? → A: Yes; the same process's sweep completes the undo once no request holds the
  reservation (FR-015a).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A reader can look but not touch, in Block Storage under `actual` (Priority: P1)

A project's auditor holds only `reader`. Under `actual` (Hibiscus) they list and show the project's
volumes, snapshots, backups, transfers, groups, types and limits, and every create, update, delete and
action is refused with `403`.

**Why this priority**: It is the one Block Storage release difference, and today a reader can destroy
data.

**Independent Test**: With `api_version: actual`, create a reader-only user on a project holding a
volume; run every read and every write and action of the per-endpoint table as that user.

**Acceptance Scenarios**:

1. **Given** `actual` and a reader-only user, **When** they list, show or read the metadata of the
   project's volumes, **Then** each answers as for a member.
2. **Given** the same user, **When** they create, update, delete or run any volume action, **Then**
   each answers `403` and nothing changes.
3. **Given** a member-only user, **When** they do the same, **Then** reads and member writes succeed,
   admin-only actions answer `403`.
4. **Given** an administrator, **When** they act on another project's volume by id, **Then** the
   administrative override applies as today.

---

### User Story 2 - Under `previous`, Block Storage keeps Gazpacho's old defaults (Priority: P1)

With `previous`, the same reader-only user may create, update and delete, as Gazpacho allows; only
the admin-only actions stay closed.

**Why this priority**: Gazpacho is a supported release; enforcing Hibiscus's defaults there would
break clients that rely on it.

**Independent Test**: Repeat User Story 1's requests with `api_version: previous`.

**Acceptance Scenarios**:

1. **Given** `previous` and a reader-only user, **When** they create, update and delete a volume,
   **Then** each succeeds.
2. **Given** the same user, **When** they run an admin-only action (`os-reset_status`,
   `os-force_detach`, `os-unmanage`, type or QoS management, quota update), **Then** `403`.

---

### User Story 3 - A reader is read-only in every other service, under both values (Priority: P1)

The same auditor reads servers, networks, images and their own identity in Compute, Network, Image
and Identity, and every write there answers `403` — under both values, because those services'
upstream has applied the new defaults since before Gazpacho.

**Why this priority**: Enforcing reader in Block Storage alone leaves the services inconsistent; the
same role would be read-only in one service and all-powerful in the next.

**Independent Test**: For each service and each value, run one read and one write per resource family
as a reader-only user.

**Acceptance Scenarios**:

1. **Given** either value and a reader-only user, **When** they list or show servers, networks, ports,
   security groups, routers, floating IPs and images, **Then** each answers as for a member.
2. **Given** the same user, **When** they create, update or delete any of them, run a server action or
   download an image, **Then** `403`.
3. **Given** the same user, **When** they create or delete their own EC2 credential, **Then** `403`;
   listing and showing their own credentials still succeeds.
4. **Given** a member-only user, **When** they do the same, **Then** reads and writes succeed as today.

---

### User Story 4 - Higher roles include lower ones (Priority: P1)

A user holding only `member`, only `manager` or only `admin` can do everything a reader can; a manager
or administrator everything a member can.

**Why this priority**: Without it, enforcing `reader` would lock every member out of reading.

**Independent Test**: For one read and one write per service, compare reader-only, member-only,
manager-only and admin-only users.

**Acceptance Scenarios**:

1. **Given** a member-only user, **When** they read any resource of their project, **Then** it
   succeeds.
2. **Given** a manager-only user, **When** they create a volume, **Then** it succeeds.
3. **Given** a user holding only a role outside the chain (an operator-defined role), **When** they
   read under `actual` in Block Storage or under either value elsewhere, **Then** `403`, as upstream.
4. **Given** a member-only user, **When** they issue or validate a token, **Then** its roles list
   `member` and `reader`; an administrator's lists `admin`, `manager`, `member` and `reader`, as
   upstream Keystone's do.

---

### User Story 4a - Manager and administrator operations are theirs alone, in every service (Priority: P2)

A project manager live-migrates a server and writes QoS policies; a member cannot. Endpoints upstream
keeps for administrators — server diagnostics, availability-zone detail, `shelveOffload`, a single
server migration, network agents, IP availability, image metadef writes and tasks — refuse everyone
else.

**Why this priority**: Same shared check, same evidence; leaving these rows open would leave members
and readers with powers upstream never grants them.

**Independent Test**: For each manager row and each admin row named here, run the operation as a
member-only, a manager-only and an admin-only user, under both values.

**Acceptance Scenarios**:

1. **Given** a member-only user, **When** they migrate a server, create a QoS policy or a metering
   label, **Then** `403`; **Given** a manager-only user, **Then** each succeeds.
2. **Given** a manager-only user, **When** they list `GET /os-migrations?project_id=<own project>`,
   **Then** it succeeds; for another project, **Then** `403`.
3. **Given** a member- or manager-only user, **When** they request server diagnostics,
   `os-availability-zone/detail`, `shelveOffload`, `GET /servers/{id}/migrations/{m}`, network agents,
   IP availability, a metadef namespace write or the tasks API, **Then** `403`; an administrator
   succeeds.

---

### User Story 5 - Block Storage functions live at upstream's paths (Priority: P2)

A client restores a backup with `POST /v3/backups/{id}/restore`; `PATCH` on volumes and snapshots and
the `quota-sets` spelling answer as upstream, which never served them.

**Why this priority**: Clients written against upstream reach the function; clients depending on
Lightstack-only paths are told so the same way upstream would.

**Independent Test**: Restore a backup through the new path; send the removed forms.

**Acceptance Scenarios**:

1. **Given** an available backup, **When** a member posts `{"restore": {"volume_id": …}}` to
   `…/backups/{id}/restore`, **Then** it restores and answers as upstream (`202`, `{"restore": …}`).
2. **Given** the same body on `…/backups/{id}/action`, **Then** `400` "There is no such action:
   restore. …".
3. **Given** `PATCH /v3/volumes/{id}` or a `quota-sets` path, **Then** `404`, as upstream.

---

### User Story 6 - Snapshot metadata and quota totals are checked as Gazpacho checks them (Priority: P2)

Snapshot metadata bodies are validated by upstream's schema; a change that would push a quota usage
past the database maximum is refused, in both values.

**Why this priority**: Both are Gazpacho changes; today an over-long key answers `500`, and a missing
`metadata` member deletes every key. The third scenario repairs a create left `creating` (FR-015a).

**Independent Test**: Send the invalid bodies of FR-014 and a volume create of FR-015.

**Acceptance Scenarios**:

1. **Given** a snapshot, **When** a member posts metadata with key `a/b`, a value of 256 characters,
   a non-string value, or no `metadata` member, **Then** `400` with upstream's message, and the stored
   metadata is unchanged.
2. **Given** an unlimited `gigabytes` quota and usage near `2147483647`, **When** a volume would push
   it past, **Then** `413` "Quota usage would overflow for resources: ['gigabytes']. …".
3. **Given** a volume create whose backing fails and whose own row removal then fails (the database
   write lock held past its wait), **When** the next reservation sweep of the same, still running
   process runs after the request has returned, **Then** the row and its backing are gone and the
   project's quota usage no longer counts them; a create still in progress is never touched. The same
   for a snapshot.

---

### User Story 7 - The evidence is on record (Priority: P3)

A maintainer can see, per endpoint and per release, what changed and why, and which persona each
service's routes require.

**Independent Test**: Read the per-endpoint tables and the compatibility report.

**Acceptance Scenarios**:

1. **Given** this spec, **When** a reviewer looks up any of the 147 Block Storage route entries,
   **Then** its result for both releases is recorded.
2. **Given** the compatibility report, **When** a reader looks up Block Storage, **Then** it states the
   range, the policy defaults per release and the removed and added paths.

### Edge Cases

- A reader's write to a resource that does not exist: upstream Cinder looks the resource up before
  authorizing, so `404`; a create has nothing to look up, so `403`. Each service keeps upstream's
  order for its endpoints.
- A reader of project A naming project B's resource by id: not found, as today; the persona does not
  widen visibility.
- A token carrying `reader` and `admin`: the administrator persona applies.
- Shared and external networks: any caller may read them, readers included (Network's `+shared`
  clauses); creating a port on a shared network follows the release's `create_port` rule (#676).
- A Glance reader of a public image: may show it, may not download it (download requires member).
- Under `previous`, a Cinder create by a user holding only an operator-defined role: allowed, as
  Gazpacho's deprecated rule is empty; under `actual`: `403`.
- An action body with several keys or an unknown key on any Block Storage `…/action` route: `400`
  "Malformed request body" or "There is no such action: <key>. …"; a keyless one-element body `404`;
  an empty body "There is no such action: None. …" — before the lookup and the policy, as upstream
  (FR-013a); the backup `restore` key is one such unknown key (FR-013).
- Error bodies: each service's own envelope and upstream's message (FR-005).
- A create's own undo fails while another request of the same process creates a different volume:
  the sweep removes only the row no request holds; the live create finalises normally (FR-015a).
- An administrator resets a leftover `creating` row before the sweep runs: the sweep's
  compare-and-set misses, the row and its backing stay theirs (FR-015a).
- A role assignment removed while the user holds tokens: the next request with any of them carries
  the remaining roles; with none left on the token's project, the token is refused (FR-007).
- An administrator acting on another project's volume: the lookup reaches it, as upstream's
  `project_only` filters non-administrators only; a snapshot, backup or restored new volume the
  administrator creates from it belongs to the administrator's project (FR-006).
- A caller holding the `service` role in Network: reaches another project's resources where the rule
  grants `service`, and may name `project_id` on a create; auto-allocated topology of another project
  stays the administrator's (FR-006).
- A malformed Compute action body or list filter from a caller who may not act: `400`, the schema
  before the policy and the lookup, as upstream's `@validation.schema`/`query_schema`.

## Requirements *(mandatory)*

### Functional Requirements

**Version table**

- **FR-001**: The Block Storage entry of the version table MUST hold `3.0` – `3.71` once, shared by
  both values; `GET /` and `GET /v3` MUST read it and advertise `3.71` as the maximum and `3.0` as the
  minimum under both values.
- **FR-002**: The entry's `updated` MUST be upstream's `2023-08-31T00:00:00Z` (both releases).

**Shared persona check**

- **FR-003**: The personas — reader, member, manager, administrator, service — MUST be decided in one
  shared place beside the existing role helpers, and every service MUST use it; no service may carry
  its own copy, and existing per-service admin checks MUST move onto it.
- **FR-004**: The shared check MUST express each persona as upstream's default check strings do:
  the role (FR-007) **and** the target resource's project being the caller's, **or** the
  administrator role; and the service persona as the `service` role or administrator. Where a rule
  binds the role to another project than the resource's own (network owner, security-group owner,
  parent resource, image consumer), the check MUST take that project.
- **FR-005**: A refusal MUST take upstream's shape for its service and be logged with caller,
  project, operation and the persona that was required:
  - Block Storage, Compute, Identity: `403`; a by-id request answers `404` first when the resource is
    not visible to the caller. Block Storage answers a refused `volume:get` — on every volume route
    and volume action — with `404` "Volume <id> could not be found.", as upstream hides volumes;
    rules upstream checks before its lookup (`contracts/block-storage-policy.md`) answer `403` even
    for an id that does not exist.
  - Network: a refused show answers `404` with upstream's bare body
    `{"type": "HTTPNotFound", "message": "The resource could not be found.", "detail": ""}` (not the
    `NeutronError` wrapper); a refused update or delete `403` when the caller may show the resource,
    else `404`; a list is filtered to what the caller may read, never refused (agents and IP
    availability list `[]` for others); a refused create `403`.
  - Image: a refused show `404`; a refused write `403` when the caller may show the image, else
    `404`; a refused image list `403`; a refused metadef namespace or resource-type list a bare `404`,
    as upstream's `MetadefAPIPolicy` (the caller fails `get_metadef_namespace` too).
  The `403` message MUST be upstream's for that service, naming upstream's rule (the persona table
  holds each rule name):
  - Block Storage, Compute: "Policy doesn't allow <rule> to be performed." (e.g. `volume:create`,
    `os_compute_api:servers:create`)
  - Network: "<check> is disallowed by policy", where `<check>` is upstream's composed rule:
    `rule:<action>`, and for each policy-controlled attribute set in the request, in upstream's
    attribute order, one more left-nested `and` (e.g. `rule:create_network`,
    `(rule:create_network and rule:create_network:shared)`,
    `((rule:create_network and rule:create_network:shared) and rule:create_network:router:external)`);
    `contracts/network-policy.md` lists the order and the sub-attribute forms
  - Image: "You are not authorized to complete <rule> action." (e.g. `add_image`)
  - Identity: "You are not authorized to perform the requested action: <rule>." (e.g.
    `identity:ec2_create_credential`)
  Every existing Lightstack-only refusal text (e.g. "Policy doesn't allow cinder:CreateVolumeType to
  be performed. Admin role required.") MUST be replaced by its upstream form.
- **FR-006**: The administrative overrides recorded in `CLAUDE.md` (SPEC-023, SPEC-033, SPEC-035) MUST
  stay as they are: an administrator passes every persona, and listings and lookups by id widen as
  they do today. One non-administrator behaviour changes: `all_tenants` is refused, not ignored
  (FR-017a), and `CLAUDE.md` says so. In Network a caller holding the `service` role widens as an
  administrator does (upstream's `model_query_scope_is_project`), so the rules granting `service`
  reach every project's resource; checks upstream makes on `is_admin` alone stay the administrator's.
- **FR-007**: A role MUST include the roles upstream's bootstrap makes it imply: `admin` → `manager` →
  `member` → `reader`. The chain MUST be realised in the tokens, as upstream Keystone does: a token's
  roles — in the issue and validation responses and in the claims every service reads — MUST be the
  assigned roles plus every role they imply, each listed once; the persona check then tests a single
  role. The assigned roles MUST be read at every validation, not taken from the signed token, as
  upstream's token model computes them: a removed assignment stops authorizing at once, and a
  project-scoped token whose user holds no role on its project any more is refused (`401`; `404` on
  `GET /v3/auth/tokens`, whose subject token does not validate).
- **FR-007a**: The `manager` role MUST be seeded beside `admin`, `member` and `reader`, so the chain is
  complete on every database. The chain is fixed (upstream's bootstrap chain); Lightstack serves no
  implied-role API (Out of Scope). Role assignments, their listings and `GET /v3/role_assignments`
  keep showing assigned roles only, as upstream's do without `effective`.

**Block Storage per release**

- **FR-008**: With `actual`, every Block Storage endpoint and action MUST require the persona its
  Hibiscus column records: reader for reads, member for writes and member actions, administrator for
  admin-only ones.
- **FR-009**: With `previous`, every Block Storage endpoint and action MUST require what its Gazpacho
  column records: upstream's new default **or** its deprecated default — any role on the resource's
  project for reads and writes ("owner"), any caller where the deprecated rule is empty, administrator
  for admin-only ones.
- **FR-010**: The persona each endpoint requires per value MUST be held in one place per service
  (a table keyed by operation), not decided by `api_version` conditionals in handlers.
- **FR-011**: `os-force_detach`, `GET /v3/qos-specs`, `GET /v3/qos-specs/{id}`, `GET /v3[/{project_id}]/os-services`
  and `GET /v3[/{project_id}]/types/{id}/os-volume-type-access` MUST be administrator-only under both
  values, as in both releases' policy.
- **FR-012**: `PATCH /v3[/{project_id}]/volumes/{id}`, `PATCH /v3[/{project_id}]/snapshots/{id}` and
  the 8 `quota-sets` routes MUST be removed under both values and answer as an unrouted path upstream
  (`404`). `docs/UPGRADING.md` MUST name them and their replacements (`PUT`, `os-quota-sets`).
- **FR-013**: `POST /v3/backups/{id}/restore` MUST restore a backup with upstream's body and answer
  (policy `backup:restore`: owner under `previous`, member under `actual`); `POST
  /v3/backups/{id}/action` MUST refuse the `restore` key as upstream refuses an unknown action
  (`400`, "There is no such action: restore. Verify the request body and Content-Type header and try
  again."). `docs/UPGRADING.md` MUST name the move.
- **FR-013a**: Under both values, every Block Storage `…/action` route (volumes, snapshots, types,
  backups) MUST answer as upstream's dispatcher does, before the lookup and the policy: a body that is
  not JSON or whose length is not 1 `400` "Malformed request body"; a one-element array or string, a
  number, boolean or null `404` "The resource could not be found."; an empty body or one without
  Content-Type, and an unknown key, `400` "There is no such action: <key>. Verify the request body and
  Content-Type header and try again." (key `None` for the former) (`api/openstack/wsgi.py:565-581,
  724-731, 860-868`). Lightstack's "unknown action" text goes. Under both values, every Compute,
  Block Storage and Identity request whose body exceeds 114688 bytes MUST answer `413`, as oslo's
  `sizelimit` filter in upstream's pipelines: a `Content-Length` over the limit before authentication
  ("Request is too large. Larger than max_request_body_size (%s)."), a body without one when it is
  read, after authentication ("… Larger than 114688.").
- **FR-014**: Snapshot metadata create (`POST …/metadata`) and key update (`PUT …/metadata/{key}`)
  MUST validate the body as Gazpacho's schema does, under both values: `metadata` required and an
  object; keys `^[a-zA-Z0-9-_:. ]{1,255}$`; values strings of at most 255 characters; `meta` with
  exactly one property. Each refusal MUST answer `400` with upstream's message — "Invalid input for
  field/attribute <field>. Value: <value>. <jsonschema message>", or the bare jsonschema message for a
  missing member ("'metadata' is a required property") — with jsonschema 4.26.0's wording (e.g. a bad
  key: "'a/b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'"), and MUST change
  nothing. Where Python would quote a value (`{'a/b': 'x'}`), Lightstack writes it in JSON on one
  line with Python's separators (`{"a/b": "x"}`), as SPEC-037 FR-010; a key name is quoted as
  Python's repr, as jsonschema writes it (`'a/b'`); the status, the error object and the rest of the
  text are upstream's. Create merges into the stored metadata, as upstream; replace-all (`PUT …/metadata`)
  is served with the create's schema; a top-level `"type"` key is an ordinary extra key, where
  upstream's schema answers `500`.
- **FR-015**: Every operation that reserves Block Storage quota (volume create, `os-extend`, snapshot
  create, backup create, transfer accept, manage volume, manage snapshot, restore into a new volume)
  MUST refuse a change that would push a resource's usage above `2147483647`, whatever the limit and
  before it, with `413` "Quota usage would overflow for resources: [<resources>]. The requested
  operation would exceed the maximum allowed value (2147483647) for quota tracking.", the resources
  sorted, under both values. `os-retype` reserves no `gigabytes` upstream (only per-type quotas, which
  Lightstack does not track) and is not one. The check compares without adding, so no amount wraps.
  A volume create's `size` and `os-extend`'s `new_size` above `2147483647`, as an integer or a string
  of digits, MUST answer upstream's schema `400` before any quota is read: "Invalid input for
  field/attribute <field>. Value: <value>. <value> is greater than the maximum of 2147483647"
  (`parameter_types.volume_size`).

- **FR-015a**: Under both values, a volume or snapshot create whose own removal of its reservation
  failed MUST be completed by the next reservation sweep of the same, still running process, at most
  one sweep interval (60 s) after the request returned: the row is deleted, compare-and-set on
  `status = 'creating'` and the reservation still being this process's, and its backing removed, as
  the request's undo intended. A row the compare-and-set misses (an administrator reset it meanwhile)
  keeps its backing, as the request's own undo does. The sweep MUST NOT touch a reservation a request
  of the process still holds: a request holds its volume or snapshot from before the reserving
  transaction until it returns, whether its undo succeeded or not. Every create path is covered —
  volume create, the compute service's boot from a new volume, snapshot create. The stopped-owner
  sweep (`error`) is unchanged. No API changes: the client already got its create's failure.

**Other services**

- **FR-016**: Under both values, Compute, Network, Image and Identity MUST require the reader persona
  for every route their tables mark reader, and refuse a reader-only caller every route marked member
  or higher.
- **FR-017**: Under both values, those four services MUST also bring every **manager** and
  **administrator** row of their tables to upstream:
  - Compute: actions `migrate`, `os-migrateLive`; the server-migration list, delete and
    `force_complete`; and `GET /os-migrations` for the caller's own project (`?project_id` equal to the
    token's) require manager — `GET /os-migrations` otherwise stays administrator-only. Server
    diagnostics, `os-availability-zone/detail`, `shelveOffload` and `GET /servers/{id}/migrations/{m}`
    require administrator.
  - Network: QoS policy and bandwidth-limit rule writes and metering label and rule writes require
    manager; metering reads list the caller's own labels only. Quotas follow upstream's target (the
    caller's own project): the own project needs no role, another project's show and defaults need
    manager, its details administrator (`403` "AdminRequired"). Agents and IP availability are
    administrator-only (administrator or service for IP availability): others list `[]` and get `404`
    on a show; a router's l3 agents and a network's dhcp agents answer `403`.
  - Image: metadef namespace writes and the tasks API require administrator.
  - Identity: the rows of its table above — EC2 credential create and delete (member, after the
    credential lookup, against the credential's owner), role show for a manager, project and domain
    show opened to their members, token validation and revocation requiring an authenticated caller,
    user update administrator-only, application-credential create for oneself only; target lookups
    before the policy where upstream looks first (group, domain, role, grant routes: `404` before
    `403`).
  - Image: an image visible to the caller but not theirs answers `403` on a refused write (PATCH,
    stage, import, delete), and an administrator reaches any project's image there, as upstream; a
    shared or community image counts as visible (`get_image`); metadef namespaces list and show only
    what the caller may read.
  A `host` named in a migration body stays administrator-only, as upstream (`…:host`).
- **FR-017a**: Field-level and sub-rules MUST follow upstream's defaults, under both values, for every
  field Lightstack accepts, through the shared check — among them: Network port `mac_address`
  (create: member of the network's project; update: manager of it), `fixed_ips` with an address
  (also on another project's shared network),
  `allowed_address_pairs` and a `network:` device owner (member of the network's project),
  `binding:host_id` (administrator or service, also hidden from others' reads), network `shared`,
  `router:external`, router `distributed`/`ha` (also hidden from others' reads) and gateway
  `enable_snat`/`external_fixed_ips` (administrator), subnet-pool `shared`/`is_default` and
  address-scope `shared` (administrator), an RBAC policy's wildcard target or `access_as_external`
  (administrator), a floating IP's address (administrator or manager); Compute
  server create with a zero-disk flavor or an external network (administrator; each refused with its
  own upstream message), `all_tenants` on a server list or detail from a non-administrator — refused
  `403` naming `os_compute_api:servers:{index,detail}:get_all_tenants`, which replaces SPEC-023's
  silent ignore — and a migration body naming `host` (`…:migrate:host`, `…:migrate_live:host` checked
  instead of the base rule); Image `visibility`
  `public` (administrator) and `community` (member). The rules Lightstack enforces today (floating-IP
  address, router gateway, device owner) move onto the shared check. The plan records the full list
  against each service's upstream policy file.
- **FR-017b** *(recorded divergence, constitution register entry 9)*: Under both values, Network's
  member actions `PUT /v2.0/routers/{id}/add_router_interface`, `…/remove_router_interface`,
  `PUT /v2.0/trunks/{id}/add_subports` and `…/remove_subports` MUST require the member persona on the
  router's or trunk's project, as upstream's registered rules (`add_router_interface`,
  `remove_router_interface`, `add_subports`, `remove_subports`) define. A caller who cannot see the
  resource gets `404` as today; one who can but fails the rule gets `403` with Network's envelope and
  "rule:<rule> is disallowed by policy". Upstream's served stack never evaluates these rules, so there
  a reader of the project may change routing and trunk membership; matching that would leave open the
  attack upstream's own rule exists to stop. These four actions are the whole of the divergence.
- **FR-018**: Network's per-release port rules (`create_port`, `delete_port` in Hibiscus) MUST be
  expressible through the shared check; implementing them belongs to #676.

**Verification and documentation**

- **FR-019**: Contract tests (gophercloud) MUST cover, for both values and every service, per
  resource family one read and one write as a reader-only user (read succeeds, write refused with
  upstream's message), a member-only user (both succeed), a manager-only user on the family's manager
  operations (succeed) and an administrator's override; the expanded role list of a token; and Block
  Storage's FR-011–FR-015 paths (FR-013a included).
- **FR-019a**: An in-process test per service MUST exercise every registered route and action key
  against its persona table, for a reader-only, member-only, manager-only and administrator caller,
  under both values, and assert allowed or refused as the table says; a registered route or action key
  without a table entry MUST fail the test, and so MUST a table entry without a route.
- **FR-020**: Unit tests, the contract suite and `test/quick_test.sh` MUST be green for both values,
  unit tests and the contract suite on both database backends; Horizon MUST be checked under both
  values (constitution *Before Merge*).
- **FR-021**: `docs/compatibility/OPENSTACK_COMPATIBILITY_REPORT.md` MUST record Block Storage per
  release (range, policy defaults, removed and added paths) and the reader enforcement per service;
  `docs/UPGRADING.md` MUST state that `reader` is now enforced, that tokens list implied roles, that
  manager-only and administrator-only operations (FR-011, FR-017) are closed to members, and that
  users holding only operator-defined roles lose access as upstream.

### Key Entities

- **Persona**: reader, member, manager, administrator, service — a role bound to a project the rule
  names, or the administrator role.
- **Role chain**: `admin` → `manager` → `member` → `reader`, fixed; a token lists its assigned roles
  and every role they imply.
- **Operation policy**: per service, the persona each endpoint and action requires, per value where
  the release differs (Block Storage only).
- **Version table entry (Block Storage)**: `3.0`–`3.71`, `updated` `2023-08-31T00:00:00Z`, shared by
  `actual` and `previous`.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: All 147 Block Storage route entries (the 143 routes registered before this feature and
  the 4 it adds; 135 registered after it) and their 16 action keys (15 served, and backups' refused
  `restore`) have a recorded result for both releases, and every result is matched by the running
  service (FR-019a's per-route test, or a recorded check for the non-policy rows).
- **SC-002**: Under `actual`, a reader-only user succeeds on 100% of Block Storage reads and is
  refused on 100% of its writes and actions; under `previous` the same user succeeds on every write
  not marked admin.
- **SC-003**: Under both values, a reader-only user is refused on 100% of the member-or-higher routes
  of Compute, Network, Image and Identity; a member-only user loses no operation it has today outside
  FR-011, FR-012, FR-017 and FR-017a; a manager-only user succeeds on 100% of FR-017's manager rows.
- **SC-004**: Exactly one implementation of the persona check exists; no service decides a persona on
  its own.
- **SC-005**: Unit, contract and quick test suites pass for both values with no test skipped for
  reasons of the role change.
- **SC-006**: `GET /` and `GET /v3` advertise `3.71` under both values.

## Assumptions

- **Lightstack-only paths are moved, not kept** (FR-012, FR-013), as SPEC-038 decided for Image:
  upstream never served them, so clients built against upstream do not use them, and keeping them
  would keep a surface no release has.
- **Under `previous`, Block Storage's admin-only gaps are closed too** (FR-011): those rules have no
  deprecated default, so Gazpacho refuses non-administrators as Hibiscus does.
- **Operator-defined roles get no access** under the new defaults, as upstream; `docs/UPGRADING.md`
  says so. The existing deployments are test deployments (nothing is deployed in production).
- **The Network ticket (#676) owns Network's release differences**, including the Hibiscus
  `create_port`/`delete_port` rules; this spec enforces the personas common to both releases and makes
  the shared check able to express those rules.
- **Placement** (#679) uses the shared check for its admin-or-service rule; nothing in Placement
  changes here.
- **Glance's legacy branches** (`glance/api/v2/policy.py`, reached only with
  `enforce_new_defaults = False`) are not modelled: both releases default it to `True`.
- **Keystone's domain- and system-scope clauses** never apply: Lightstack issues project-scoped and
  unscoped tokens only (SPEC-023).
- **Three wire changes ride along** and are recorded in `docs/UPGRADING.md`: the legacy
  `os-get*Console` actions answer `404` to a request without a microversion header, which Lightstack
  serves at the maximum (upstream assumes the minimum); Block Storage backup, group, transfer and
  manage bodies write their times as the volume bodies do (`2026-12-22T12:03:13.000000`, no offset);
  Identity's `GET /` self link follows the request's host (`common.BaseURL`) instead of
  `http://localhost:<port>/v3`.
- **Existing gaps found, for the epic's bug ticket** (not this feature):
  - Block Storage: `GET /` answers `200`, upstream `300 Multiple Choices`; `GET /v3` answers
    `{"version": …}`, upstream `{"versions": [ … ]}`.
  - Block Storage: volume metadata lacks `PUT …/metadata` (replace-all). Snapshot metadata's merge,
    replace-all and key answers were brought to upstream here (FR-014, T085, T090).
  - Block Storage: a path `{project_id}` that differs from the token's project is accepted; upstream
    answers `400` before any lookup or policy. A body schema error also answers `400` before the
    policy upstream; Lightstack checks a body before the policy for the restore, snapshot-metadata,
    volume-size and `os-extend` schemas and every action route's keys (FR-013a), and after it elsewhere.
  - Block Storage: an in-use volume is extended at any microversion (upstream: 3.42+); Lightstack
    negotiates no Block Storage microversion, so the extend rule is picked by status alone.
  - Block Storage: the project-scoped twins of backups, QoS specs and
    `GET /os-volume-transfer` are not registered (already listed).
  - Block Storage: a volume `os-reset_status` checks `attach_status` and `migration_status` against
    upstream's values but applies neither; Lightstack keeps no attach or migration status.
  - Compute: a request without a version header resolves to the maximum microversion where upstream
    resolves to 2.1 (A-006), so three schemas stay lenient where upstream's maximum would refuse:
    `networks` is not required from 2.37, a server-group create from 2.64 also accepts `policies`,
    and a quota-set update also accepts Lightstack's own quota keys. The listing's refusal of unknown
    query parameters from 2.75 is not ported.
  - Compute: Lightstack has `rescue` but no `unrescue`. (`os-resetNetwork`, an action key upstream
    never had, was removed here: "There is no such action", `400`.) Instance locks record no
    `locked_by`, so `unlock_override` cannot be modelled. Key pairs ignore `?user_id`; limits ignore
    `?tenant_id`.
  - Network: `POST /routers/{id}/l3-agents` and `POST /auto-allocated-topology/{project}` have no
    upstream route (the topology now honours the `{project}` it names, as upstream; T096); the 4 `PATCH`
    routes are served where upstream answers `405`; admin-only fields Lightstack does not accept
    (`provider:*`, `binding:*` other than `binding:host_id`, …) are dropped silently where upstream
    refuses them `403`.
  - Identity: token bodies render a role's name as its `id`; upstream renders the role's UUID.
  - Identity: domain roles are not modelled (`roles` has no `domain_id`). `POST /v3/roles` with a
    `domain_id` creates a global role, and `GET /v3/roles?domain_id=X` lists the global roles where
    upstream lists X's; only the policy (`create_domain_role`, `list_domain_roles`) is upstream's.

## Dependencies

- SPEC-036 (#673): `api_version` and the version table — merged.
- SPEC-037 (#674) and SPEC-038 (#678): their routes are part of the Identity and Image tables.
  SPEC-038 also brings constitution Article II's refined fourth limit (a live process's failed
  removal) and Image's in-process hold set, which FR-015a builds on.

## Out of Scope

- Resource families Lightstack does not implement (attachments, messages, clusters, workers, group
  types, group snapshots, default types, encryption, …).
- Microversion negotiation for Block Storage and other gaps that predate Gazpacho (epic bug ticket).
- The version-table mechanism (#673).
- Keystone's implied-role API (`/v3/roles/{prior}/implies/…`, `/v3/role_inferences`): a family
  Lightstack does not implement.
- Network's per-release rules (#676) and Placement's enforcement (#679).
