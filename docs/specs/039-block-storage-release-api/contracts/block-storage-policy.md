# Contract: Block Storage policy per route (SPEC-039)

The policy rule upstream Cinder actually checks for each route and action key Lightstack serves, when
it checks it relative to the resource lookup, and the persona each `api_version` requires.

**Sources.** `openstack/cinder` `stable/2026.1` (Gazpacho, `previous`)
`59d3f9a11cfa0880eae66136802acd14f1585054` and `stable/2026.2` (Hibiscus, `actual`)
`b871a89bb4d4088e2ec2d68c2120d6e725f785ed`, read as text. `cinder/policies/` is identical in both
(`diff -r` differs only in a comment in `base.py`). Every controller and API module cited below
differs between the two only in import moves. In 2026.2, `db/api.py` absorbed
`db/sqlalchemy/api.py`. `context.py` changes only the dictionary keys `from_dict` reads the domains
from. Line numbers are 2026.2's. The only behavioural
change is `cinder/policy.py`: 2026.1 sets `enforce_new_defaults=False` (lines 39-42), so it
evaluates **new default OR deprecated default**. 2026.2 keeps oslo.policy's `True`, so it evaluates
the **new default** only.

## Personas

| Persona | Check string it stands for (`cinder/policies/base.py`) |
|---|---|
| **any** | no rule, or an empty check string: every project-scoped caller |
| **reader** | `xena_system_admin_or_project_reader` = `role:admin or (role:reader and project_id:%(project_id)s)` |
| **member** | `xena_system_admin_or_project_member` = the same with `role:member` |
| **admin** | `admin_api` = `is_admin:True or (role:admin and is_admin_project:True)`. `is_admin` comes from `context_is_admin` = `role:admin`, and with no admin project configured `is_admin_project` is true, so this is the `admin` role |
| **owner** | `admin_or_owner` = admin, or **any** role when the target's `project_id` is the token's project. This is Gazpacho's result for a new reader/member default OR'd with the deprecated `admin_or_owner` |
| **reader / owner of the named project** | the same check with the target set to the project named in the path (quota sets) |

**Target.** `context.authorize` (`cinder/context.py:232-253`) defaults the target to the caller's
own project and overlays the looked-up object when one is passed (`target_obj`). On a create, a
list, and a volume type (a type has no `project_id`), the target is therefore the caller's own
project. There, **owner** admits every project-scoped caller, and reader/member mean that role in
the token's project. Because of FR-007 (implied roles), a member, manager or admin token also
carries `reader`.

**previous = NEW or OLD:**

| New default | Deprecated default | `actual` | `previous` |
|---|---|---|---|
| reader | `rule:admin_or_owner` | reader | owner |
| reader | empty | reader | any |
| member | `rule:admin_or_owner` | member | owner |
| member | empty | member | any |
| member | none | member | member |
| `admin_api` | none, `rule:admin_api`, or never-true | admin | admin |

## Refusal shape and order

- **Policy refusal:** `403`, body `{"forbidden": {"code": 403, "message": "Policy doesn't allow <rule> to be performed."}}`
  (`exception.py:155-165`, `api/openstack/wsgi.py:598-600, 1313-1340`). `<rule>` is the first rule
  that fails. In the tables, **bold** marks the rule a reader-only caller fails first under
  `actual`, which is the rule the 403 names. A row with nothing bold lets a reader through. Under
  `previous`, a reader-only caller on its own project fails only the admin rows and `os-reimage`.
- **`volume:get` never answers 403.** `volume.API.get` turns its refusal into `VolumeNotFound`,
  `404 "Volume <id> could not be found."` (`volume/api.py:599-605`). Every step written
  `volume:get` below therefore refuses with 404. `volume:get_snapshot`, `backup:get` and `group:get`
  are not converted and answer 403.
- **before:** the policy runs with no resource fetched. A refused caller gets 403 even for an id
  that does not exist.
- **after-lookup:** the resource is fetched first. For a non-admin context the fetch is filtered to
  the caller's project (`model_query(..., project_only=True)`; transfers filter on the volume's
  project, `db/api.py:6760-6765`), so another project's resource answers `404` before any policy.
  Then the policy runs and answers 403. Where the lookup is of a resource named in the body (for
  example a snapshot create's `volume_id`), the row says so.
- **Before the handler, on every route:**
  1. On `…/action`: a body with more than one key answers `400 "Malformed request body"`
     (`wsgi.py:575-577`). An unknown key answers `400 "There is no such action: <key>. Verify the
     request body and Content-Type header and try again."` (`wsgi.py:862-865`).
  2. A path `{project_id}` other than the token's project answers `400 "Malformed request url"`
     (`wsgi.py:897-901`).
  3. `@validation.schema` body errors answer 400. A method's microversion floor answers 404.

  All of these come before the lookup and before the policy.

`[/{project_id}]` marks a path Lightstack registers both flat and project-scoped. Every other path
is registered only in the form shown. `{target_project_id}` is the quota route's `:id`.

## Version discovery

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/` | none | — | any | any |
| GET | `/v3` | none | — | any | any |

## Volumes

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| POST | `/v3[/{project_id}]/volumes` | **`volume:create`**, or **`volume:create_from_image`** when `imageRef`/`image_id` is given. Then `volume:multiattach` (own project) if the type is multiattach. Resources the body names are looked up first: type; `snapshot_id` → `volume:get_snapshot`; `source_volid` → `volume:get`; `backup_id` → `backup:get` | before | member | any |
| GET | `/v3[/{project_id}]/volumes` | `volume:get_all` | before | reader | owner |
| GET | `/v3[/{project_id}]/volumes/detail` | `volume:get_all` | before | reader | owner |
| GET | `/v3[/{project_id}]/volumes/{volume_id}` | `volume:get` (refusal → 404) | after-lookup | reader | owner |
| PUT | `/v3/volumes/{volume_id}` | `volume:get` → **`volume:update`** | after-lookup | member | owner |
| DELETE | `/v3[/{project_id}]/volumes/{volume_id}` | `volume:get` → `volume:force_delete` (admin, only with `?force=true` at 3.23+, so a reader fails it first) → **`volume:delete`** | after-lookup | member | owner |
| POST | `/v3[/{project_id}]/volumes/{volume_id}/action` | per key, see *Volume actions* | per key | per key | per key |
| GET | `/v3[/{project_id}]/volumes/{volume_id}/metadata` | `volume:get` → `volume:get_volume_metadata` | after-lookup | reader | owner |
| POST | `/v3[/{project_id}]/volumes/{volume_id}/metadata` | `volume:get` → **`volume:create_volume_metadata`** | after-lookup | member | owner |
| GET | `/v3[/{project_id}]/volumes/{volume_id}/metadata/{key}` | `volume:get` → `volume:get_volume_metadata` | after-lookup | reader | owner |
| PUT | `/v3[/{project_id}]/volumes/{volume_id}/metadata/{key}` | body/URI-key checks (400) → `volume:get` → **`volume:update_volume_metadata`** | after-lookup | member | owner |
| DELETE | `/v3[/{project_id}]/volumes/{volume_id}/metadata/{key}` | `volume:get` → `volume:get_volume_metadata` → **`volume:delete_volume_metadata`** | after-lookup | member | owner |

Source: `api/v3/volumes.py:68-93, 97-106, 154-219, 360-478, 482-513`; `volume/api.py:240-243, 420,
575, 595-605, 639, 1272, 1283, 1296, 1332`; `volume/flows/api/create_volume.py:500`;
`api/v3/volume_metadata.py:45-48, 76-106, 108-130, 146-174`.

### Volume actions — `POST /v3[/{project_id}]/volumes/{volume_id}/action` (`VolumeAction`)

| Action key | Upstream rule | When | actual | previous |
|---|---|---|---|---|
| `os-attach` | `volume:get` → **`volume_extension:volume_actions:attach`** | after-lookup | member | owner |
| `os-detach` | `volume:get` → **`volume_extension:volume_actions:detach`** | after-lookup | member | owner |
| `os-extend` | `volume:get` → **`volume:extend`**, or **`volume:extend_attached_volume`** for an `in-use` volume at 3.42+ | after-lookup | member | owner |
| `os-retype` | `volume:get` → **`volume:retype`** → `volume:multiattach` (target volume) if the new type is multiattach | after-lookup | member | owner |
| `os-unmanage` | `volume:get` → **`volume_extension:volume_unmanage`** → `volume:delete` | after-lookup | admin | admin |
| `os-update_readonly_flag` | `volume:get` → **`volume:update_readonly_flag`** | after-lookup | member | owner |
| `os-set_image_metadata` | lookup (no `volume:get`) → **`volume_extension:volume_image_metadata:set`** → `volume:get` → `volume:update_volume_metadata` | after-lookup | member | owner |
| `os-unset_image_metadata` | lookup (no `volume:get`) → **`volume_extension:volume_image_metadata:remove`** → `volume:get` → `volume:get_volume_metadata` → `volume:delete_volume_metadata` | after-lookup | member | owner |
| `os-reimage` | 3.68+. `volume:get` → image lookup → **`volume:reimage`**, or **`volume:reimage_reserved`** for a `reserved` volume. No deprecated rule | after-lookup | member | member |
| `os-force_detach` | `volume:get` → **`volume_extension:volume_admin_actions:force_detach`** → `volume_extension:volume_actions:terminate_connection` → `…:volume_actions:detach` | after-lookup | admin | admin |
| `os-reset_status` | lookup (no `volume:get`) → **`volume_extension:volume_admin_actions:reset_status`** | after-lookup | admin | admin |
| `os-set_bootable` | `volume:get` → **`volume:update`** | after-lookup | member | owner |

Source: `api/contrib/volume_actions.py:55-59, 91-95, 274-288, 294-306, 310-318, 322-333, 375-392`;
`api/contrib/admin_actions.py:89-90, 134-147`; `api/contrib/volume_image_metadata.py:89-99, 107-112,
131-148`; `api/contrib/volume_unmanage.py:57-59`; `volume/api.py:836, 867, 921, 1436, 1666, 1677,
1866, 1886, 1928, 2697-2703`. Upstream serves 16 more volume action keys (`os-reserve`,
`os-initialize_connection`, `os-volume_upload_image`, `os-force_delete`, …) that Lightstack does
not serve.

## Snapshots

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3[/{project_id}]/snapshots` | `volume:get_all_snapshots` | before | reader | owner |
| GET | `/v3[/{project_id}]/snapshots/detail` | `volume:get_all_snapshots` | before | reader | owner |
| POST | `/v3[/{project_id}]/snapshots` | `volume:get` on the body's `volume_id` → **`volume:create_snapshot`** (target: the volume) | after-lookup (volume) | member | owner |
| GET | `/v3[/{project_id}]/snapshots/{snapshot_id}` | `volume:get_snapshot` | after-lookup | reader | owner |
| PUT | `/v3[/{project_id}]/snapshots/{snapshot_id}` | `volume:get_snapshot` → **`volume:update_snapshot`** | after-lookup | member | owner |
| DELETE | `/v3[/{project_id}]/snapshots/{snapshot_id}` | `volume:get_snapshot` → **`volume:delete_snapshot`** | after-lookup | member | owner |
| POST | `/v3[/{project_id}]/snapshots/{snapshot_id}/action` | per key, see *Snapshot actions* | per key | per key | per key |
| GET | `/v3[/{project_id}]/snapshots/{snapshot_id}/metadata` | `volume:get_snapshot` → `volume:get_snapshot_metadata` | after-lookup | reader | owner |
| POST | `/v3[/{project_id}]/snapshots/{snapshot_id}/metadata` | schema (FR-014, 400) → `volume:get_snapshot` → **`volume:update_snapshot_metadata`** | after-lookup | member | owner |
| GET | `/v3[/{project_id}]/snapshots/{snapshot_id}/metadata/{key}` | `volume:get_snapshot` → `volume:get_snapshot_metadata` | after-lookup | reader | owner |
| PUT | `/v3[/{project_id}]/snapshots/{snapshot_id}/metadata/{key}` | schema and body/URI-key checks (400) → `volume:get_snapshot` → **`volume:update_snapshot_metadata`** | after-lookup | member | owner |
| DELETE | `/v3[/{project_id}]/snapshots/{snapshot_id}/metadata/{key}` | `volume:get_snapshot` → `volume:get_snapshot_metadata` → **`volume:delete_snapshot_metadata`** | after-lookup | member | owner |

Source: `api/v3/snapshots.py:57-77, 122-160, 185-231, 236-261`; `volume/api.py:705-706, 732, 1112,
1230, 1263, 1374, 1385, 1402`; `api/v3/snapshot_metadata.py:38-136`.

### Snapshot actions — `POST /v3[/{project_id}]/snapshots/{snapshot_id}/action` (`SnapshotAction`)

| Action key | Upstream rule | When | actual | previous |
|---|---|---|---|---|
| `os-reset_status` | lookup → **`volume_extension:snapshot_admin_actions:reset_status`** | after-lookup | admin | admin |

Source: `api/contrib/admin_actions.py:241, 266-269`. Upstream also serves `os-force_delete`,
`os-update_snapshot_status` and `os-unmanage`. Lightstack does not serve them.

## Volume types

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3[/{project_id}]/types` | `volume_extension:type_get_all` | before | reader | any |
| GET | `/v3[/{project_id}]/types/default` | default-type lookup (404 if none) → `volume_extension:type_get` (target: own project) | after-lookup | reader | any |
| POST | `/v3[/{project_id}]/types` | **`volume_extension:type_create`** | before | admin | admin |
| GET | `/v3[/{project_id}]/types/{volume_type_id}` | lookup → `volume_extension:type_get` (target: own project) | after-lookup | reader | any |
| PUT | `/v3[/{project_id}]/types/{volume_type_id}` | **`volume_extension:type_update`** → lookup | before | admin | admin |
| DELETE | `/v3[/{project_id}]/types/{volume_type_id}` | **`volume_extension:type_delete`** → lookup | before | admin | admin |
| POST | `/v3[/{project_id}]/types/{volume_type_id}/action` | per key, see *Volume type actions* | per key | per key | per key |
| GET | `/v3[/{project_id}]/types/{volume_type_id}/os-volume-type-access` | **`volume_extension:volume_type_access:get_all_for_type`** → lookup. Deprecated rule is the bare string `volume_extension:volume_type_access` (no `rule:`), which oslo.policy parses as a generic check on a credential key that does not exist, so it is never true | before | admin | admin |
| GET | `/v3[/{project_id}]/types/{volume_type_id}/extra_specs` | `volume_extension:types_extra_specs:index` → lookup | before | reader | any |
| POST | `/v3[/{project_id}]/types/{volume_type_id}/extra_specs` | **`volume_extension:types_extra_specs:create`** → lookup | before | admin | admin |
| GET | `/v3[/{project_id}]/types/{volume_type_id}/extra_specs/{key}` | `volume_extension:types_extra_specs:show` → lookup | before | reader | any |
| PUT | `/v3[/{project_id}]/types/{volume_type_id}/extra_specs/{key}` | **`volume_extension:types_extra_specs:update`** → lookup | before | admin | admin |
| DELETE | `/v3[/{project_id}]/types/{volume_type_id}/extra_specs/{key}` | lookup → **`volume_extension:types_extra_specs:delete`** | after-lookup | admin | admin |

Source: `api/v3/types.py:44, 50-66`; `api/contrib/types_manage.py:57, 92/117, 153/156`;
`api/contrib/volume_type_access.py:43-46`; `policies/volume_access.py:31-39`;
`api/contrib/types_extra_specs.py:58-59, 88-91, 117-120, 151-152, 164-165`;
oslo.policy 2026.2 `_parser.py:191-205`, `_checks.py:411-433` (`GenericCheck`).

### Volume type actions — `POST /v3[/{project_id}]/types/{volume_type_id}/action` (`VolumeTypeAction`)

| Action key | Upstream rule | When | actual | previous |
|---|---|---|---|---|
| `addProjectAccess` | **`volume_extension:volume_type_access:addProjectAccess`** → lookup | before | admin | admin |
| `removeProjectAccess` | **`volume_extension:volume_type_access:removeProjectAccess`** → lookup | before | admin | admin |

Source: `api/contrib/volume_type_access.py:98-120`. The unknown-key check (400) and the body schema
(400) come before the policy, as described above.

## Volume transfers

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3/os-volume-transfer` | `volume:get_all_transfers` | before | reader | owner |
| GET | `/v3[/{project_id}]/os-volume-transfer/detail` | `volume:get_all_transfers` | before | reader | owner |
| POST | `/v3[/{project_id}]/os-volume-transfer` | lookup of the body's `volume_id` (no `volume:get`) → **`volume:create_transfer`** (target: the volume) | after-lookup (volume) | member | owner |
| GET | `/v3[/{project_id}]/os-volume-transfer/{transfer_id}` | `volume:get_transfer` (target: own project) → lookup | before | reader | owner |
| POST | `/v3[/{project_id}]/os-volume-transfer/{transfer_id}/accept` | **`volume:accept_transfer`** (target: own, the accepting project) → lookup (elevated, any project) | before | member | any |
| DELETE | `/v3[/{project_id}]/os-volume-transfer/{transfer_id}` | lookup → volume lookup → **`volume:delete_transfer`** (target: the volume) | after-lookup | member | owner |

Source: `transfer/api.py:63-74, 89, 135-136, 239-240`; `api/contrib/volume_transfer.py:47, 124, 144`;
`api/v3/volume_transfer.py:53, 105`.

## Groups

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3[/{project_id}]/groups` | `group:get_all` | before | reader | owner |
| GET | `/v3[/{project_id}]/groups/detail` | `group:get_all` | before | reader | owner |
| POST | `/v3[/{project_id}]/groups` | group-type lookup → **`group:create`** | before | member | any |
| GET | `/v3[/{project_id}]/groups/{group_id}` | lookup → `group:get` | after-lookup | reader | owner |
| PUT | `/v3[/{project_id}]/groups/{group_id}` | lookup → `group:get` → **`group:update`** | after-lookup | member | owner |
| DELETE | `/v3[/{project_id}]/groups/{group_id}` | lookup → `group:get` → **`group:delete`**. Upstream's handler is the `delete` action (`POST …/groups/{id}/action`, 3.13+). A `DELETE` reaches it through the action fallback (`wsgi.py:968-999`) | after-lookup | member | owner |

Source: `api/v3/groups.py:62, 110-129, 163, 203-216, 326-328`; `group/api.py:111, 520, 609, 811-812,
817`. Every group method needs 3.13+ (404 below).

## QoS specs (flat only)

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3/qos-specs` | **`volume_extension:qos_specs_manage:get_all`** | before | admin | admin |
| POST | `/v3/qos-specs` | **`volume_extension:qos_specs_manage:create`** | before | admin | admin |
| GET | `/v3/qos-specs/{qos_specs_id}` | **`volume_extension:qos_specs_manage:get`** → lookup | before | admin | admin |
| PUT | `/v3/qos-specs/{qos_specs_id}` | **`volume_extension:qos_specs_manage:update`** → lookup | before | admin | admin |
| DELETE | `/v3/qos-specs/{qos_specs_id}` | **`volume_extension:qos_specs_manage:delete`** → lookup | before | admin | admin |

Source: `api/contrib/qos_specs_manage.py:62, 82, 121, 155, 165`.

## Backups (flat only)

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3/backups` | `backup:get_all` | before | reader | owner |
| GET | `/v3/backups/detail` | `backup:get_all` | before | reader | owner |
| POST | `/v3/backups` | `volume:get` on the body's `volume_id` → **`backup:create`** (target: the volume) | after-lookup (volume) | member | any (the rule). `volume:get` runs first, so in effect owner of the volume's project; others get 404 |
| GET | `/v3/backups/{backup_id}` | lookup → `backup:get` | after-lookup | reader | owner |
| DELETE | `/v3/backups/{backup_id}` | lookup → `backup:get` → **`backup:delete`** | after-lookup | member | owner |
| POST | `/v3/backups/{backup_id}/action` | per key, see *Backup actions* | per key | per key | per key |
| POST | `/v3/backups/{backup_id}/restore` *(added, FR-013)* | lookup → `backup:get` → **`backup:restore`** → `volume:get` on the body's `volume_id`, if given | after-lookup | member | owner |

Source: `api/contrib/backups.py:57, 63-71, 121, 188, 206-221, 290-297`; `api/v3/backups.py:80`;
`backup/api.py:69-73, 97, 128, 230-231, 382-383, 409, 420`.

### Backup actions — `POST /v3/backups/{backup_id}/action` (`BackupAction`)

| Action key | Upstream rule | When | actual | previous |
|---|---|---|---|---|
| `restore` | none. Not an upstream action: `400 "There is no such action: restore. Verify the request body and Content-Type header and try again."` (FR-013). Restore is `POST /v3/backups/{backup_id}/restore` | before (no lookup, no policy) | refused, 400 | refused, 400 |

Upstream's keys are `os-reset_status` (lookup → `volume_extension:backup_admin_actions:reset_status`,
admin; `backup/api.py:471-474`) and `os-force_delete` (lookup → `backup:get` →
`…:backup_admin_actions:force_delete`, admin; `api/contrib/admin_actions.py:338-344`). Lightstack
serves neither.

## Manage / unmanage

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| POST | `/v3[/{project_id}]/os-volume-manage` | **`volume_extension:volume_manage`** | before | admin | admin |
| GET | `/v3[/{project_id}]/manageable_volumes` | 3.8+. **`volume_extension:list_manageable`** | before | admin | admin |
| POST | `/v3[/{project_id}]/os-snapshot-manage` | `volume:get` on the body's `volume_id` → **`snapshot_extension:snapshot_manage`** (target: the volume) | after-lookup (volume) | admin | admin |

Source: `api/contrib/volume_manage.py:108`; `api/v3/resource_common_manage.py:33-48`,
`api/extensions.py:336-345`; `api/contrib/snapshot_manage.py:89-93`.

## Quota sets

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3[/{project_id}]/os-quota-sets/{target_project_id}` | `volume_extension:quotas:show` (target: the named project) | before | reader of the named project | owner of the named project |
| GET | `/v3[/{project_id}]/os-quota-sets/{target_project_id}/defaults` | `volume_extension:quotas:show` (target: the named project) | before | reader of the named project | owner of the named project |
| PUT | `/v3[/{project_id}]/os-quota-sets/{target_project_id}` | **`volume_extension:quotas:update`** | before | admin | admin |
| DELETE | `/v3[/{project_id}]/os-quota-sets/{target_project_id}` | **`volume_extension:quotas:delete`** | before | admin | admin |

Source: `api/contrib/quotas.py:78, 100, 147, 160`.

## Limits, services, extensions, availability zones

| Method | Path | Upstream rule(s) checked | When | actual | previous |
|---|---|---|---|---|---|
| GET | `/v3[/{project_id}]/limits` | none. `limits_extension:used_limits` only adds the usage fields (see below) and never refuses | — | any | any |
| GET | `/v3[/{project_id}]/os-services` | **`volume_extension:services:index`** | before | admin | admin |
| GET | `/v3[/{project_id}]/extensions` | none | — | any | any |
| GET | `/v3[/{project_id}]/os-availability-zone` | none | — | any | any |

Source: `api/v3/limits.py:27-49`; `api/contrib/used_limits.py:26-30`; `api/v3/services.py:60`;
`api/extensions.py:95-110`; `api/contrib/availability_zones.py`.

## Removed and added routes

| Method | Path | Upstream | Under both values | Replacement |
|---|---|---|---|---|
| PATCH | `/v3[/{project_id}]/volumes/{volume_id}` | no route | removed, `404` (FR-012) | `PUT /v3/volumes/{volume_id}` |
| PATCH | `/v3[/{project_id}]/snapshots/{snapshot_id}` | no route | removed, `404` (FR-012) | `PUT /v3[/{project_id}]/snapshots/{snapshot_id}` |
| GET | `/v3[/{project_id}]/quota-sets/{target_project_id}` | no route | removed, `404` (FR-012) | `os-quota-sets` |
| GET | `/v3[/{project_id}]/quota-sets/{target_project_id}/defaults` | no route | removed, `404` (FR-012) | `os-quota-sets/…/defaults` |
| PUT | `/v3[/{project_id}]/quota-sets/{target_project_id}` | no route | removed, `404` (FR-012) | `os-quota-sets` |
| DELETE | `/v3[/{project_id}]/quota-sets/{target_project_id}` | no route | removed, `404` (FR-012) | `os-quota-sets` |

Added: `POST /v3/backups/{backup_id}/restore`, listed under *Backups*, and the `restore` key on
`POST /v3/backups/{backup_id}/action` is now refused (FR-013).

## Response-attribute rules (shape output, never refuse)

All are checked with `fatal=False` and the caller's own project as the target.

| Rule | Adds or keeps | On | actual | previous |
|---|---|---|---|---|
| `volume_extension:volume_host_attribute` | `os-vol-host-attr:host` | volume show, detail | admin | admin |
| `volume_extension:volume_mig_status_attribute` | `os-vol-mig-status-attr:migstat`, `:name_id` | volume show, detail | admin | admin |
| `volume_extension:volume_tenant_attribute` | `os-vol-tenant-attr:tenant_id` | volume show, detail | reader | owner |
| `volume_extension:volume_image_metadata:show` | `volume_image_metadata` | volume show, detail | reader | owner |
| `volume_extension:extended_snapshot_attributes` | `os-extended-snapshot-attributes:project_id`, `:progress` | snapshot show, detail | reader | owner |
| `volume_extension:access_types_extra_specs` | `extra_specs` in a type body | type list, show, default, create, update | reader | reader (deprecated rule is `admin_api`) |
| `volume_extension:types_extra_specs:read_sensitive` | extra specs outside the user-visible set; an `extra_specs` list filter on such a key yields `[]` | type bodies, `…/extra_specs` GETs, type list filter | admin | admin |
| `volume_extension:access_types_qos_specs_id` | `qos_specs_id` | type bodies | admin | admin |
| `volume_extension:volume_type_access` | `os-volume-type-access:is_public` | type list, show, create | member | owner |
| `backup:backup_project_attribute` | `os-backup-project-attr:project_id` (3.18+), `user_id` (3.56+) | backup show, detail | admin | admin |
| `group:group_project_attribute` | `project_id` (3.58+) | group show, list | admin | admin |
| `limits_extension:used_limits` | `totalVolumesUsed`, `totalGigabytesUsed`, `totalSnapshotsUsed`, `totalBackupsUsed`, `totalBackupGigabytesUsed` | `GET …/limits` | reader | owner |

Source: `api/contrib/volume_host_attribute.py:29-36`, `volume_mig_status_attribute.py:31-37`,
`volume_tenant_attribute.py:29-36`, `volume_image_metadata.py:73-85`,
`extended_snapshot_attributes.py:32-40`; `api/v3/views/types.py:32-47`; `api/v3/types.py:111`;
`api/contrib/types_extra_specs.py:41`; `api/contrib/volume_type_access.py:64-96`;
`api/v3/backups.py:84-105`; `api/v3/views/groups.py:83-85`; `api/contrib/used_limits.py:29-30`.

## Counts

Derived by `/tmp/up677-scripts/cinder-policy-check.sh <repo> <this file>`. It extracts:

- the routes with
  `grep -E '^\s*(r|v3)\.(GET|POST|PUT|PATCH|DELETE)\(' internal/cinder/volumes.go` (all inside
  `RegisterRoutes`, lines 69-354);
- the action keys with `grep -oE 'req\["[^"]+"\]'` over the bodies of the four dispatchers.

It expands every `[/{project_id}]` row of this file into both forms and compares the two sets:

```
registered routes:        143
  flat / project-scoped:  79 / 64
document route entries:   144 (registered + added restore = 144)
duplicates in document:   0
registered, not in doc:   0
in doc, not registered:   0
routes per family:
    backups                          6
    discovery                        2
    groups                           12
    limits/services/extensions/az    8
    manage                           6
    qos-specs                        5
    quota-sets                       16
    snapshots                        26
    transfers                        11
    types                            26
    volumes                          25
action keys in code:      16
          1 BackupAction
          1 SnapshotAction
         12 VolumeAction
          2 VolumeTypeAction
action-key rows in doc:   16
key mismatches:           0
```

Each of the 143 registered routes appears exactly once: 131 in the family tables and 12 in
*Removed*. The added restore route is the 144th entry.
