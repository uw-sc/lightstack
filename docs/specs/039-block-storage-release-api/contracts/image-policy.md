# Contract: Image API persona table (Glance, both releases)

Per registered route, which upstream rule Glance checks, when it checks it, which persona passes,
and what a refusal answers. The table holds for `actual` and `previous` alike. The only release
difference is four rules that exist in Hibiscus alone (`cache_clean`, `cache_prune`,
`list_cached_nodes`, `download_from_store`). Lightstack serves their routes and `?prefer` under
`actual` only (SPEC-038).

## Sources

- Rule strings: `glance/policies/*.py` in `stable/2026.1` and `stable/2026.2`, extracted by AST
  (a throwaway script, not in the repository). Every check string is identical in both
  releases. 2026.2 adds the four rules above and fixes two `operations` docs (metadef).
- Enforcement and order (line numbers from `stable/2026.2`): `glance/api/v2/{images,image_data,
  image_members,image_tags,image_actions,tasks,cached_images,discovery,metadef_namespaces,
  metadef_resource_types,policy}.py`, `glance/api/policy.py`, `glance/db/__init__.py:69-79,109-118`,
  `glance/db/utils.py:44-74`.
- `oslo.policy`: `enforce_new_defaults` defaults to `True` in both releases (`opts.py:29-30`).
  Scope is enforced in both: 2026.1 defaults `enforce_scope` to `True`, and 2026.2 removed the option
  and always enforces (`policy.py:1121-1147`). All 62 Image rules carry `scope_types=['project']`,
  so Lightstack's project-scoped tokens pass the scope check. The legacy branches
  (`if not enforce_new_defaults`) are not modelled.

## Personas

Roles are as the token carries them, implied roles included (`admin` → `manager` → `member` →
`reader`). In Glance, "project" means the image's `owner`: the target maps `project_id` to
`owner` and `member_id` to `member` (`api/policy.py:177-184`).

| Persona | Upstream check | Meaning |
|---|---|---|
| `admin` | `context_is_admin` = `role:admin` | administrator, any project |
| `reader@own` | `role:reader and project_id:%(project_id)s`; the target is the caller's own project | any reader (list-type rules) |
| `reader@visible` | `role:reader and (owner, member, community, public or shared)` | any reader on an image that passed the visibility lookup |
| `member@owner` | `role:member and project_id:%(project_id)s` | member of the image's owning project |
| `member@visible` | `role:member and (owner, member, community, public or shared)` | member of any project, on a visible image |
| `member@consumer` | `role:member and project_id:%(member_id)s` | member of the consumer project. `member` is the caller's project when the image is `shared` and the caller is not its owner (`db/__init__.py:109-118`); otherwise it is `None` |
| `reader@owner\|consumer` | `role:reader and (project_id:%(project_id)s or project_id:%(member_id)s)` | reader of the owner or of the consumer project |
| `reader@ns` | `role:reader and (project_id:%(project_id)s or 'public':%(visibility)s)` | reader; namespace owned by the caller's project, or public |
| `admin\|service` | `service_api` = `role:service or role:admin` | |
| `any` | no rule | any authenticated caller |
| `none` | no auth, no rule | version documents |

Every rule above is "`admin` or …". The administrator passes them all (FR-006).

## Visibility lookup (always before policy)

`image_repo.get` refuses an image the caller cannot see as not found (`db/__init__.py:69-76`,
`db/utils.py:44-74`). The administrator sees everything. Anyone sees `public`, `community` and
ownerless images. The owner sees its own. A `shared` image is visible to a project with a member
row of any status. The 404 text depends on the controller: "No image found with ID <id>" (show,
patch, upload, download, actions), "Failed to find image <id> to delete" (delete,
`images.py:941-945`), "Image <id> not found." (tags, members, cache). Lightstack's lookup,
`common.ImageVisibleSQL`, is the same predicate. Of what it finds, `get_image` (`reader@visible`) fails
only an ownerless `private` image, for everyone but the administrator: a bare 404 on show, download and
every write. `common.VisibleImage`, the check Compute and Block Storage make before booting from or
creating a volume from an image, refuses it the same way.

## Refusal shapes

Upstream's message is "You are not authorized to complete <rule> action."
(`glance/common/exception.py:108-109`). `Enforcer.enforce` passes `action=<rule>`
(`api/policy.py:70-77`), and `APIPolicyBase._enforce` raises `HTTPForbidden(explanation=str(e))`
(`v2/policy.py:84-88`). Lightstack renders it in the default envelope (`common.SendError`). Upstream's body is webob's
error page with that explanation.

- **403**: straight `403` with the message.
- **403/404†**: `ImageAPIPolicy._enforce` (`v2/policy.py:173-193`). A refused rule on an existing
  image answers a bare 404 ("The resource could not be found.", webob's default) when the rule is
  `get_image` or the caller also fails `get_image`. Otherwise it answers 403. The lookup has already
  hidden every invisible image, and `get_image` admits any reader on a visible one. So in practice a
  caller holding any role in the chain gets **403**, and a caller with no such role (an
  operator-defined role only) gets **404**.
- **403/404‡**: the same pattern for metadef namespaces, keyed on `get_metadef_namespace`
  (`v2/policy.py:335-349`).
- **Create** (`ImageAPIPolicy` built from a dict) is never translated; it always answers 403
  (`v2/policy.py:182-183`).
- **Member routes**: `MemberAPIPolicy._enforce` first runs `ImageAPIPolicy.get_image` (bare 404),
  then its own rule. A refusal of that rule is a straight 403 (`v2/policy.py:458-461`).
- The controllers' `except exception.Forbidden` blocks catch Glance's exception, not webob's
  `HTTPForbidden`. Policy messages therefore pass through unchanged. For example,
  `image_data.py:242-246` ("Not allowed to upload image data…") and `cached_images.py:80-82` (bare
  403) never fire for a policy refusal. The one exception is member show, which turns every 403
  into 404 and keeps the explanation (`image_members.py:305-312`).

## Images

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v2/images` | `get_images` (target: caller's project), then `get_image` as a filter on each row (`images.py:549-566`) | query 400s first (`images.py:528-541`); no lookup | `reader@own` | 403 `get_images` |
| POST | `/v2/images` | `add_image`, then `publicize_image` / `communitize_image` by `visibility` (`v2/policy.py:243-258`) | body schema 400 first; no lookup | `member@owner` (owner = caller's project unless `owner` is sent) | 403 (never 404); see field table |
| GET | `/v2/images/:id` | `get_image` (`images.py:587-597`) | lookup → policy | `reader@visible` | 404 (invisible); bare 404 (refused) |
| DELETE | `/v2/images/:id` | `delete_image` (`images.py:869-878`) | lookup → policy | `member@owner` | 404 "Failed to find image <id> to delete"; 403/404† |
| PATCH | `/v2/images/:id` | per operation: `owner` check, then `publicize_image`/`communitize_image` for `visibility`, then `modify_image`; `locations` → `set_image_location`/`delete_image_location` (`images.py:617-721`). An empty document checks nothing (`images.py:623-628`) | media-type and patch 400s first; lookup → operations in order | `member@owner` | 403/404†; see field table |
| PUT | `/v2/images/:id/file` | `upload_image` (`image_data.py:134-140`) | quota 413 and store-header 400 before the lookup; lookup → policy | `member@owner` | 403/404† |
| GET | `/v2/images/:id/file` | `deactivated` and not admin → 403 first; then `download_image`; with `?prefer` also `download_from_store` (2026.2) (`image_data.py:479-508`) | lookup → deactivated → policy | `member@visible` | 403/404†; see field table |
| PUT | `/v2/images/:id/stage` | `modify_image`; stage has no rule of its own (`image_data.py:340-358`) | `glance-direct` disabled → 404 first (`image_data.py:583-586`); lookup → policy | `member@owner` | 403/404† |
| POST | `/v2/images/:id/import` | `copy-image` → `copy_image`, every other method → `modify_image` (`images.py:380-388`) | body 400s (`images.py:1699-1730`) → lookup → status/format 409s (`images.py:335-375`) → policy | `member@owner`; `copy-image`: `admin` | 403/404† |

## Image members

Every member route first refuses a non-`shared` image with `Forbidden("Only shared images have
members.")`, before any rule. Each controller wraps that in its own text (`image_members.py:75-79`).

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| POST | `/v2/images/:id/members` | `get_image`, `add_member` (`image_members.py:143-159`) | body: no `member` 400 "Member to be added not specified", `""`/`null` 400 "Member can't be empty" → lookup (404 "Image <id> not found.") → shared check (403 "Not allowed to create members for image <id>.") → policy → a member already added 409 "Member <m> is duplicated for image <id>" | `member@owner` | bare 404 (`get_image`); 403 `add_member` |
| GET | `/v2/images/:id/members` | `get_image`, `get_members`; `get_member` filters each row (`image_members.py:254-280`) | lookup → shared check (403 "Not allowed to list members for image <id>: Only shared images have members.") → policy | `reader@owner\|consumer` | bare 404; 403 `get_members` |
| GET | `/v2/images/:id/members/:member_id` | `get_image`, `get_member`, then the member row (`image_members.py:299-312`, `:101-123`) | lookup → shared check → policy → row | `reader@owner\|consumer` | **every refusal is 404**: "Only shared images have members.", "You are not authorized to complete get_member action." (as 404), "<m> not found in the member list of the image <i>." |
| PUT | `/v2/images/:id/members/:member_id` | `get_image`, `get_member`, then the row (a non-owner sees only its own row: `db/sqlalchemy/api.py:1433-1439`), then `modify_member` (`image_members.py:204-221`) | no `status` 400 → lookup → shared check (403 "Not allowed to update members for image <id>.") → `get_member` → row (404) → `modify_member` → an invalid status 400 | `member@consumer`; the **owner is refused** (its `member` is `None`) | 404 on someone else's row; 403 `modify_member` |
| DELETE | `/v2/images/:id/members/:member_id` | `get_image`, `get_member`, row, `delete_member` (`image_members.py:319-339`) | lookup → shared check (403 "Not allowed to delete members for image <id>.") → `get_member` → row → `delete_member` | `member@owner` | 403 `delete_member` |

## Image tags and actions

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| PUT | `/v2/images/:id/tags/:tag` | `modify_image` (`image_tags.py:47-53`) | tag schema 400 → lookup (404 "Image <id> not found.") → policy | `member@owner` | 403/404† |
| DELETE | `/v2/images/:id/tags/:tag` | `modify_image` (`image_tags.py:75-81`) | lookup → policy → unknown tag 404 | `member@owner` | 403/404† |
| POST | `/v2/images/:id/actions/deactivate` | `deactivate` (`image_actions.py:47-59`) | lookup → policy → status: `active` moves, `deactivated` `204` unchanged, any other `403` "Not allowed to deactivate image in status '<s>'" (`domain/__init__.py` `deactivate`) | `member@owner` | 403/404† |
| POST | `/v2/images/:id/actions/reactivate` | `reactivate` (`image_actions.py:76-88`) | lookup → policy → status: `deactivated` moves, `active` `204` unchanged, any other `403` "Not allowed to reactivate image in status '<s>'" | `member@owner` | 403/404† |

## Schemas, discovery, versions

`schemas.py` and `discovery.py`'s `get_image_import`/`get_stores` enforce nothing. Upstream sits
them behind authentication (Lightstack: the `/v2` group's `AuthMiddleware`).

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v2/schemas/image` | — | — | `any` | — |
| GET | `/v2/schemas/images` | — | — | `any` | — |
| GET | `/v2/schemas/member` | — | — | `any` | — |
| GET | `/v2/schemas/members` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/namespace` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/namespaces` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/resource_type` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/resource_types` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/object` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/objects` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/property` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/properties` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/tag` | — | — | `any` | — |
| GET | `/v2/schemas/metadefs/tags` | — | — | `any` | — |
| GET | `/v2/info/import` | — (`discovery.py:41-51`) | — | `any` | — |
| GET | `/v2/info/stores` | — (`discovery.py:53-59`) | — | `any` | — |
| GET | `/v2/info/stores/detail` | `stores_info_detail` (`discovery.py:165-171`) | the store list (404 "Multi backend is not supported at this site.") before policy | `admin\|service` | 403 |
| GET | `/` | — | — | `none` | — |
| GET | `/v2` | — | — | `none` | — |

## Tasks

`get_task`, `get_tasks`, `add_task` and `modify_task` are registered (`rule:default`, empty) but
nothing in `glance/` enforces them. `tasks_api_access` is the only gate
(`tasks.py:433-436`).

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| POST | `/v2/tasks` | `tasks_api_access` | in the deserializer, before the body is read (`tasks.py:232-234`) | `admin` | 403 |
| GET | `/v2/tasks` | `tasks_api_access` | before the query is parsed (`tasks.py:249-251`) | `admin` | 403 |
| GET | `/v2/tasks/:id` | `tasks_api_access` | before the lookup (`tasks.py:137-141`) | `admin` | 403 |

## Metadefs

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v2/metadefs/namespaces` | `get_metadef_namespaces` (target: caller's project), then `get_metadef_namespace` as a filter on each row (`metadef_namespaces.py:60-95`) | before the list | `reader@own` | bare 404: a caller failing the list rule fails `get_metadef_namespace` on the same target too (`v2/policy.py:335-349`) |
| POST | `/v2/metadefs/namespaces` | `add_metadef_namespace`, then `add_metadef_resource_type_association`/`_object`/`_property`/`_tag` for each part the body carries (`metadef_namespaces.py:142-153`) | body (wsme) 400 → policy | `admin` | 403/404‡ (target: caller's project, so 403 for any reader) |
| GET | `/v2/metadefs/namespaces/:namespace` | `get_metadef_namespace`, then `list_metadef_resource_types`, `get_metadef_objects`, `get_metadef_properties`, `get_metadef_tags` (`metadef_namespaces.py:261-286`) | lookup (404 "Metadata definition namespace=<ns> was not found." when it does not exist, `exception.py:407-409`) → policy | `reader@ns` | bare 404 (`metadef_namespaces.py:273-278`) |
| PUT | `/v2/metadefs/namespaces/:namespace` | `modify_metadef_namespace` (`metadef_namespaces.py:342-358`) | lookup (404 "Namespace <ns> not found", also for a namespace the caller cannot see) → policy | `admin` | 403/404‡ |
| DELETE | `/v2/metadefs/namespaces/:namespace` | `delete_metadef_namespace` (`metadef_namespaces.py:389-406`) | lookup (404 "Namespace <ns> not found", also for a namespace the caller cannot see) → policy | `admin` | 403/404‡ |
| GET | `/v2/metadefs/resource_types` | `list_metadef_resource_types` (target: caller's project; `metadef_resource_types.py:54-62`) | before the list | `reader@own` | bare 404, as the namespace list (`MetadefAPIPolicy`) |

The namespace lookup is the metadef repository's (`db/sqlalchemy/metadef_api/namespace.py`'s
`_is_namespace_visible`): the administrator sees every namespace, anyone an ownerless or public one,
a project its own. A namespace the caller cannot see raises `Forbidden` there, which show turns into
the bare 404 and update and delete into 404 "Namespace <ns> not found" (`metadef_namespaces.py:346-350`,
`:393-397`), before any rule. Another project's private namespace is therefore "not found" to every
caller but the administrator, whatever its roles.

## Cache

`CacheImageAPIPolicy` is a plain `APIPolicyBase`, so every refusal is a straight 403. Without an
`image_cache_dir`, every route except `nodes` answers 404 "Caching via API is not supported at this
site." **after** the policy check (`cached_images.py:73-86`).

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v2/cache` | `cache_list` (`cached_images.py:242-248`) | policy first | `admin` | 403 |
| DELETE | `/v2/cache` | `cache_delete` (`cached_images.py:219-225`) | policy, then the clear-target header 400 | `admin` | 403 |
| PUT | `/v2/cache/:id` | `cache_image` (`cached_images.py:252-268`) | lookup (404 "Image <id> not found.") → policy → non-active 400 | `admin` | 403 |
| DELETE | `/v2/cache/:id` | `cache_delete` (`cached_images.py:156-174`) | lookup; 404 only when the image is neither visible nor cached → policy | `admin` | 403 |
| POST | `/v2/cache/clean` | `cache_clean` (2026.2; `cached_images.py:279-286`) | policy first | `admin` | 403 |
| POST | `/v2/cache/prune` | `cache_prune` (2026.2; `cached_images.py:290-297`) | policy first | `admin` | 403 |
| GET | `/v2/cache/nodes/:id` | `list_cached_nodes` (2026.2; `cached_images.py:189-202`) | policy → 409 "Centralized caching is not enabled" → lookup | `admin` | 403 |

## Field-level rules and sub-rules (FR-017a)

| Route | Field / condition | Upstream rule or check | Persona | Refusal |
|---|---|---|---|---|
| POST `/v2/images` | `visibility: public` | `publicize_image` (`api/policy.py:111-115`) | `admin` | 403 "…complete publicize_image action." |
| POST `/v2/images` | `visibility: community` | `communitize_image` | `member@owner` | 403 (never 404) |
| POST `/v2/images` | `owner` ≠ caller's project | `add_image` fails on `project_id:%(owner)s`; the administrator's chosen owner is stored | `admin` | 403 "You are not permitted to create images owned by '<owner>'" (no final period; `v2/policy.py:251-254`), to every refused caller whatever its roles: upstream replaces the text whenever the owner is not the caller's project |
| PATCH `/v2/images/:id` | `visibility` → `public` | `publicize_image`, checked **before** `modify_image` and never turned into 404 (`v2/policy.py:203-219`) | `admin` | 403 |
| PATCH `/v2/images/:id` | `visibility` → `community` | `communitize_image`, checked **before** `modify_image` and never turned into 404, then `modify_image` | `member@owner` | 403 |
| PATCH `/v2/images/:id` | `visibility` → `private`/`shared`, `remove` | `modify_image` only | `member@owner` | 403/404† |
| PATCH `/v2/images/:id` | `add`/`replace` `/owner` | `context_is_admin`, hard-coded as `context.is_admin` before any rule (`images.py:668-669`, `:689-690`) | `admin` | 403 "Owner can't be updated by non admin." |
| PATCH `/v2/images/:id` | `/locations` | `set_image_location` / `delete_image_location` | `member@owner` / `admin` | N/A: Lightstack refuses the path as not writable (`planPatchOperation`) |
| PATCH `/v2/images/:id` | empty document `[]` | none | `any` caller who can see the image | — (Lightstack answers the same: `UpdateImage`) |
| GET `/v2/images/:id/file` | image `deactivated`, caller not admin | `context_is_admin`, hard-coded as `context.is_admin` before `download_image` (`image_data.py:483-486`); the administrator is served the data | `admin` | 403 "The requested image has been deactivated. Image data download is forbidden." |
| GET `/v2/images/:id/file` | `?prefer=` (`actual` only) | `download_from_store`, after `download_image` (`image_data.py:498-508`) | `member@visible`, the same check string as `download_image`, so it can never refuse a caller who got that far | 403 |
| POST `/v2/images/:id/import` | `method.name: copy-image` | `copy_image` instead of `modify_image` | `admin` | N/A: Lightstack does not enable `copy-image` and answers 400 "Unknown import method name 'copy-image'." (`importRequest.method`) |
| PUT `/v2/images/:id/members/:member_id` | caller is the image owner | `modify_member`: target `member_id` is `None` | owner refused, consumer only | 403 "…complete modify_member action." |
| PUT/DELETE `/v2/images/:id/members/:member_id` | URL `member_id` ≠ caller's project (non-owner, non-admin) | DB row filter (`db/sqlalchemy/api.py:1433-1439`) | — | 404 "<m> not found in the member list of the image <i>." |
| any member route | image not `shared` | hard-coded (`image_members.py:77-79`) | — | create/update/delete/list 403, show 404 (texts above) |
| GET `/v2/images/:id` | `locations` in the body | `get_image_location` | — | N/A: Lightstack never renders locations |
| POST `/v2/metadefs/namespaces` | `resource_type_associations`, `objects`, `properties`, `tags` | `add_metadef_resource_type_association`, `add_metadef_object`, `add_metadef_property`, `add_metadef_tag` (all `metadef_admin`) | `admin` | 403; cannot fail once `add_metadef_namespace` passed |

Rules with no Lightstack route: `add_image_location`, `fetch_image_location`
(`/v2/images/{id}/locations`); `manage_image_cache` (the legacy `cached_images` routes); the metadef
object/property/tag/resource-type-association rules except as body sub-rules above; and
`get_task`, `get_tasks`, `add_task`, `modify_task` (never enforced).

## Lightstack today vs upstream

Rows that differ. "Lightstack today" is `18aea63`, the commit this feature starts from; references
name its functions (`internal/glance/images.go` unless another file is named).

| Route | Lightstack today | Upstream (both releases) |
|---|---|---|
| GET `/v2/images` | any role (`ListImages`) | `reader@own`; 403 `get_images` |
| POST `/v2/images` | any role, any visibility, `public` included (`CreateImage`); `owner` is silently ignored (`CreateImageRequest` has no such field) | `member@owner`; `public` admin, `community` member; foreign `owner` 403 |
| GET `/v2/images/:id` | any role on a visible image (`GetImage`) | `reader@visible` |
| DELETE `/v2/images/:id` | any role in the owning project, or admin; 403 only for a **public** image, 404 for a visible `community`/`shared` one (`imageDeleteAuthz`); text "not authorized to delete this image" (`DeleteImage`) | `member@owner`; 403 for every visible image (403/404†); "You are not authorized to complete delete_image action." |
| PATCH `/v2/images/:id` | `UPDATE … WHERE project_id = caller` (`applyImagePatch`): any role in the owner project; the **administrator gets 404** on another project's image; a visible foreign image answers 404, not 403; `visibility: public`/`community` unrestricted | `modify_image` (admin passes), 403/404†; `publicize_image`/`communitize_image` |
| PUT `/v2/images/:id/file` | `uploadRefusal`, same rule as delete (`imageDeleteAuthz`); text "not authorized to upload data to this image" (`uploadRefusal`) | `member@owner`, 403/404†, "…complete upload_image action." |
| GET `/v2/images/:id/file` | any role on a visible image; a deactivated image answers 409 "image is not active" (both `DownloadImageData`) | `member@visible` (a **reader is refused** 403 `download_image`); deactivated: 403 for non-admins |
| PUT `/v2/images/:id/stage` | `WHERE id AND project_id = caller` (`StageImageData`, `import.go`): any role, admin 404; raw body `{"message":"Image not found"}` | `modify_image`, admin passes, 403/404† |
| POST `/v2/images/:id/import` | `WHERE id AND project_id = caller` (`importRefusal`, `import.go`): any role, admin 404 | `modify_image`, admin passes, 403/404† |
| POST `/v2/images/:id/members` | owner project, any role, no admin override; no `shared` check; the image lookup ignores visibility, so an invisible image answers 403; text "not authorized to share this image" (both `CreateImageMember`) | invisible 404; not shared 403; `member@owner` 403 `add_member` |
| GET `/v2/images/:id/members` | owner only; consumers and admin refused; no `shared` check; text "not authorized to view image members" (both `ListImageMembers`) | `reader@owner\|consumer`, admin |
| GET `/v2/images/:id/members/:member_id` | owner or URL member, any role; 403 "not authorized" (`GetImageMember`) | every refusal 404 |
| PUT `/v2/images/:id/members/:member_id` | owner may set `pending`, member any status; any role; no admin; texts "not authorized", "owner can only set status to pending" (all `UpdateImageMember`) | `member@consumer` only; owner 403 `modify_member` |
| DELETE `/v2/images/:id/members/:member_id` | owner, any role, no admin; "not authorized" (`DeleteImageMember`) | `member@owner`, admin |
| PUT/DELETE `/v2/images/:id/tags/:tag` | owner, any role, no admin; lookup ignores visibility (403 leaks existence); "not authorized" (`AddImageTag`, `DeleteImageTag`) | `modify_image`, 403/404† |
| POST `…/actions/deactivate`, `…/reactivate` | owner, any role, no admin; "not authorized" (`DeactivateImage`, `ReactivateImage`) | `deactivate` / `reactivate`, `member@owner`, admin |
| POST/GET `/v2/tasks`, GET `/v2/tasks/:id` | any role; tasks scoped to the creating **user**, admin sees all (`CreateTask`, `ListTasks`, `tasks.go`); another user's task answers raw 404 "Task not found" (`GetTask`) | `admin` only (`tasks_api_access`), checked first, 403 |
| GET `/v2/info/stores/detail` | admin or service; text "not authorized to view store details" (`GetStoresDetail`, `stores.go`) | same persona; "…complete stores_info_detail action." |
| metadef namespaces (all 6 routes) | no authorization at all; list and show ignore visibility, so another project's private namespace is readable (every handler of `metadefs.go`) | reads `reader@own`/`reader@ns`; writes `admin` (FR-017) |
| cache (7 routes) | `common.RequireAdmin(c, "glance:cache_*")` in each handler of `cache.go`, text "Policy doesn't allow glance:cache_list to be performed. Admin role required." (`common.RequireAdmin`) | same persona and order; "You are not authorized to complete cache_list action." (rule names carry no `glance:` prefix) |

### Lightstack refusal texts to replace (FR-005)

| Lightstack function | Lightstack text | Upstream text |
|---|---|---|
| `DeleteImage` | not authorized to delete this image | You are not authorized to complete delete_image action. |
| `uploadRefusal` | not authorized to upload data to this image | You are not authorized to complete upload_image action. |
| `CreateImageMember` | not authorized to share this image | You are not authorized to complete add_member action. (or "Not allowed to create members for image <id>." when not shared) |
| `ListImageMembers` | not authorized to view image members | You are not authorized to complete get_members action. |
| `GetImageMember` | not authorized | 404 (explanation "You are not authorized to complete get_member action.") |
| `UpdateImageMember` | not authorized | You are not authorized to complete modify_member action. |
| `UpdateImageMember` | owner can only set status to pending | You are not authorized to complete modify_member action. |
| `DeleteImageMember` | not authorized | You are not authorized to complete delete_member action. |
| `AddImageTag`, `DeleteImageTag` | not authorized | You are not authorized to complete modify_image action. |
| `DeactivateImage` | not authorized | You are not authorized to complete deactivate action. |
| `ReactivateImage` | not authorized | You are not authorized to complete reactivate action. |
| `GetStoresDetail` | not authorized to view store details | You are not authorized to complete stores_info_detail action. |
| each handler of `cache.go`, via `common.RequireAdmin` | Policy doesn't allow glance:<op> to be performed. Admin role required. | You are not authorized to complete <cache_list\|cache_delete\|cache_image\|cache_clean\|cache_prune\|list_cached_nodes> action. |
| `planPatchOperation` (`/owner`) | Cannot modify /owner: it is not a client-writable image property | Owner can't be updated by non admin. (non-admin; upstream lets the administrator change `owner`) |
| `DownloadImageData` (deactivated) | 409 image is not active | 403 The requested image has been deactivated. Image data download is forbidden. (non-admin) |

## Counts

Derived by command:

- Registered routes: `RegisterRoutes` (`images.go`) **53** under `actual`, the **2**
  version routes (`GET /`, `GET /v2`) included, and **50** under `previous` (`cache/clean`,
  `cache/prune` and `cache/nodes/:id` are `actual`-only):
  `awk '/^func \(svc \*Service\) RegisterRoutes/,/^}/' internal/glance/images.go | grep -cE '^\s*[A-Za-z0-9_.()]*\b(GET|POST|PUT|PATCH|DELETE)\("'`
  → 53, three of them inside `if svc.release.Image.CacheMaintenance`. `rejectOtherMethods` adds 12
  `405` handlers on the three `actual`-only cache paths. They carry no rule and are not counted: the
  engine `glancePolicyEngine` builds serves 65 under `actual` (53 + 12) and 50 under `previous`.
- Every one of the 53 appears exactly once in the family tables above (checked against the test's
  copy of these tables by `TestGlanceRouteRecord`).
- Upstream rules: 58 API rules in 2026.1 and 62 in 2026.2, plus 5 helpers (`default`,
  `context_is_admin`, `service_api`, `metadef_default`, `metadef_admin`).
- Persona per route (53): `any` 16 (14 schemas, `info/import`, `info/stores`), `none` 2,
  `reader@*` 7 (`@own` 3, `@owner|consumer` 2, `@visible` 1, `@ns` 1), `member@*` 14 (`@owner` 12,
  `@visible` 1, `@consumer` 1), `admin` 13 (tasks 3, metadef writes 3, cache 7),
  `admin|service` 1.
