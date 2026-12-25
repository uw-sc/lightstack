# Contract: Block Storage API changes other than personas

Personas per route: `block-storage-policy.md`. Both values unless stated.

## Version documents

`GET /` and `GET /v3` keep their shape (their `300` status and `versions` list are existing gaps,
spec Assumptions). Values:

```json
{"id": "v3.0", "status": "CURRENT", "version": "3.71", "min_version": "3.0",
 "updated": "2023-08-31T00:00:00Z", …}
```

## Removed routes → `404`

| Method | Path |
|---|---|
| `PATCH` | `/v3/volumes/{volume_id}`, `/v3/{project_id}/volumes/{volume_id}` |
| `PATCH` | `/v3/snapshots/{snapshot_id}`, `/v3/{project_id}/snapshots/{snapshot_id}` |
| `GET`, `PUT`, `DELETE` | `/v3[/{project_id}]/quota-sets/{project_id}` |
| `GET` | `/v3[/{project_id}]/quota-sets/{project_id}/defaults` |

Body: Lightstack's not-found envelope, as for any unrouted path. Block Storage answers no `405`: a
method a path does not serve answers `404`, as upstream (R7).

## Backup restore

`POST /v3/backups/{backup_id}/restore` — added.

```json
{"restore": {"volume_id": "…", "name": "…"}}
```
`202`, upstream's `restore_summary` (`api/views/backups.py`):
`{"restore": {"backup_id": "…", "volume_id": "…", "volume_name": "…"}}`. `volume_name` is the restored
volume's name: the target's own with `volume_id`, else `name`, else `restore_backup_<backup_id>`
(`backup/api.py` restore); a new volume's description is `auto-created_from_restore_from_backup`.
Policy `backup:restore` (after the backup lookup).

The body is checked first, against upstream's schema (`api/schemas/backups.py` restore), first error
first; `400` `badRequest`, nothing restored or created:

| Request body | `message` |
|---|---|
| not JSON, or empty | `Malformed request body` |
| `[]` | `[] is not of type 'object'` |
| `{"restore": 1}` | `Invalid input for field/attribute restore. Value: 1. 1 is not of type 'object', 'null'` |
| `{"restore": {"name": 1}}` | `Invalid input for field/attribute name. Value: 1. 1 is not of type 'string', 'null'` |
| `{"restore": {"name": "<256 chars>"}}` | `Invalid input for field/attribute name. Value: <…>. "<…>" is too long` |
| `{"restore": {"volume_id": "abc"}}` | `Invalid input for field/attribute volume_id. Value: abc. "abc" is not valid under any of the given schemas` |
| `{"restore": {"volume_id": "…", "force": true}}` | `Invalid input for field/attribute restore. Value: {"volume_id": "…", "force": true}. Additional properties are not allowed ('force' was unexpected)` |
| `{}` | `'restore' is a required property` |
| `{"restore": {}, "x": 1}` | `Additional properties are not allowed ('x' was unexpected)` |

After `Value:` a string appears bare, as Python's `str` prints it, and any other value in JSON on one
line with Python's separators (`, `, `: `); the unexpected keys are Python's repr, as jsonschema
writes them, as for snapshot metadata (FR-014);
several unexpected keys are named sorted, with `were`.

After the lookups and the policy, upstream's restore checks, `400` `badRequest`: a backup not
`available` "Invalid backup: Backup status must be available"; a target volume not `available`
"Invalid volume: Volume to be restored to must be available"; a target smaller than the backup
"Invalid volume: volume size <n> is too small to restore backup of size <m>.". An administrator
restoring another project's backup into a new volume creates it in the administrator's project.

`POST /v3/backups/{backup_id}/action` with `{"restore": …}`:
`400` `{"badRequest": {"code": 400, "message": "There is no such action: restore. Verify the request body and Content-Type header and try again."}}`.
Lightstack serves no backup action (upstream's are the administrators' `os-reset_status` and
`os-force_delete`), so every key answers so.

## Snapshot metadata

`POST /v3[/{project_id}]/snapshots/{snapshot_id}/metadata` (merges into the stored metadata),
`PUT …/metadata` (replaces it, the create's schema; added) and `PUT …/metadata/{key}` (R8). `400`,
`badRequest`, nothing stored:

| Request body | `message` |
|---|---|
| `{}` | `'metadata' is a required property` |
| `{"metadata": []}` | `Invalid input for field/attribute metadata. Value: []. [] is not of type 'object'` |
| `{"metadata": {"a/b": "x"}}` | `Invalid input for field/attribute metadata. Value: {"a/b": "x"}. 'a/b' does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'` |
| `{"metadata": {"k": 1}}` | `Invalid input for field/attribute k. Value: 1. 1 is not of type 'string'` |
| `{"metadata": {"k": "<256 chars>"}}` | `Invalid input for field/attribute k. Value: <…>. "<…>" is too long` |
| `{"meta": {}}` (PUT key) | `Invalid input for field/attribute meta. Value: {}. {} should be non-empty` |
| `{"meta": {"a": "1", "b": "2"}}` | `Invalid input for field/attribute meta. Value: {"a": "1", "b": "2"}. {"a": "1", "b": "2"} has too many properties` |

After `Value:` a string appears bare and any other value in JSON on one line with Python's
separators (`, `, `: `); keys are Python's repr, as jsonschema writes them (spec FR-014); the regex
is upstream's literal. After the schema, `PUT …/metadata/{key}` whose `meta` does not name the
URI's key answers `400` "Request body and URI mismatch".

`GET` and `DELETE …/metadata/{key}` for a key the snapshot does not hold answer `404` `itemNotFound`
"Snapshot <id> has no metadata with key <key>."; a delete answers `200` with no body (it answered `204`).

A top-level `"type"` key beside `metadata` is ignored like any other extra key. Upstream's create
schema lists `'type': 'object'` among its properties, so jsonschema fails on such a body and upstream
answers `500`; Lightstack does not reproduce that.

## Volume metadata

`POST /v3[/{project_id}]/volumes/{volume_id}/metadata` merges, as upstream's create
(`api/v3/volume_metadata.py:76-82`, `delete=False`): the body's keys are set, the volume's other keys
kept, and `200` answers the volume's whole metadata afterwards (it replaced the metadata with the
body's).

`GET` and `DELETE …/metadata/{key}` for a key the volume does not hold answer `404` `itemNotFound`
"Volume <id> has no metadata with key <key>."; a delete answers `200` with no body (it answered `204`),
as the snapshot twin.

## Volume types a request names

A volume create's `volume_type` and `os-retype`'s `new_type` are looked up as upstream's
`volume_types.get_volume_type` / `get_volume_type_by_name`: every type for an administrator, else the
public types and those granted to the caller's project. Anything else answers `404` `itemNotFound`,
by name "Volume type with name <name> could not be found.", by id "Volume type <id> could not be
found."; `os-retype` no longer creates a public type of the name it is given. The volume stores the
type's name, also when the request named it by id.

## Request size

Every Block Storage request, both values: a body larger than 114688 bytes (oslo's
`max_request_body_size`) answers `413` `requestEntityTooLarge` — "Request is too large. Larger than
max_request_body_size (%s)." before authentication when its `Content-Length` is over the limit (the
`%s` literal, as upstream's reaches clients), else "Request is too large. Larger than 114688." once
more arrives, after authentication.

## Times

Every time a Block Storage body renders is UTC, `2026-12-22T12:03:13.000000`, whatever the host's
zone.

## Quota usage overflow

Any request that reserves quota (volume create, `os-extend`, snapshot create, backup create, transfer
accept, manage volume, manage snapshot, restore into a new volume) whose delta would push a resource's
usage above `2147483647`, whatever its limit, checked before the limit:

`413`, `Retry-After: 0`,
`{"overLimit": {"code": 413, "message": "Quota usage would overflow for resources: ['gigabytes']. The requested operation would exceed the maximum allowed value (2147483647) for quota tracking."}}`

Several resources would be named sorted, as upstream sorts them. Lightstack has no per-type
quotas, so the message names `gigabytes` alone where upstream may also name `gigabytes___DEFAULT__`.
`os-retype` is no such request: upstream's retype reserves only the per-type quotas. The check
compares without adding, so no requested amount wraps the sum. A boot from a new volume refused so
reaches the compute service as a quota refusal of its first resource, which compute answers as its
own quota `403`.

A volume create's `size` or `os-extend`'s `new_size` above `2147483647` never reaches the quota; it
is refused by the size schema below.

## Volume size schema

A volume create's `size` and `os-extend`'s body are checked as upstream's schemas check them
(`api/schemas/volumes.py` create, `api/schemas/volume_actions.py` extend; `parameter_types.volume_size`:
`integer` or `string` — create adds `null` —, pattern `^[0-9]+$`, minimum 1, maximum `2147483647`; a
string converted to its number before the bounds, `validators.py` `_SchemaValidator`), both values,
first error first, before the lookup and the policy. `400` `badRequest`, nothing changed:

| Request body | `message` |
|---|---|
| `{"volume": {"size": 1.5}}` | `Invalid input for field/attribute size. Value: 1.5. 1.5 is not of type 'integer', 'string', 'null'` |
| `{"volume": {"size": "abc"}}` | `Invalid input for field/attribute size. Value: abc. "abc" does not match '^[0-9]+$'` |
| `{"volume": {"size": "00"}}` | `Invalid input for field/attribute size. Value: 00. 0 is less than the minimum of 1` |
| `{"volume": {"size": 2147483648}}` | `Invalid input for field/attribute size. Value: 2147483648. 2147483648 is greater than the maximum of 2147483647` |
| `{"volume": {}}`, `{"volume": {"size": null}}` | `Invalid input received: Volume size 'None' must be an integer and greater than 0` (after the policy; `create_volume.py` `_extract_size`) |
| `{"os-extend": 1}` | `Invalid input for field/attribute os-extend. Value: 1. 1 is not of type 'object'` |
| `{"os-extend": {"new_size": null}}` | `Invalid input for field/attribute new_size. Value: null. null is not of type 'integer', 'string'` |
| `{"os-extend": {}}` | `Invalid input for field/attribute os-extend. Value: {}. 'new_size' is a required property` |
| `{"os-extend": {"new_size": 2, "x": 1}}` | `Invalid input for field/attribute os-extend. Value: {"new_size": 2, "x": 1}. Additional properties are not allowed ('x' was unexpected)` |

Values are rendered as for snapshot metadata (FR-014); the number in a bound's message is the
converted integer as Python writes it (`"00"` → `0`).

## A create whose own undo failed (FR-015a)

No request or response changes; the create already answered its failure. Afterwards, within one sweep
interval (60 s) of the failed request, while the process keeps running:

- `GET /v3/volumes/{id}` (or `/snapshots/{id}`) → `404`;
- the project's `volumes`/`snapshots` and `gigabytes` usage no longer count it;
- a row an administrator reset out of `creating` first stays, with its backing.

## Action routes (FR-013a)

`POST …/volumes/{id}/action`, `…/snapshots/{id}/action`, `…/types/{id}/action`,
`…/backups/{id}/action`, both values, before the lookup and the policy:

| Body | Answer |
|---|---|
| not a JSON object with exactly one key: two or more keys, `{}`, not JSON | `400` `{"badRequest": {"code": 400, "message": "Malformed request body"}}` |
| keyless, of length one: a one-element array, a one-character string, a number, `true`, `false`, `null` | `404` `{"itemNotFound": {"code": 404, "message": "The resource could not be found."}}` |
| one key the route does not serve | `400` `{"badRequest": {"code": 400, "message": "There is no such action: <key>. Verify the request body and Content-Type header and try again."}}` |
| empty, or sent without `Content-Type` | `400` `{"badRequest": {"code": 400, "message": "There is no such action: None. Verify the request body and Content-Type header and try again."}}` |

The check lives in the shared route wrapper (`common.Router.POSTActions`) and applies to every
service's action routes, each with its service's text for an unserved key (`Enforcer.NoSuchAction`);
no handler sees a body without its action's rule, and Block Storage's handlers keep no answer of their
own for such a body.
