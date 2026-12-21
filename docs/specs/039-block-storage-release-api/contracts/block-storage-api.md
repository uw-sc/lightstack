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
`202`, `{"restore": {"backup_id": "…", "volume_id": "…", "volume_name": "…"}}` (today's answer of the
`restore` action). Policy `backup:restore` (after the backup lookup).

`POST /v3/backups/{backup_id}/action` with `{"restore": …}`:
`400` `{"badRequest": {"code": 400, "message": "There is no such action: restore. Verify the request body and Content-Type header and try again."}}`.

## Snapshot metadata

`POST /v3[/{project_id}]/snapshots/{snapshot_id}/metadata`, `PUT …/metadata/{key}` (R8). `400`,
`badRequest`, nothing stored:

| Request body | `message` |
|---|---|
| `{}` | `'metadata' is a required property` |
| `{"metadata": []}` | `Invalid input for field/attribute metadata. Value: []. [] is not of type 'object'` |
| `{"metadata": {"a/b": "x"}}` | `Invalid input for field/attribute metadata. Value: {"a/b":"x"}. "a/b" does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'` |
| `{"metadata": {"k": 1}}` | `Invalid input for field/attribute k. Value: 1. 1 is not of type 'string'` |
| `{"metadata": {"k": "<256 chars>"}}` | `Invalid input for field/attribute k. Value: "<…>". "<…>" is too long` |
| `{"meta": {}}` (PUT key) | `Invalid input for field/attribute meta. Value: {}. {} should be non-empty` |
| `{"meta": {"a": "1", "b": "2"}}` | `Invalid input for field/attribute meta. Value: {"a":"1","b":"2"}. {"a":"1","b":"2"} has too many properties` |

Values and keys are quoted as sent, in JSON (spec FR-014); the regex is upstream's literal.

## Quota usage overflow

Any request that reserves quota (volume create, `os-extend`, snapshot create, backup create, transfer
accept, `os-retype`) whose delta would push a resource's usage above `2147483647`, whatever its limit:

`413`, `Retry-After: 0`,
`{"overLimit": {"code": 413, "message": "Quota usage would overflow for resources: ['gigabytes']. The requested operation would exceed the maximum allowed value (2147483647) for quota tracking."}}`

## A create whose own undo failed (FR-015a)

No request or response changes; the create already answered its failure. Afterwards, within one sweep
interval (60 s) of the failed request, while the process keeps running:

- `GET /v3/volumes/{id}` (or `/snapshots/{id}`) → `404`;
- the project's `volumes`/`snapshots` and `gigabytes` usage no longer count it;
- a row an administrator reset out of `creating` first stays, with its backing.
