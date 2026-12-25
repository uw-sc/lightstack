# Contract: token roles carry the role chain

Both values. Applies to every token body Lightstack renders and to the JWT claims (R1).

## `POST /v3/auth/tokens` (project-scoped), `GET /v3/auth/tokens`

A user assigned only `member` on the project:

```json
{"token": {"roles": [{"id": "member", "name": "member"}, {"id": "reader", "name": "reader"}], …}}
```

An administrator (assigned `admin`): `admin`, `manager`, `member`, `reader`. A user assigned only an
operator-defined role: that role alone. Each role appears once. Every token body renders a role's
name as its `id` today (upstream renders the role's UUID); implied roles follow the same form — the
`id` is an existing gap for the epic's bug ticket.

The assigned roles are read at issue and again at every validation — the claims every service reads
included — so they are the user's current assignments on the token's project, as upstream's token model
computes them (`models/token_model.py` `roles`). A removed assignment is gone from the next request; a
new one is there. A project-scoped token whose user holds no role on its project any more is refused,
as upstream's `_validate_project_scope`: `401` to every service and to a re-scope, `404` "Could not find
token: requested." on `GET /v3/auth/tokens`.

## `POST /v3/s3tokens`, `POST /v3/ec2tokens`

The `roles` they render follow the same expansion, read from the credential user's current assignments
on the credential's project; a project or domain that is disabled or deleted, or no role left there,
answers `401`.

## Unchanged

- `GET /v3/role_assignments`, `GET /v3/projects/{p}/users/{u}/roles` and the other assignment
  listings: assigned roles only.
- Unscoped tokens: no roles.
- No implied-role API (`/v3/roles/{prior}/implies/…`, `/v3/role_inferences`): unrouted.

## Seeded roles

`GET /v3/roles` lists `admin`, `manager`, `member`, `reader` on a fresh database (plus any an
operator created).
