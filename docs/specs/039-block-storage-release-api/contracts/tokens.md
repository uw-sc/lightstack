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

## `POST /v3/s3tokens`, `POST /v3/ec2tokens`

The `roles` they render follow the same expansion.

## Unchanged

- `GET /v3/role_assignments`, `GET /v3/projects/{p}/users/{u}/roles` and the other assignment
  listings: assigned roles only.
- Unscoped tokens: no roles.
- No implied-role API (`/v3/roles/{prior}/implies/…`, `/v3/role_inferences`): unrouted.

## Seeded roles

`GET /v3/roles` lists `admin`, `manager`, `member`, `reader` on a fresh database (plus any an
operator created).
