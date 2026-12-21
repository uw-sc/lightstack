# Data model: SPEC-039

No table is added or changed. One row is seeded; everything else is in-process.

## Role (table `roles`, existing)

| id | name | seeded by |
|---|---|---|
| `…0003` | `admin` | baseline `001` |
| `…0004` | `member` | baseline `001` |
| `…0005` | `reader` | baseline `001` |
| `…0006` | `manager` | **new** fragment `677-seed-manager-role`, only when no role named `manager` exists (R2) |

`roles.name` is unique. The down migration deletes `…0006` only.

## Role chain (code, `internal/common`)

`admin` → `manager` → `member` → `reader`. Fixed. A token's roles are its assigned roles plus every
role they imply, each once, assigned first, then implied in chain order (R1):

| Assigned | Token roles |
|---|---|
| `reader` | `reader` |
| `member` | `member`, `reader` |
| `manager` | `manager`, `member`, `reader` |
| `admin` | `admin`, `manager`, `member`, `reader` |
| `heat_stack_owner` | `heat_stack_owner` |
| `heat_stack_owner`, `member` | `heat_stack_owner`, `member`, `reader` |

Role assignments (`role_assignments`) and their listings are unchanged: assigned roles only.

## Persona (code, `common.Persona`)

| Persona | Passes when |
|---|---|
| Any | always (authenticated) |
| Reader / Member / Manager | caller holds `admin`, or holds the role **and** the rule's project is the caller's |
| Admin | caller holds `admin` |
| Service | caller holds `service` or `admin` |
| Owner | caller holds `admin`, or the rule's project is the caller's (any role) — upstream's `admin_or_owner` |
| Nobody | never |

The rule's project is the target resource's project, or the related project the rule names (network
owner, security-group owner, parent resource, image member, a quota's named project).

## Rule (code, `common.Rule`)

| Field | Meaning |
|---|---|
| `Name` | upstream's rule name; the refusal message names it |
| `Persona` | the new default |
| `Deprecated` | the deprecated default, where upstream has one (Block Storage only) |

Evaluation: `Persona`, or — when the enforcer's `NewDefaults` is false — `Persona` OR `Deprecated`.

## Route record (code, per service)

| Field | Meaning |
|---|---|
| method, path | as registered with gin |
| rule, or action table | the rule; for `…/action` routes, action key → rule |
| when | `before` (checked by the middleware) or `after-lookup` (checked by the handler after its visibility lookup) |

The exhaustive test (R11) compares the records with `engine.Routes()`.

## Version table entry (Block Storage)

| Field | `actual` | `previous` |
|---|---|---|
| `ID`, `Status` | `v3.0`, `CURRENT` | same |
| `Min`, `Max` | `3.0`, `3.71` | same |
| `Updated` | `2023-08-31T00:00:00Z` (was `2021-04-07T00:00:00Z`) | same |
| `EnforceNewDefaults` | `true` | `false` |

The shared values stay written once (`blockStorage` in `table.go`); only the flag differs.

## Snapshot metadata (table `snapshot_metadata`, existing)

Unchanged. Writes are now refused before storage when a key or value breaks the schema (R8), so no
key over 255 characters reaches the column and no `500` results.

## Quota usage (computed, existing)

Unchanged. A request whose delta would push a resource's live usage above `2147483647` is refused
before the limit check (R9).

## Create hold (in-process, `reservation.Holds`)

A counted set of the volume and snapshot ids a request of this process is creating. Taken before the
reserving transaction, released when the request returns, after its undo (R16). Not persisted.

| Row (`volumes` / `snapshots`) | Held | Sweep |
|---|---|---|
| `creating`, `reserved_owner` = a stopped owner | — | `error` (unchanged) |
| `creating`, `reserved_owner` = this process | yes | untouched |
| `creating`, `reserved_owner` = this process | no | deleted (compare-and-set), backing removed |
| any other status | — | untouched |
