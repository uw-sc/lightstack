# Data model: SPEC-039

No table is added. Two change: `rbac_policies.target_tenant` holds text on both backends
(`varchar(255)` on PostgreSQL, where it was `uuid`; SQLite gains the 255-character CHECK), and
`services` loses its unique key on (`type`, `name`), as upstream's table has none. One row is seeded;
everything else is in-process.

## Role (table `roles`, existing)

| id | name | seeded by |
|---|---|---|
| `…0003` | `admin` | baseline `001` |
| `…0004` | `member` | baseline `001` |
| `…0005` | `reader` | baseline `001` |
| `…0006` | `manager` | **new** fragment `677-seed-manager-role`, only when no role named `manager` exists (R2) |

`roles.name` is unique. The down migration deletes `…0006` only.

## RBAC policy (table `rbac_policies`, existing)

| Column | Before | After |
|---|---|---|
| `target_tenant` | `uuid` (PostgreSQL), text (SQLite) | `varchar(255)` (PostgreSQL), text with a 255-character CHECK (SQLite) — a project id or the wildcard `*` |

Fragment `677-rbac-target-tenant-string`, one per backend; the SQLite one rebuilds the table.

## Service (table `services`, existing)

| Constraint | Before | After |
|---|---|---|
| `UNIQUE (type, name)` | present | dropped: two services of one type may both be nameless, as upstream's `service` table allows |

Fragment `677-services-no-unique-key`, one per backend; the SQLite one rebuilds the table with foreign
keys off (`endpoints` references `services`). Its down migration is refused while two services share a
type and a name.

## Role chain (code, `internal/common`)

`admin` → `manager` → `member` → `reader`. Fixed. A token's roles are its assigned roles plus every
role they imply, each once, assigned first, then implied in chain order (R1). The assigned roles are
read at issue and again at every validation, so they are always the user's current assignments on the
token's project; a project-scoped token with none left is refused (`401`). Examples:

| Assigned | Token roles |
|---|---|
| `reader` | `reader` |
| `member` | `member`, `reader` |
| `manager` | `manager`, `member`, `reader` |
| `admin` | `admin`, `manager`, `member`, `reader` |
| `heat_stack_owner` | `heat_stack_owner` |
| `heat_stack_owner`, `member` | `heat_stack_owner`, `member`, `reader` |

Role assignments (`role_assignments`) and their listings are unchanged: assigned roles only.

## Check (code, `common.Check`: `Persona` × `Match`)

A check passes when the caller holds its persona **and** every binding it sets holds (`Match` is a
bit set; `None` = 0) (R3).

| Persona | Caller holds |
|---|---|
| `Any` | nothing (authenticated) |
| `Reader` / `Member` / `Manager` / `Admin` | that role (the chain is in the token) |
| `Service` | `service` |

| Match | Holds when |
|---|---|
| `None` | always |
| `Project` | the caller's project is one of `Target.Projects` |
| `User` | the caller's user is `Target.User` |
| `Domain` | the caller's project's domain (`common.CallerDomainKey`) is `Target.Domain` |
| `ManagedRole` | `Target.Role` is `manager`, `member` or `reader` |
| `Shared` | `Target.Shared` |

Each contract's notation, as checks (`AdminOr(…)` prepends `{Admin, None}`):

| Contract notation | Checks |
|---|---|
| any (Block Storage, Compute, Identity, Image), `none` (Network) | `{Any, None}` |
| reader / member / manager on the resource's project (every service) | `AdminOr({Reader\|Member\|Manager, Project})` |
| owner (Block Storage `admin_or_owner`), Network `default`, Identity `project` | `AdminOr({Any, Project})` |
| admin | `AdminOr()` |
| service (Compute, Network) | `AdminOr({Service, None})` |
| Compute self, Identity `self`, `owner`, `subject` | `AdminOr({Any, User})` |
| Identity `self+member`, `owner+member` | `AdminOr({Member, User})` |
| Identity `create_application_credential` (the user alone) | `{Any, User}` |
| Identity `domain-of-project` | `AdminOr({Any, Domain})` |
| Identity `manager:role-name` | `AdminOr({Manager, ManagedRole})` |
| Identity `validate_token` | `AdminOr({Service, None}, {Any, User})` |
| Network `reader*` (any project) | `AdminOr({Reader, None})` |
| Network `X(net)`, `X(sg)`, `X(parent)` | `AdminOr({X, Project})`, `Target.Projects` = the network's, group's or parent's project |
| Network `+shared`, `+external` | one more check `{Any, Shared}` |
| Image `reader@own` | `AdminOr({Reader, Project})`, target the caller's project |
| Image `reader@visible`, `member@visible` | `AdminOr({Reader\|Member, Project}, {Reader\|Member, Shared})`, `Projects` = [owner, consumer], `Shared` = any visibility but `private`, after the visibility lookup |
| Image `member@owner` | `AdminOr({Member, Project})`, `Projects` = [owner] |
| Image `member@consumer` | `AdminOr({Member, Project})`, `Projects` = [the consumer] |
| Image `reader@owner\|consumer` | `AdminOr({Reader, Project})`, `Projects` = [owner, consumer] |
| Image `reader@ns` | `AdminOr({Reader, Project}, {Reader, Shared})`, `Shared` = the namespace is public (upstream `role:reader and (project_id or public)`) |
| Image `admin\|service` | `AdminOr({Service, None})` |
| nobody (`!`) | none |

## Target (code, `common.Target`)

| Field | Set from |
|---|---|
| `Projects` | the resource's project, or the related project the rule names (network, security group, parent, image owner and consumer, a quota's path project); `before` rules: the caller's project |
| `User` | the URL user, the looked-up credential's owner, the subject token's user |
| `Domain` | the domain in the path |
| `Role` | the looked-up role's name |
| `Shared` | the network is shared or external; the namespace is public |
| `ShowOn` | the target a refused rule's `Show` is decided on when the resource's read rule binds more than the write's (Network's `update_port` binds the port's project, `get_port` also its network's); nil: the target itself |

## Rule (code, `common.Rule`)

| Field | Meaning |
|---|---|
| `Name` | upstream's rule name; refusals name it |
| `Checks` | upstream's default: passes when any check passes; empty: nobody |
| `Deprecated` | upstream's deprecated default (Block Storage only) |
| `Hide` | a refusal answers the service's not-found (Cinder `volume:get`, Network shows, Image `get_image`) |
| `Show` | a refusal answers not-found unless the caller passes `Show`, else forbidden (Network updates, deletes and member actions; Image writes; Image's metadef namespace and resource-type lists, whose `Show` is the hidden `get_metadef_namespace`) |
| `Required` | the checks a refusal's log names when `Checks` were decided on another target and hold for everyone or no one (Network's port attributes); nil: `Checks` |

Evaluation: `Checks`, or — when the enforcer's `NewDefaults` is false — `Checks` OR `Deprecated`.

## Enforcer (code, `common.Enforcer`)

| Field | Meaning |
|---|---|
| `NewDefaults` | upstream's `enforce_new_defaults`: Block Storage reads the entry's flag; every other service `true` |
| `Forbidden(c, rules, failed)` | the service's `403`, from upstream's text; Network prints the whole match rule |
| `NotFound(c, rule)` | the service's `404` for a hidden resource |
| `NoSuchAction(key)` | the service's text for an `…/action` body naming an action its route does not serve; a router registering an action route needs it |
| `ActionsNeedContentType` | Block Storage's dispatcher: an empty body, or one sent without a `Content-Type`, names `None` |

## Route record (code, per service)

| Field | Meaning |
|---|---|
| method, path | as registered with gin |
| rule, or action table | the rule; for `…/action` routes, action key → rule |
| when | `before` (checked by the middleware), `after-lookup` (checked by the handler after its visibility lookup), `filtered` (a list: never refused, the handler filters by the rule through `Enforcer.Filter`) or `unenforced` (recorded, never checked); an `after-lookup` or `filtered` handler that answers success without consulting its rule is logged |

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
