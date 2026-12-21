# Research: Block Storage per release, and persona enforcement in every service

Feature: SPEC-039 (cloud-storage#677). Upstream evidence is in the spec's Context; the per-route
personas are in `contracts/*-policy.md`. This file records the design decisions.

## R1 — The role chain lives in the token

**Decision**: `internal/common` defines the chain once — `RoleAdmin`, `RoleManager`, `RoleMember`,
`RoleReader` — and `common.ImpliedRoles(assigned []string) []string`: the assigned roles in their
order, then every role a chain role implies that is not yet present, in chain order, each once.
Keystone applies it wherever a token's roles are produced:

- token issue, password and token methods (`internal/keystone/auth.go`, the two role queries at ~368
  and ~577), so the JWT claims carry the expanded list;
- token validation (`auth.go` ~835, the live role re-read), so `GET /v3/auth/tokens` lists it;
- the s3/ec2 token bodies (`s3tokens.go` ~278), which render the same roles;
- application credentials created without `roles` take the creator's token roles — already expanded,
  as upstream's are.

Every service reads `roles` from the claims (`middleware.AuthMiddleware`), so every check sees the
chain with no change outside Keystone. Role assignments and their listings stay as assigned.

**Rationale**: upstream Keystone expands implied roles into the token (`keystone/cmd/bootstrap.py`
creates admin → manager → member → reader); Horizon and other clients read the token's roles against
their own policy copies, so a member's token must say `reader`. The chain is fixed: Lightstack serves
no implied-role API.

**Alternatives**: expansion inside the persona check only (rejected in clarification, Q1); a database
table of implications (rejected: no API to change it, so a table would hold a constant).

## R2 — Seeding `manager`

**Decision**: one fragment pair, `make migration-fragment TICKET=677 NAME=seed-manager-role`:
`INSERT INTO roles (id, name, created_at) SELECT '00000000-0000-0000-0000-000000000006', 'manager',
now() WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = 'manager')`. Down deletes that id only.

**Rationale**: `roles.name` is unique and `internal/common/roles.go` documents that operators create
`manager` themselves today; the guarded insert keeps their row. The next free fixed id after
`admin`/`member`/`reader` (`…03`–`…05`). No schema change; table count stays 78.

## R3 — One enforcer, one persona vocabulary

**Decision**: `internal/common/policy.go`:

```go
type Persona uint8 // Any, Reader, Member, Manager, Admin, Service, Owner, Nobody

type Rule struct {
    Name       string   // upstream's rule name, e.g. "volume:create"
    Persona    Persona  // the new default
    Deprecated *Persona // the deprecated default, if upstream has one (Block Storage)
}

type Enforcer struct {
    NewDefaults bool                     // false: Persona OR Deprecated (upstream's enforce_new_defaults)
    Refusal     func(rule string) string // the service's upstream message
}

func (e Enforcer) Allowed(c *gin.Context, r Rule, project string) bool
func (e Enforcer) Authorize(c *gin.Context, r Rule, project string) bool // refuses: 403, log
```

`Allowed` evaluates: Any → true; Admin → `role:admin`; Reader/Member/Manager → admin, or the role
**and** `project` equal to the caller's project (`sameProjectID`); Service → `service` or admin;
Owner → admin, or `project` equal to the caller's (any role — `admin_or_owner`); Nobody → false.
With `NewDefaults` false and a deprecated persona, the rule passes when either does.

`RequireAdmin` becomes `Authorize` with an admin rule; its callers move (FR-003).

**Rationale**: every upstream check string in scope reduces to one of these eight shapes once the
chain is in the token (`contracts/*-policy.md`). `NewDefaults` is upstream's own switch, so Block
Storage's two releases are one table read two ways (FR-010) — no `api_version` conditional.

**Alternatives**: a check-string interpreter (rejected: YAGNI — no operator policy files); one
persona table per release (rejected: duplicates 155 rules to change one switch).

## R4 — Where the check runs: at registration, or after the lookup

**Decision**: each service registers its routes through a thin wrapper that records the route's
rule and attaches a middleware:

Which of the two a rule is follows upstream, route by route (`contracts/*-policy.md`, column *When*) —
Block Storage alone checks type, extra-spec, QoS and transfer rules before its lookup.

- **before** rules (creates, lists, admin collections, anything upstream checks without a lookup):
  the middleware authorizes against the caller's project and stops the request on refusal;
- **after-lookup** rules (by-id reads, updates, deletes, actions): the middleware stores the rule on
  the context; the handler calls `svc.authorize(c, project)` right after its existing visibility
  lookup — so an invisible resource still answers `404` first, as upstream — and the middleware logs
  an error if the handler returned without evaluating it.

Action routes carry an action table instead of one rule; the middleware reads the single top-level
key of the body (and restores the body) so the handler's `authorize` picks the action's rule. Nova's
server actions keep their dispatch table; `ServerAction` authorizes once after `resolveServerOr404`
and before `recordInstanceAction` (`handlers.go:2745`), so a refused action leaves no history entry —
today a refused `evacuate` or `os-resetState` is recorded. Where upstream checks before the lookup
(Nova's three `os-get*Console` actions, `remote_consoles.py:48,81,122`), the rule is `before`.

**Rationale**: upstream checks most by-id rules after fetching the resource (Cinder `volume_api.get`,
Nova `common.get_instance`, Glance's `ImageAPIPolicy` on the fetched image, Neutron `_item`). A
middleware alone would answer `403` where upstream answers `404`; a probe per resource family would
duplicate every lookup. Lightstack's lookups are already project-filtered with the administrator
override (`common.OwnerOrAdmin`, `targetInstance`), so after a successful lookup the target project
is the caller's, or the caller is an administrator.

**Alternatives**: persona checks inline in every handler (rejected: no single place, nothing tells a
missing check from an intended one); the route table enforcing everything up front (rejected: wrong
`404`/`403` order).

## R5 — Refusal shape and message per service

**Decision**: each service builds its `Enforcer.Refusal` from upstream's exception text and keeps
upstream's refusal shape:

| Service | Refused | Message |
|---|---|---|
| Block Storage | `403` (after the lookup where upstream looks first: `404` first if not visible); a refused `volume:get` answers `404` "Volume <id> could not be found." (`volume/api.py:599-605`) | `Policy doesn't allow <rule> to be performed.` (`cinder/exception.py:165`) |
| Compute | same | `Policy doesn't allow <rule> to be performed.` (`nova/exception.py:209`) |
| Network | show → `404` "The resource could not be found."; update, delete, member action → `403` if the caller passes the show rule, else `404`; list → filtered, never refused; create → `403` | `<check> is disallowed by policy` (oslo.policy `PolicyNotAuthorized`), `<check>` being `str()` of neutron's match rule: `rule:<action>`, then one left-nested `(… and rule:<action>:<attr>)` per policy-enforced attribute explicitly set, in attribute-map order (`neutron/policy.py:200-250` `_build_match_rule`, oslo `_checks.py:170-172`); a refused show's `404` has the bare pecan body (`pecan_wsgi/hooks/policy_enforcement.py:196-207`) |
| Image | get refused → `404`; write refused → `403` if the caller passes `get_image`, else `404`; list → `403` | `You are not authorized to complete <rule> action.` (`glance/common/exception.py:109`) |
| Identity | `403` | `You are not authorized to perform the requested action: <rule>.` (`keystone/exception.py:395`) |

Network's list filtering reuses the one place that already decides list visibility
(`internal/neutron/list_scope.go`, `projectScope`): a caller who fails the reader persona keeps the
shared/external clauses and loses the own-project clause. Every existing Lightstack-only refusal
text (`common/authz.go`, `common/project.go:98`, `nova/quotas.go:137,189`, `nova/tenant_usage.go:57`,
`nova/advanced_actions.go:575,1305`) and the three Network texts that do not match the composition
(`ports.go:941`, `floatingip.go:231`, `router_gateway.go:87`) become upstream's.

**Rationale**: FR-005 and its clarification; the shapes are read from `neutron/api/v2/base.py`
(225–240, 385–400, 580–598), `glance/api/v2/policy.py` (177–200, 246–254, 339–354).

## R6 — Block Storage: two readings of one table

**Decision**: `apiversion.BlockStorage` becomes `struct { Version; EnforceNewDefaults bool }`, `true`
in `actual`, `false` in `previous`; Cinder's `Enforcer.NewDefaults` reads it. The Cinder table
(`internal/cinder/policy.go`) holds each upstream rule with its new and deprecated persona as
upstream writes them (`contracts/block-storage-policy.md`). Other services' rules carry no deprecated
persona and their enforcers set `NewDefaults: true` (their upstream enforces new defaults in both
releases).

**Rationale**: upstream's single difference between the releases is that switch
(`cinder/policy.py`); modelling the switch, not its results, keeps one table (FR-010).

## R7 — Lightstack-only Block Storage paths

**Decision**: the 4 `PATCH` routes and 8 `quota-sets` routes are not registered. Cinder's engine
stops answering `405` (`HandleMethodNotAllowed = false` in `createCinderServer`), so any method or path
upstream does not route answers `404`, as upstream's `routes` mapper does (`oslo_service` `Router` →
`HTTPNotFound`). `POST /v3/backups/{id}/restore` routes to `RestoreBackup` with the body's `restore`
object; `BackupAction` stops dispatching `restore` and answers `400` "There is no such action:
restore. Verify the request body and Content-Type header and try again."

**Rationale**: upstream Cinder never answers `405` (no `HTTPMethodNotAllowed` in its router); keeping
gin's `405` would make the removed `PATCH` answer differently from upstream. Other services keep
their `405`s (Image's are upstream's, SPEC-038).

## R8 — Snapshot metadata schema (Gazpacho)

**Decision**: create (`POST …/metadata`) and key update (`PUT …/metadata/{key}`) validate in
upstream's order (jsonschema 4.26.0, pinned by `upper-constraints` for both releases; Cinder calls the
validator's `validate`, which raises the first error of `iter_errors`, schema keywords in source
order):

| Body | Message (after "Invalid input for field/attribute <field>. Value: <value>. " where a field applies) |
|---|---|
| no `metadata` / `meta` | `'metadata' is a required property` (no prefix) |
| `metadata` not an object | `<value> is not of type 'object'` |
| a key outside `^[a-zA-Z0-9-_:. ]{1,255}$` | `<keys> does not match any of the regexes: '^[a-zA-Z0-9-_:. ]{1,255}$'` (`do` for several; keys sorted) |
| a non-string value | `<value> is not of type 'string'` |
| a value over 255 | `<value> is too long` |
| `meta` empty / two keys | `<value> should be non-empty` / `<value> has too many properties` |

`<field>` is the last path element; `<value>` and quoted keys are rendered as the client sent them, in
JSON, as SPEC-037 FR-010 decided — Python's `repr` is not emulated. Nothing is written on refusal.

**Rationale**: the agent report's "Additional properties are not allowed" was wrong for this schema:
`additionalProperties` with `patternProperties` present yields "does not match any of the regexes"
(`jsonschema/_keywords.py:46-53`, 4.26.0).

## R9 — Quota usage overflow

**Decision**: `checkLockedCinderQuota` (`internal/cinder/quotas.go:425`) checks, before the limit and
for unlimited quotas too, that `in_use + delta ≤ 2147483647` for every resource in the request; else
`413` `overLimit` "Quota usage would overflow for resources: ['gigabytes']. The requested operation
would exceed the maximum allowed value (2147483647) for quota tracking." (resource names in upstream's
list rendering, request order).

**Rationale**: Gazpacho's `quota_reserve` (`db/sqlalchemy/api.py:1712-1735`); Lightstack sums usage
live inside the locked transaction, so the check is one comparison where the sum is already known.

## R10 — Test callers get a role

**Decision**: every package's in-process test caller helper sets `roles` to `member, reader` (the
expanded member) when a test names none. Tests that assert non-admin behaviour keep working; tests of
a reader or an operator-defined role set them explicitly.

**Rationale**: 116 test files set roles directly; their helpers (e.g. `nova/testrouter_test.go`
`testAuthMiddleware`) leave `roles` empty when no header is given, which under enforcement means
"no role" — refused everywhere. A default in the helper is one change per package instead of one per
test.

## R11 — Exhaustive persona test (FR-019a)

**Decision**: per service, `policy_routes_test.go`:

1. builds the service's router as production does and lists `engine.Routes()`;
2. compares it with the registration wrapper's record — a route without a rule, or a rule without a
   route, fails;
3. seeds one resource per family in project P (stub mode, `LIGHTSTACK_TEST_DB_URL`);
4. for each route (each action key for action routes) × caller {reader, member, manager, admin,
   operator-role-only} × entry {`actual`, `previous`}: substitutes the seeded ids, sends the request,
   and asserts **refused** (the persona's refusal shape and exact message, R5) or **allowed** (any
   answer that is not the refusal).

**Rationale**: "100% of routes" (SC-002, SC-003) needs a mechanical check; the record makes a missing
rule a build failure. Contract tests (FR-019) then prove the real client path per family.

## R12 — Contract-test users

**Decision**: `test/contract/helpers.go` gains `CallerClients(t, roles ...string)`: as the admin, it
creates a user with a random name and password on the test project, assigns the named role, issues a
token through gophercloud and returns the service clients; `t.Cleanup` deletes the user. One user per
persona per package run.

**Rationale**: the suite authenticates as the seeded `admin` only today (`SetupOpenStackClient`);
gophercloud v1.14.1 has `identity/v3/users.Create` and `roles.Assign`.

## R14 — Compute sub-rules that change behaviour callers see

**Decision**, as `contracts/compute-policy.md` records:
- `all_tenants` from a non-administrator: `403` naming `os_compute_api:servers:index:get_all_tenants`
  (or `detail:`), checked fatally upstream (`servers.py:306-310`). SPEC-023 chose to ignore it
  silently; FR-017a reverses that, and `CLAUDE.md`'s project-isolation text changes with it.
- `GET /os-migrations`: a manager passes with `project_id` equal to the token's project; without it,
  or for another project, `403` naming `os_compute_api:os-migrations:index:all_projects`. Host fields
  (`source_node`, `dest_node`, …) are nulled in `/os-migrations` and omitted per server for anyone
  but an administrator (`index:host`, non-fatal).
- A migration body naming `host` checks `…:migrate:host` / `…:migrate_live:host` **instead of** the
  base rule (`migrate_server.py:58-63,113-118`).
- Zero-disk flavor and external-network refusals keep their own upstream messages ("Only
  volume-backed servers are allowed for flavors with zero disk.", "It is not allowed to create an
  interface on external network <id>").
- Server tags: upstream resolves the server without the project scope (`server_tags.py:36`), so
  another project's server answers `403`, not `404`.

**Rationale**: FR-017a (clarification: every field-level and sub-rule to upstream). Rules on fields
Lightstack does not accept (`forced_host`, `requested_destination`, `unlock_override`, …) are not
implemented.

## R15 — Network member actions upstream does not police

**Finding**: upstream's pecan stack returns before evaluating policy for member actions
(`pecan_wsgi/hooks/policy_enforcement.py:89-90`; `controllers/resource.py:217-231` calls the plugin
directly), so `add_router_interface`, `remove_router_interface`, `add_subports` and
`remove_subports` — rules upstream defines as member — are gated only by the plugin's project-scoped
lookup: a reader of the project may run them. Parent-owner rules (port forwardings, QoS rules) need
`ext_parent_*` keys only the legacy controller sets (`api/v2/base.py:798-828`); how the served stack
resolves them was not established from source.

**Decision** (user, 2026-12-21): enforce the defined rules (member of the router's or trunk's
project), as `contracts/network-policy.md` records: `404` when the caller cannot see the resource, then
`403` "rule:<rule> is disallowed by policy" — the legacy controller's order (`api/v2/base.py:224-271`).
Matching the served stack would leave readers able to change routing — the attack the rule exists to
stop, left open by a gap in upstream's implementation of it. That is Article I's security ground:
constitution v2.2.0 adds register entry 9, recorded as spec FR-017b. Narrow: four action keys on two
resources. Never silent: `403` naming the rule.

**Alternative rejected**: follow the served behaviour (any role on the project). It needs no
amendment, but it leaves a reader able to attach and detach router interfaces and trunk subports.

## R16 — A create whose own undo fails (FR-015a)

**Finding**: verified in the code. `provisionVolume` (`volumes.go:519`, used by `CreateVolume` and
Compute's boot from a new volume) and `provisionSnapshot` (`:1923`) reserve a `creating` row, build
the backing, then finalise; on failure `abandonVolume`/`abandonSnapshot` delete the row
(`:603-638`). When that DELETE fails it is logged, the backing is removed anyway, and the row stays
`creating` with `reserved_owner` = this process. `SweepInterruptedReservations` excludes
`reserved_owner = self` (`sweep.go:39-48`), so nothing corrects it while the process lives. No other
Cinder path holds a transitional status (extend, retype, reimage, attach, backup create and restore,
transfer write their end state in one statement; `awaiting-transfer` is a stable state).

**Decision**:
1. **A shared hold set.** Image's counted `writeHolds` (`internal/glance/inflight.go`) moves to
   `internal/reservation` as `Holds` (`Hold(id) (release func())`, `Held(id) bool`), and Image uses
   it; Cinder's `Service` gets one for its creates. `provisionVolume` and `provisionSnapshot` take the
   hold first, before the reserving transaction, and `defer` its release, so it outlives the undo.
2. **A second statement per kind in `SweepInterruptedReservations`.** Read this process's own
   `creating` rows on this node (`reserved_by = node AND reserved_owner = self`); skip the held ids;
   for the rest run the request's own removal — `DELETE … WHERE id = $1 AND status = 'creating' AND
   reserved_owner = $self`, and, when it removed a row, the backing (`cephClient.DeleteVolume` /
   `DeleteSnapshot`). A row the DELETE misses keeps its backing, as `abandon*` does.
3. **Order makes it safe.** The hold is taken before the row exists and released after the request's
   last write, so a row read by the sweep and not held belongs to a request that has finished; a
   finalised row fails the compare-and-set.
4. `abandonVolume`'s comment ("stays creating until this node's next start sweeps it") changes with it.

**Rationale**: constitution Article II, the reservation exception's fourth limit as refined
2026-12-21: the pass "completes that removal, compare-and-set, and never touches a reservation a
request still holds". For Cinder the undo is a removal, so the sweep removes. Image already does the
same with `queued`. One hold type for both services (no copy).

**Alternatives considered**: set the leftover to `error` (as the stopped-owner sweep does) — the user
could then delete it, but a volume would appear that the client's create was told had failed, still
counting against quota until someone deletes it, and the constitution's clause says to complete the
removal. Shorten the busy timeout or retry the DELETE inline — narrows the window, never closes it
(an outage outlasts any retry).

**Tests first (RED)**, both backends: hold the row's write lock past the wait and call
`abandonVolume` → row still `creating`; sweep with no hold → row and backing gone; with a hold → row
untouched; a row reset to `error` meanwhile → untouched, backing kept; same for snapshots;
`reservation.Holds` counted (two holds, one release, still held); Image's sweep tests stay green on
the shared type.

## R13 — What stays out

- **Body validation before authorization.** Several Cinder admin actions validate the body before
  the policy upstream (schema decorators); Lightstack's existing admin checks run before binding
  (SPEC-020 FR-020). The order of `400` against `403` stays as today — an existing difference for the
  epic's bug ticket.
- **Unscoped tokens** carry no roles: every persona but Any/Self refuses them, as upstream's checks do.
- **Node tokens** (`RegisterNodeRoutes`) and the metadata service are not in any route record.
- **Placement** is unchanged; its enforcer arrives with #679 using `Service`.
- **Network's Hibiscus `create_port`/`delete_port`** (#676) are expressible as Rules with owner
  personas; not registered here.
