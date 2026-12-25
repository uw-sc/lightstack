# Research: Block Storage per release, and persona enforcement in every service

Feature: SPEC-039 (cloud-storage#677). Upstream evidence is in the spec's Context; the per-route
personas are in `contracts/*-policy.md`. This file records the design decisions.

## R1 — The role chain lives in the token

**Decision**: `internal/common` defines the chain once — `RoleAdmin`, `RoleManager`, `RoleMember`,
`RoleReader` — and `common.ImpliedRoles(assigned []string) []string`: the assigned roles in their
order, then every role a chain role implies that is not yet present, in chain order, each once.
Keystone applies it wherever a token's roles are produced:

- token issue, password and token methods (`internal/keystone/auth.go`, `readProjectScope`), so the
  JWT claims carry the expanded list;
- token validation (`applyLiveScope`, `auth.go`): the signed roles are replaced by the user's current
  assignments on the token's project, expanded, so every service reads the live chain and
  `GET /v3/auth/tokens` lists it. A project-scoped token whose user holds no role there any more is
  refused (`401`), as upstream's `_validate_project_scope`; upstream computes a token's roles from the
  assignments at every validation (`models/token_model.py` `roles`). Added by the second branch
  review (2026-12-25): the roles had been signed at issue and never re-read, so a removed role kept
  authorizing until the token expired;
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
`admin`/`member`/`reader` (`…03`–`…05`). The seed changes no schema; table count stays 78. The
feature's two schema changes (`rbac_policies.target_tenant`, `services`' unique key) are in plan.md's
*Summary*.

## R3 — One enforcer, one check vocabulary

**Decision**: `internal/common/policy.go` models upstream's check strings directly. A rule is a
disjunction of checks, as upstream's `… or …`; each check is a role the caller must hold and what of the
target it binds to:

```go
type Persona uint8 // Any, Reader, Member, Manager, Admin, Service — the role a check needs
type Match uint8   // bit set: Project, User, Domain, ManagedRole, Shared; None = 0 — what of the target it binds to

type Check struct{ Persona Persona; On Match }

type Rule struct {
    Name       string  // upstream's rule name, e.g. "volume:create"
    Checks     []Check // upstream's default; passes when any check passes; empty: nobody (`!`)
    Deprecated []Check // Block Storage: the deprecated default, OR'd in when NewDefaults is false
    Hide       bool    // refused: the service's not-found answer (upstream hides the resource)
    Show       *Rule   // refused: not-found unless the caller passes Show, else forbidden
}

type Target struct {
    Projects []string // the projects the rule binds to; one of them matching suffices
    User     string   // the user it binds to: the URL user, a credential's owner, a subject token's user
    Domain   string   // the domain it binds to (Identity)
    Role     string   // the target role's name (Identity get_role)
    Shared   bool     // the resource is shared or external (Network's `field:…:shared=True` clauses)
}

type Enforcer struct {
    NewDefaults bool                                          // upstream's enforce_new_defaults
    Forbidden   func(c *gin.Context, rules []Rule, failed int) // the service's 403
    NotFound    func(c *gin.Context, r Rule)                   // the service's 404 for a hidden resource
}

func AdminOr(checks ...Check) []Check                            // upstream's "admin or …"
func (e Enforcer) Allowed(c *gin.Context, r Rule, t Target) bool
func (e Enforcer) Authorize(c *gin.Context, t Target, rules ...Rule) bool
```

A check passes when the caller holds its persona — `Any` always, `Service` the `service` role, the
others the role itself (the chain is in the token, R1) — **and** every binding it sets holds (a
bit set, so one check can carry upstream's `role:X and A and B`): `None` always;
`Project` the caller's project is in `Projects`; `User` the caller's user is `User`; `Domain` the
caller's project's domain is `Domain`; `ManagedRole` `Role` is `manager`, `member` or `reader`; `Shared`
`Shared` is true. The administrator passes a rule only where a check says so (`AdminOr`), because
upstream writes "admin or" into almost every rule but not all (Identity's
`create_application_credential` is the user alone).

`Authorize` evaluates the rules in order, as upstream's controllers call them (a base rule, then its
attribute rules). At the first that fails it logs caller, project, rule and the checks required
(FR-005), aborts, and answers: `NotFound(c, r)` when `r.Hide`, or when `r.Show` is set and the
caller fails it; else `Forbidden(c, rules, i)`. Each service supplies the two renderers:

- Block Storage, Compute: `forbidden` envelope, `Policy doesn't allow <rules[i].Name> to be
  performed.`; Block Storage's `NotFound` is "Volume <id> could not be found." (`volume:get` has
  `Hide`).
- Network: `Forbidden` prints the whole left-nested match rule from every rule passed
  (`rule:<base>`, then `(… and rule:<base>:<attr>)`), not the failing part (contracts/network-policy.md
  §1.4); `NotFound` the bare pecan body. Shows carry `Hide`; updates, deletes and the four member
  actions carry `Show` (the resource's `get_*` rule).
- Image: `You are not authorized to complete <rule> action.`; `get_image` has `Hide`, writes carry
  `Show` = `get_image`.
- Identity: `You are not authorized to perform the requested action: <rule>.`

Every contract's notation translates to checks (data-model.md *Check*); no service needs logic of its own. FR-018:
Network's per-release `create_port` (both releases) and Gazpacho's `delete_port` are expressible as they stand
(contracts/network-policy.md §4); Hibiscus's `delete_port` adds a condition on the port's `device_owner`, which #676
adds as one more `Match` bit and `Target` field — the evaluator's shape does not change. Network's list filtering and
every `fatal=False` rule (response attributes) call `Allowed`.

**The caller's domain**: `readProjectScope` (`internal/keystone/auth.go`) reads the token project's
row joined with its domain and the user's role assignments on every validation, in one query; it
returns the project's `domain_id` and the roles, the claims carry the domain unserialised, and the auth
middleware stores it as `common.CallerDomainKey`. No new query.

**Rationale**: every upstream check string in the five contracts is a disjunction of
`role:X and <attribute>:%(target)s` terms; modelling that shape, not a list of named personas, keeps
one evaluator and puts every rule's meaning in data (FR-003, FR-010). `NewDefaults` is upstream's own
switch, so Block Storage's two releases are one table read two ways — no `api_version` conditional. The
two renderers are the only per-service code, and they hold upstream's texts.

**Alternatives**: a flat list of named personas (rejected: Identity's user-bound checks, Glance's
owner-or-consumer and Network's shared clauses each need a persona of their own, so the list grows per
service); a check-string interpreter (rejected: YAGNI — no operator policy files); one rule table per
release (rejected: duplicates 161 rules to change one switch); a single `Refusal func` (rejected: the
404-versus-403 decision would be re-implemented in three services).

## R4 — Where the check runs: at registration, or after the lookup

**Decision**: each service registers its routes through a thin wrapper that records the route's
rule and attaches a middleware:

Which of the two a rule is follows upstream, route by route (`contracts/*-policy.md`, column *When*) —
Block Storage alone checks type, extra-spec, QoS and transfer rules before its lookup.

- **before** rules (creates, lists, admin collections, anything upstream checks without a lookup):
  the middleware authorizes with `Target{Projects: [caller's project]}` and stops the request on
  refusal;
- **after-lookup** rules (by-id reads, updates, deletes, actions): the middleware stores the rule on
  the context; the handler calls `(*Router).Authorize(c, target, nil)` right after its existing visibility
  lookup — so an invisible resource still answers `404` first, as upstream — and the middleware logs
  an error if the handler returned without evaluating it;
- **unenforced** routes (version documents, token issue, `POST /v3/users/{id}/password`): recorded,
  never checked.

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

**Decision**: each service builds its `Enforcer.Forbidden` and `Enforcer.NotFound` (R3) from
upstream's exception texts and keeps upstream's refusal shape:

| Service | Refused | Message |
|---|---|---|
| Block Storage | `403` (after the lookup where upstream looks first: `404` first if not visible); a refused `volume:get` answers `404` "Volume <id> could not be found." (`volume/api.py:599-605`) | `Policy doesn't allow <rule> to be performed.` (`cinder/exception.py:165`) |
| Compute | same | `Policy doesn't allow <rule> to be performed.` (`nova/exception.py:209`) |
| Network | show → `404` "The resource could not be found."; update, delete, member action → `403` if the caller passes the show rule, else `404`; list → filtered, never refused; create → `403` | `<check> is disallowed by policy` (oslo.policy `PolicyNotAuthorized`), `<check>` being `str()` of neutron's match rule: `rule:<action>`, then one left-nested `(… and rule:<action>:<attr>)` per policy-enforced attribute explicitly set, in attribute-map order (`neutron/policy.py:200-250` `_build_match_rule`, oslo `_checks.py:170-172`); a refused show's `404` has the bare pecan body (`pecan_wsgi/hooks/policy_enforcement.py:196-207`) |
| Image | get refused → `404`; write refused → `403` if the caller passes `get_image`, else `404`; list → `403` | `You are not authorized to complete <rule> action.` (`glance/common/exception.py:109`) |
| Identity | `403` | `You are not authorized to perform the requested action: <rule>.` (`keystone/exception.py:395`) |

The renderers are R3's `Forbidden`/`NotFound`. Network's list filtering reuses the one place that already decides list
visibility (`internal/neutron/list_scope.go`, `projectScope`): a caller who fails the reader persona keeps the
shared/external clauses and loses the own-project clause. Every existing Lightstack-only refusal text
(`common/authz.go`, `common/project.go:98`, `nova/quotas.go:137,189`, `nova/tenant_usage.go:57`,
`nova/advanced_actions.go:575,1305`) and the three Network texts that do not match the composition (`ports.go:941`,
`floatingip.go:231`, `router_gateway.go:87`) become upstream's.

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
object; `BackupAction` stops dispatching `restore`.

All four Block Storage action routes answer as upstream's `wsgi` dispatcher does before any lookup or
policy (FR-013a): a body that is not JSON or whose length is not 1 `400` "Malformed request body"
(`api/openstack/wsgi.py:575-577`), a keyless one-element body (array, string, number, boolean, null)
`404`, an empty body or one without Content-Type "There is no such action: None. …"
(`wsgi.py:724-731`), an unknown key `400` "There is no such action: <key>. Verify the
request body and Content-Type header and try again." (`wsgi.py:862-865`) — the `restore` key on
`…/backups/{id}/action` among them. One shared helper, `common.Router`'s `actionKey` behind
`POSTActions`, gives these answers for every service, in place of today's "unknown action".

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

`<field>` is the last path element; `<value>` is a string bare and anything else in JSON, as SPEC-037
FR-010 decided (`common.FieldSchemaMessage`); quoted keys are Python's `repr`, as jsonschema writes
them (`common.PythonRepr`).
Nothing is written on refusal.

Create merges into the stored metadata (`delete=False`, `api/v3/snapshot_metadata.py` `create`);
replace-all, `PUT …/metadata` (`update_all`, the create schema, `delete=True`), is served too, flat and
project-scoped, under `volume:update_snapshot_metadata`, which upstream's volume API checks for both
(T085). The key update answers "Request body and URI mismatch" (`400`) after the schema when the URI's
key is not in `meta`. Upstream's create schema carries a stray `'type': 'object'` inside `properties`,
so a body with a top-level `"type"` key crashes jsonschema and answers `500`; Lightstack treats it as
any other extra top-level key, which the schema allows (`additionalProperties: True`). Python's `$`
also matches before a final newline, so upstream accepts a key ending in `\n`; Go's does not, and
Lightstack refuses it.

**Rationale**: the agent report's "Additional properties are not allowed" was wrong for this schema:
`additionalProperties` with `patternProperties` present yields "does not match any of the regexes"
(`jsonschema/_keywords.py:46-53`, 4.26.0).

## R9 — Quota usage overflow

**Decision**: `checkLockedCinderQuota` (`internal/cinder/quotas.go:425`) checks, before the limit and
for unlimited quotas too, that `in_use + delta ≤ 2147483647` for every resource in the request; else
`413` `overLimit` "Quota usage would overflow for resources: ['gigabytes']. The requested operation
would exceed the maximum allowed value (2147483647) for quota tracking." (resource names in upstream's
list rendering, sorted as `sorted(overflows)` sorts them). The routes are those that reserve
`gigabytes`, `backup_gigabytes`, `snapshots` or `volumes`: volume create, `os-extend`, snapshot create,
backup create, transfer accept, manage volume, manage snapshot and restore into a new volume.
`os-retype` is not one: upstream's retype reserves only the per-type quotas
(`get_volume_type_reservation`, `reserve_vol_type_only=True`), which Lightstack does not track, so it
also never names `gigabytes___DEFAULT__` where upstream may (T085).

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
  silently; FR-017a reverses that, and `CLAUDE.md`'s project-isolation text changes with it. The
  query's filters are checked first (`serverListFilter`), as upstream's `query_schema` runs before the
  rule: `?all_tenants=1&changes-since=garbage` is `400` for every caller.
- `GET /os-migrations`: a manager passes with `project_id` equal to the token's project; without it,
  or for another project, `403` naming `os_compute_api:os-migrations:index:all_projects`. Host fields
  (`source_node`, `dest_node`, …) are nulled in `/os-migrations` and omitted per server for anyone
  but an administrator (`index:host`, non-fatal).
- A migration body naming `host` checks `…:migrate:host` / `…:migrate_live:host` **instead of** the
  base rule (`migrate_server.py:58-63,113-118`).
- Zero-disk flavor and external-network refusals keep their own upstream messages ("Only
  volume-backed servers are allowed for flavors with zero disk.", "It is not allowed to create an
  interface on external network <id>"). A resize of an image-backed server from a flavor with disk
  onto one without never reaches the rule: upstream raises `CannotResizeDisk` first, `400` "Server
  disk was unable to be resized because: Resize to zero disk flavor is not allowed." for every caller
  (`compute/api.py:4366-4376`).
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
1. **A shared hold set.** Image's counted `writeHolds` (`internal/glance/inflight.go`) moves to `internal/reservation`
   as `Holds` (`Hold(id) (release func())`, `Held(id) bool`, and Image's `WithUnheld(ids, fn)`, which checks and resets
   under the lock because a retry may claim the same image again), and Image uses it; Cinder's `Service` gets one for
   its creates. `provisionVolume` and `provisionSnapshot` take the hold first, before the reserving transaction, and
   `defer` its release, so it outlives the undo.
2. **A second statement per kind in `SweepInterruptedReservations`.** Read this process's own
   `creating` rows on this node (`reserved_by = node AND reserved_owner = self`); skip the held ids;
   for the rest run the request's own removal, `abandonVolume` / `abandonSnapshot` — `DELETE … WHERE
   id = $1 AND status = 'creating'`, then the backing (`cephClient.DeleteVolume` / `DeleteSnapshot`)
   unless a row reset meanwhile survives, which keeps it. The id is the key and a row's reservation
   never changes, so the read's `reserved_owner = self` needs no second compare in the DELETE.
3. **Order makes it safe.** The hold is taken before the row exists and released after the request's
   last write, so a row read by the sweep and not held belongs to a request that has finished; a
   finalised row fails the compare-and-set. A create's id is new to its request, so no later request
   can hold it again: Cinder needs no `WithUnheld`, whose lock would also hold every request's hold
   across the backing's removal.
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
the shared type. One case runs the real `local` backing (`storage.NewCephClient("local", …)` with
`paths.SetBase(t.TempDir())`): the sweep removes the volume's file.

## R13 — What stays out

- **Body validation before authorization.** Several Cinder admin actions validate the body before
  the policy upstream (schema decorators); Lightstack's existing admin checks run before binding
  (SPEC-020 FR-020). In Block Storage, outside the action dispatcher (FR-013a), the snapshot-metadata,
  size, `os-extend` and restore schemas, the order of `400` against `403` stays as today — an existing
  difference for the epic's bug ticket. Compute, Identity and Image check bodies first, as upstream:
  Compute every server action's body and its list filters (`internal/nova/action_schema.go`,
  `serverListFilter`, second branch review).
- **Unscoped tokens** carry no roles: only checks with persona `Any` bound to `None` or `User` pass
  them, as upstream's checks do.
- **Node tokens** (`RegisterNodeRoutes`) and the metadata service are not in any route record.
- **Placement** is unchanged; its enforcer arrives with #679 using `Service`.
- **Network's Hibiscus `create_port`/`delete_port`** (#676) are expressible as Rules with owner
  personas; not registered here.
