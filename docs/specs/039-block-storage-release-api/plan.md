# Implementation Plan: Block Storage — API of the actual and previous OpenStack release, and reader enforcement

**Branch**: `feature/677` | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)
**Input**: Feature specification from `docs/specs/039-block-storage-release-api/spec.md`
(cobaltcore-dev/cloud-storage#677, epic #672)

## Summary

Lightstack's roles start meaning what they mean upstream, in every service, and Block Storage reads
its two releases' policy defaults from one table:

1. **The chain in the token.** `admin` → `manager` → `member` → `reader`, fixed, in `internal/common`.
   Keystone expands a token's roles at issue, validation and in the s3/ec2 bodies; `manager` is
   seeded (R1, R2).
2. **One enforcer.** `common.Persona`, `common.Rule` (upstream's name, new and deprecated persona),
   `common.Enforcer` (`NewDefaults`, the service's refusal message). `RequireAdmin` folds into it
   (R3).
3. **Rules at registration.** Each service registers its routes through a wrapper that records the
   route's rule (or action table) and checks it: up front for creates, lists and admin collections;
   after the handler's existing visibility lookup for by-id routes, so `404` still comes first (R4).
4. **Upstream's refusals.** Each service's message and shape: `403` with Cinder's/Nova's/Keystone's
   text; Network's `404` hiding and list filtering with the composed `rule:` string; Image's `404`
   hiding (R5).
5. **Block Storage per release.** `apiversion.BlockStorage{Version; EnforceNewDefaults}` — `true` for
   `actual`, `false` for `previous`; Cinder's table holds upstream's new and deprecated defaults;
   `updated` becomes `2023-08-31T00:00:00Z` (R6). The admin-only gaps close, `PATCH` and `quota-sets`
   go, restore moves to `…/restore`, Cinder stops answering `405` (R7), snapshot metadata is checked by
   upstream's schema (R8), quota usage cannot overflow (R9). A create whose own undo fails is
   completed by the same process's next sweep, once no request holds it (R16).
6. **Every persona row elsewhere.** Compute, Network, Image and Identity get their route tables and
   field-level rules from `contracts/*-policy.md` (FR-016, FR-017, FR-017a). Several change what
   callers see today: a non-admin's `all_tenants` is refused (R14), Identity opens project and domain
   show to members, closes self-service user update, and requires a caller token on token validation
   and revocation; Image answers `403` (not `404`) for a visible image the caller may not change.
7. **Verification.** One exhaustive in-process test per service over every registered route and
   action key, four personas plus an operator-defined role, both values (R11); contract tests per
   family with real users per persona (R12); test helpers default to a member caller (R10).

**Size**:
- `common`: `policy.go` (Persona, Rule, Enforcer, route record), chain constants and `ImpliedRoles`
  in `roles.go`; `authz.go`'s `RequireAdmin` removed after its callers move;
- `apiversion`: `BlockStorage` type, the flag in both entries, `Updated`;
- `keystone`: role expansion at 3 sites + s3/ec2 bodies; EC2 credential member rule; route table;
- `cinder`, `nova`, `neutron`, `glance`: a `policy.go` each (rules, route table, refusal); route
  registration through the wrapper; one `authorize` call after each by-id lookup; Cinder's
  restore/PATCH/quota-sets/schema/overflow changes;
- `reservation`: `Holds` (Image's counted hold set, moved); Cinder holds its creates and sweeps its
  own leftovers (R16);
- one migration fragment pair (seed `manager`);
- one exhaustive test per service, the per-family contract tests, the test-helper defaults;
- docs: compatibility report, `UPGRADING.md`, `CLAUDE.md`.

No new module, no new setting, no schema change.

## Technical Context

**Language/Version**: Go 1.27.3 (`go.mod`). Markdown.
**Primary Dependencies**: gin v1.12.0 (`Engine.Routes()` for the route record check;
`HandleMethodNotAllowed`); `internal/database` over pgx and `modernc.org/sqlite`; gophercloud v1.14.1
for contract tests (`identity/v3/users`, `roles.Assign`, `blockstorage/v3/backups.RestoreFromBackup`
or a raw request). **No new module.**
**Storage**: PostgreSQL or SQLite. One fragment pair seeds `manager` (guarded insert); no schema
change, table count stays 78.
**Testing**: `go test` on both backends via `LIGHTSTACK_TEST_DB_URL`; per-release tests iterate
`apiversiontest.Entries`; contract tests read the selected entry, CI runs each contract job per value
(SPEC-036).
**Target Platform**: Linux server; everything is stub-mode testable.
**Project Type**: single Go binary (web service).
**Performance Goals**: no new query on any request path. The persona check reads the context; the
action peek reads a body the handler reads anyway (bounded by the existing body limit).
**Constraints**:
- no `api_version` conditional in a handler (FR-010): Cinder reads `EnforceNewDefaults` once, in its
  enforcer;
- one persona implementation (FR-003, SC-004): services hold tables and messages, never logic;
- upstream's `404`-before-`403` order kept (R4);
- SQL inside `TestSQLConstructs`' set (the guarded `INSERT … SELECT … WHERE NOT EXISTS`).

**Scale/Scope**:
- routes under a rule, each checked once against `RegisterRoutes` by command (`contracts/*-policy.md`):
  Block Storage 143 + 16 action keys (+1 route added, 12 removed), Compute 77 + 34 server actions + 6
  other action keys, Network 104, Image 51 (+2 version routes), Identity 66 (+ `GET /`);
- new, production:
  - `internal/common/policy.go`;
  - `internal/{cinder,nova,neutron,glance,keystone}/policy.go` — the rule tables, route records and
    refusal formatters;
  - `migrations/next/<ts>-677-seed-manager-role.{postgres,sqlite}.{up,down}.sql`;
- changed, production:
  - `internal/common/roles.go` (chain, `ImpliedRoles`), `authz.go` (`RequireAdmin` removed),
    `project.go:98` (message);
  - `internal/apiversion/{apiversion.go,table.go}`;
  - `internal/keystone/{auth.go,s3tokens.go,ec2_credentials.go,handlers.go,…}` — expansion, EC2
    member rule, admin checks onto the enforcer;
  - `internal/cinder/{volumes.go,backups.go,quotas.go,qos_specs.go,volume_types.go,volume_type_access.go,manage.go,transfers.go,groups.go}`
    — registration, `authorize` after lookups, restore route, schema, overflow, admin gaps;
  - `internal/nova/{handlers.go,authz.go,diagnostics.go,migrations.go,advanced_actions.go,flavors.go,aggregates.go,quotas.go,tenant_usage.go,…}`;
  - `internal/neutron/{network.go,list_scope.go,ports.go,floatingip.go,router_gateway.go,agents.go,network_ip_availability.go,qos*.go,metering*.go,…}`;
  - `internal/glance/{images.go,import.go,metadefs.go,tasks.go,cache.go,stores.go}`;
  - `cmd/lightstack/main.go` — Cinder engine without `405`;
- new, tests: `internal/common/policy_test.go`, `roles_test.go` (chain);
  `internal/<svc>/policy_routes_test.go` ×5; `internal/cinder/{snapshot_metadata_schema,quota_overflow,restore_route}_test.go`;
  `internal/keystone/implied_roles_test.go`; `test/contract/<svc>/personas_test.go` ×5,
  `test/contract/cinder/release_paths_test.go`;
- changed, tests: each package's test-caller helper (R10); `internal/apiversion` tests and
  `apiversiontest`; contract helpers (`CallerClients`); `test/quick_test.sh` (personas smoke);
- docs: `docs/compatibility/OPENSTACK_COMPATIBILITY_REPORT.md`, `docs/UPGRADING.md`, `CLAUDE.md`.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Article / gate | Verdict | Note |
|---|---|---|
| I. API compatibility (two newest releases, `api_version`) | PASS | Every persona, refusal shape and message is upstream's for its release, read from source (`contracts/*-policy.md`). Block Storage's release difference is upstream's single switch. Removed paths (`PATCH`, `quota-sets`, restore via `…/action`) were never upstream's. One rendering difference carries no client contract: a schema refusal quotes the offending value as sent, in JSON, where Python would `repr` it — SPEC-037 FR-010's precedent, recorded as FR-014. **One recorded divergence (R15)**: upstream's served Network stack never evaluates the member-action rules it defines (router interfaces, trunk subports), so a reader may run them; Lightstack enforces the defined rule under the security ground — register entry 9 (constitution v2.2.0), spec FR-017b, four action keys, `403` naming the rule. |
| II. Synchronous operations | PASS | No new external work. The check runs inside the request. The sweep's own-leftover removal (R16) is the reservation exception's fourth limit as refined 2026-12-21: stateless, it reads the records and the process's hold set, accepts no work, and touches no held reservation. |
| III. Fail-fast | PASS | No dependency, no retry; a refusal answers at once. |
| IV. Multi-mode | PASS | Everything works and is tested in stub mode. |
| V. Project isolation | PASS | Strengthened: a role now limits what a project member may do. The administrative overrides are unchanged (FR-006); the persona's project is the one the existing visibility lookups already produce. |
| VI. Single binary | PASS | No new artefact or module. |
| Forbidden patterns | PASS | No queue, worker or global handle; tables are package-level constants, the release flag arrives by constructor. |
| Security | PASS | Closes write access for readers in every service and the admin-only gaps (FR-011, FR-017). Tokens carry more roles, never more than the chain implies. |
| Test-first (NON-NEGOTIABLE) | PASS | RED in order, each phase closed by the user's review of the test strategy: chain and enforcer; token expansion and seed; Block Storage table under both values; each service's exhaustive route test (fails for every reader write today); Block Storage paths, schema and overflow; contract tests per persona. |
| Database rules | PASS | One fragment pair, guarded insert, up and down on both backends (`TestMigrationsRoundTrip`, `TestSchemaParity`). |
| Governance | PASS | Amendment v2.2.0 (MINOR): register entry 9 for FR-017b, approved by the user 2026-12-21. `docs/UPGRADING.md` states the client-visible changes (FR-021). |

**Post-design re-check**: unchanged. The design adds one shared file, one table file per service, a
type in `apiversion` and a seed row. Every refusal comes from `common.Enforcer`; services provide
data (rules, routes, message format) only.

## Project Structure

### Documentation (this feature)

```text
docs/specs/039-block-storage-release-api/
├── spec.md
├── plan.md              # this file
├── research.md          # R1–R13
├── data-model.md        # roles, chain, persona, rule, route record, entry
├── quickstart.md        # manual verification, both values
├── contracts/
│   ├── block-storage-policy.md   # every Block Storage route and action → rule → persona per value
│   ├── compute-policy.md
│   ├── network-policy.md
│   ├── image-policy.md
│   ├── identity-policy.md
│   ├── block-storage-api.md      # versions, removed/added paths, schema, overflow
│   └── tokens.md                 # roles in token bodies
├── checklists/
│   └── requirements.md
└── tasks.md             # next phase
```

### Source Code (repository root)

```text
internal/common/
├── roles.go       # + RoleMember, RoleReader; roleChain; ImpliedRoles
├── policy.go      # NEW — Persona, Rule, Enforcer{NewDefaults, Refusal}; Allowed, Authorize;
│                  #   Route record; Register(r, method, path, rule|actions, when, handler)
└── authz.go       # RequireAdmin removed once its callers use Enforcer

internal/apiversion/   # BlockStorage{Version; EnforceNewDefaults}; table: true/false; Updated

internal/keystone/     # ImpliedRoles at issue (auth.go), validation (auth.go), s3/ec2 bodies;
                       #   policy.go: route table; EC2 credential create/delete member

internal/cinder/       # policy.go: ~155 rules (new + deprecated persona), route table, actions;
                       #   restore route; snapshot metadata schema; overflow in checkLockedCinderQuota
internal/nova/         # policy.go: rules, route table, action personas; sub-rules in create/list/migrate
internal/neutron/      # policy.go: rules, route table, composed refusal; list_scope reader clause;
                       #   field-level rules through the enforcer
internal/glance/       # policy.go: rules, route table, 404 hiding; visibility rules;
                       #   inflight.go removed — writeHolds → reservation.Holds
internal/reservation/  # holds.go NEW — Holds{Hold, Held}, counted (R16)
internal/cinder/sweep.go   # + own-leftover removal per kind, skipping held ids (R16)

cmd/lightstack/main.go # Cinder engine: HandleMethodNotAllowed = false

migrations/next/<ts>-677-seed-manager-role.{postgres,sqlite}.{up,down}.sql   # NEW

test/contract/
├── helpers.go                 # + CallerClients(t, role)
└── <svc>/personas_test.go     # NEW ×5; cinder/release_paths_test.go NEW
```

**Structure Decision**: the existing single-binary layout. Each service gets one `policy.go` holding
its data — rules, routes, message — so FR-010's "one place per service" is a file; the logic is
`common/policy.go` alone.

## Design notes

**Registration** (R4), Cinder as the example:
```go
p := common.Routes(r, svc.enforcer)                 // records every route
p.POST("/v3/volumes", ruleVolumeCreate, common.Before, svc.CreateVolume)
p.DELETE("/v3/volumes/:id", ruleVolumeDelete, common.AfterLookup, svc.DeleteVolume)
p.POSTActions("/v3/volumes/:id/action", volumeActions, svc.VolumeAction)
// handler, after its visibility lookup:
if !svc.authorize(c, volumeProject) { return }
```
`svc.authorize(c, project)` = `svc.enforcer.Authorize(c, common.RouteRule(c), project)`, where
`RouteRule` returns the route's rule, or the action's for action routes (the middleware stored the
body's top-level key). After the handler, the middleware logs an error when an after-lookup rule was
never evaluated.

**Block Storage table** (R6):
```go
var ruleVolumeCreate = common.Rule{Name: "volume:create", Persona: common.Member, Deprecated: any}
var ruleVolumeGet    = common.Rule{Name: "volume:get", Persona: common.Reader, Deprecated: owner}
var ruleResetStatus  = common.Rule{Name: "volume_extension:volume_admin_actions:reset_status", Persona: common.Admin}
enforcer := common.Enforcer{NewDefaults: release.BlockStorage.EnforceNewDefaults,
                            Refusal: common.PolicyDoesntAllow}
```

**Network refusal** (R5): `neutronRefusal(action string, attrs []string) string` renders
`rule:<action>` or `(rule:<action> and rule:<action>:<a> …)`; field-level checks pass the attributes
set in the request, in upstream's attribute order (`contracts/network-policy.md`).

**Token expansion** (R1): after each role query, `roles = common.ImpliedRoles(roles)`. Every token
body renders a role's name as its `id` today, so the implied roles need no lookup.

**Quota overflow** (R9): inside the existing locked transaction, before the limit comparison:
`if usage+delta > math.MaxInt32 { return quotaOverflow(resources) }`.

**Own leftovers** (R16):
```go
func (svc *Service) provisionVolume(ctx context.Context, spec volumeSpec) (bool, error) {
    defer svc.creates.Hold(spec.ID)()   // before the reservation, released after the undo
    …
}
// sweep, per kind: rows of this node and this owner still creating, not held → the request's removal
for _, id := range ownCreating { if !svc.creates.Held(id) { svc.removeLeftoverVolume(ctx, id) } }
```

**Snapshot metadata** (R8): `validateSnapshotMetadata(body map[string]any, member string)` returns the
first error in upstream's keyword order: required, type, patternProperties/additionalProperties per
key (sorted), value type, `maxLength`, then `minProperties`/`maxProperties` for `meta`.

## Decisions taken after planning (2026-12-21)

1. **R15 — Network member actions**: enforce the defined member rules — spec FR-017b, constitution
   v2.2.0 register entry 9 (security ground).
2. **R14 — `all_tenants`**: a non-administrator is refused `403`, as upstream; SPEC-023's silent ignore
   ends, and FR-006 and `CLAUDE.md` say so.
3. **Identity rows** (FR-017): user update becomes administrator-only; token validation and revocation
   require a caller token; project and domain show open to their members. All as upstream.
4. **Cinder create leftovers** (FR-015a, R16): a create whose own undo fails is completed by the
   same process's sweep once no request holds it — the row deleted, its backing removed. Needs
   SPEC-038's refined Article II limit 4 and its hold set: the branch must sit on SPEC-038's
   final commit before implementation.

## Complexity Tracking

No violations to justify. The one divergence (FR-017b) meets Article I's four limits and is register entry 9.
