---

description: "Task list for SPEC-039: Block Storage per OpenStack release, and reader enforcement"
---

# Tasks: Block Storage — API of the actual and previous OpenStack release, and reader enforcement

**Input**: `docs/specs/039-block-storage-release-api/` — plan.md, spec.md, research.md (R1–R16),
data-model.md, contracts/ (`block-storage-policy.md`, `compute-policy.md`, `network-policy.md`,
`image-policy.md`, `identity-policy.md`, `block-storage-api.md`, `tokens.md`), quickstart.md
**Prerequisites**: the branch sits on SPEC-038's final commit (`18aea63`): `internal/reservation`,
`internal/glance/inflight.go` and constitution Article II's refined fourth limit are present.
Constitution v2.2.0 (register entry 9, FR-017b) is applied on this branch.

**Tests**: mandatory. Constitution test-first (NON-NEGOTIABLE), FR-019, FR-019a, FR-020. Every phase
with tests runs: RED tests → confirm they fail for the right reason → **approval gate** (the user
reviews the test strategy, constitution workflow step 2) → implementation → green.

**Test commands** (used throughout):
- PostgreSQL: `make db-up`, then
  `LIGHTSTACK_TEST_DB_URL='postgres://lightstack:secret@localhost:5432/lightstack?sslmode=disable' go test -p 1 ./internal/...`
- SQLite: `LIGHTSTACK_TEST_DB_URL='sqlite:///tmp/ls-test/t.db' go test -p 1 ./internal/...`
- Per-release unit tests iterate `apiversiontest.Entries(t)` (`internal/apiversion/apiversiontest/document.go:82`)
  or `apiversion.Select(apiversion.Actual)` / `Select(apiversion.Previous)`.
- Contract tests read the selected entry from `apiversion.Select(os.Getenv("LIGHTSTACK_API_VERSION"))`
  (as `test/contract/version_table_test.go` does); run them once per value against a server started
  with that value: `LIGHTSTACK_API_VERSION=<value> ./bin/lightstack --config /tmp/ls.yaml`, then
  `go test -p 1 ./test/contract/...`.

**Personas and rules come from the contracts, never from memory.** Every rule name, persona, *When*
column (`before` / `after-lookup`), refusal shape and message a task writes is copied from the
contract file it names.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: parallelizable (different file, no dependency on an incomplete task)
- **[Story]**: US1–US7 (US4a included) from spec.md

---

## Phase 1: Setup

**Purpose**: a known baseline on the right base.

- [X] T001 Confirm the base: `git log --oneline -2` shows `18aea63` under the branch's commit;
  `internal/glance/inflight.go` exists; `.specify/memory/constitution.md` contains "removal itself
  failed" and register entry 9. Stop and tell the user if any is missing
- [X] T002 Run both test commands, `go vet ./...` and `make lint` on the untouched branch; write every
  failure that predates this feature to `/tmp/issue-677/baseline.txt`, so later phases are judged
  against it (seeded-project tests are flaky without `-p 1`)

---

## Phase 2: Foundational (blocking for every story)

**Purpose**: the role chain in tokens and the `manager` seed (R1, R2, FR-007, FR-007a); the one
persona check and the route wrapper (R3, R4, FR-003, FR-004); the Block Storage entry type (R6,
FR-001, FR-002); test callers with a role (R10); the shared exhaustive-test harness (R11) and the
contract caller helper (R12).

**⚠️ CRITICAL**: no story can start until this phase is complete.

### Tests (RED first)

- [X] T003 [P] RED: in `internal/common/roles_test.go`, add `TestImpliedRoles`, one case per row of
  data-model.md *Role chain*: `[reader]`, `[member]`, `[manager]`, `[admin]`, `[heat_stack_owner]`,
  `[heat_stack_owner member]` → the listed token roles, in that order; plus `nil` → empty, duplicates
  in the input appear once, and `[reader admin]` → `[reader admin manager member]` (assigned first,
  then implied in chain order). Also assert `RoleMember == "member"` and `RoleReader == "reader"`
- [X] T004 [P] RED: create `internal/common/policy_test.go` (no database), cases from data-model.md
  *Check*, *Target*, *Rule* and *Enforcer*:
  - `Allowed` for one rule per row of data-model.md's notation table × callers {no roles, `reader`,
    `member,reader`, `manager,member,reader`, `admin,manager,member,reader`, `service`,
    `heat_stack_owner`} × targets {the caller's project/user/domain, another's; a managed and an
    unmanaged role name; shared and not}: the verdict the upstream check string gives;
  - a check with two bindings (`{Member, Project|Shared}`) passes only when both hold; an empty
    `Checks` passes nobody, the administrator included; `{Any, User}` without `AdminOr` refuses the
    administrator acting for another user;
  - `Deprecated`: `NewDefaults: true` evaluates `Checks` only; `false` evaluates `Checks` OR
    `Deprecated` (rows of contracts/block-storage-policy.md *previous = NEW or OLD*);
  - `Authorize(c, t, rules...)`: rules evaluated in order; at the first refusal, `NotFound(c, r)` when
    `r.Hide`, `NotFound` when `r.Show` is set and the caller fails it, else `Forbidden(c, rules, i)`
    with the failing index; one log line with caller, project, rule and required checks; the context
    aborted; nothing written on success;
  - FR-018: Network's `create_port` for 2026.1 and 2026.2 and 2026.1's `delete_port`, written as rules
    from contracts/network-policy.md §4, give upstream's verdicts for a member of the port's project,
    a member of the network's project, a reader, and any caller on a shared network;
  - the route wrapper (`common.Routes`): a `Before` route refuses before the handler runs, with
    `Target{Projects: [caller's]}`; an `AfterLookup` route runs the handler, which calls
    `(*Router).Authorize(c, t)`; an `AfterLookup` handler that returns without evaluating its rule
    produces one error log line; an `Unenforced` route is recorded and never checked; an action route
    reads the single top-level body key, picks that action's rule, and the handler still reads the
    full body; a body with no key, an unknown key or more than one key leaves `RouteRule` empty so the
    handler's own `400` stands; `Record()` lists every registered method + path with its rule or
    action table and *When*
- [X] T005 [P] RED: in `internal/middleware/auth_test.go`: a validated token scoped to a project in
  domain D leaves `common.CallerDomainKey` = D on the context; an unscoped token leaves it empty. In
  `internal/keystone`: `ValidateTokenContext` returns claims whose project domain is the project
  row's `domain_id`, with no query beyond `requireLiveProject`'s
- [X] T006 [P] RED: in `internal/apiversion/apiversion_test.go`: `Select(Actual).BlockStorage` has
  `EnforceNewDefaults` true, `Select(Previous)` false; both have `Updated` `2023-08-31T00:00:00Z`,
  `Min` `3.0`, `Max` `3.71`, `ID` `v3.0`, `Status` `CURRENT` (FR-001, FR-002). Change the existing
  references to `r.BlockStorage` (lines 27, 159, 235–238) to the embedded `Version` fields; the
  characterisation documents in `apiversiontest` change `updated` accordingly
- [X] T007 [P] RED: create `internal/keystone/implied_roles_test.go` (database), contracts/tokens.md:
  - a user assigned only `member` issues a token by password and by the `token` method: the body's
    `roles` are `[{"id":"member","name":"member"},{"id":"reader","name":"reader"}]` and the JWT's
    `roles` claim is `[member reader]`;
  - the seeded `admin`: `admin`, `manager`, `member`, `reader`;
  - a user assigned only `heat_stack_owner`: that role alone;
  - `GET /v3/auth/tokens` for the member's token lists the same two roles;
  - `POST /v3/s3tokens` and `POST /v3/ec2tokens` bodies for the member's EC2 credential list them;
  - `GET /v3/role_assignments` and `GET /v3/projects/{p}/users/{u}/roles` still list `member` only
- [X] T008 [P] RED: create `internal/database/manager_seed_test.go` (both backends): a fresh database
  has roles `admin`, `manager`, `member`, `reader` with ids `…0003`–`…0006` (`manager` = `…0006`); a
  database where a row named `manager` exists under another id before the fragment runs keeps that
  row and gains no second one; the fragment's down deletes `…0006` only. `TestMigrationsRoundTrip`
  and `TestSchemaParity` stay green (table count 78)
- [X] T009 [P] RED: create `internal/common/policytest/harness_test.go` for the shared exhaustive
  harness T018 builds: given a gin engine and a `Record()`, a route present in one and not the other
  fails the comparison with its method and path named; given a rule table it expands every
  action key of an action route into its own case
- [X] T010 **Gate**: run T003–T009; confirm they fail on the missing constants, types, functions,
  fragment and package (compile errors count). Present the Phase 2 test strategy to the user and wait
  for approval

### Implementation

- [X] T011 In `internal/common/roles.go`: add `RoleMember`, `RoleReader`, the fixed chain
  (`admin` → `manager` → `member` → `reader`) and `ImpliedRoles(assigned []string) []string` (R1).
  Rewrite the doc comments at lines 9–25 that say operators create `manager` themselves and that
  nothing checks the other roles
- [X] T012 Create `internal/common/policy.go` (R3): `Persona` (`Any`, `Reader`, `Member`, `Manager`,
  `Admin`, `Service`), `Match` (bit set: `Project`, `User`, `Domain`, `ManagedRole`, `Shared`;
  `None` = 0), `Check`, `Rule{Name, Checks, Deprecated, Hide, Show}`, `Target{Projects, User, Domain,
  Role, Shared}`, `AdminOr`, `Enforcer{NewDefaults, Forbidden, NotFound}`, `Allowed`, `Authorize`,
  and `PolicyDoesntAllow(rule string) string` (shared by Block Storage's and Compute's `Forbidden`).
  The caller is read from the context keys the auth middleware sets (`user_id`, `roles`,
  `CallerProjectKey`, `CallerDomainKey`); no service-specific code
- [X] T013 In `internal/common/policy.go` (same file, after T012): the route wrapper (R4) —
  `Routes(r gin.IRoutes, e Enforcer) *Router` with `GET/POST/PUT/PATCH/DELETE(path, rule, when,
  handlers…)` and `POSTActions(path, actions map[string]Rule, handlers…)`, `When` (`Before`,
  `AfterLookup`, `Unenforced`), `RouteRule(c) (Rule, bool)`, `(*Router).Authorize(c, t Target)`
  sugar, `Record()`,
  and the post-handler check that logs an unevaluated `AfterLookup` rule. The action peek reads the
  body once and restores it (`io.NopCloser(bytes.NewReader(...))`), bounded by the existing body limit
- [X] T014 [P] In `internal/apiversion/apiversion.go` and `table.go`: `type BlockStorage struct {
  Version; EnforceNewDefaults bool }` with a field comment naming upstream's `enforce_new_defaults`;
  `blockStorage`'s `Updated` → `2023-08-31T00:00:00Z`; `actual` sets the flag true, `previous`
  false; `clone()` and every reader of `r.BlockStorage` (`internal/cinder` version documents) compile
  against the embedded `Version`
- [X] T015 [P] Create the fragment pair: `make migration-fragment TICKET=677 NAME=seed-manager-role`;
  up: `INSERT INTO roles (id, name, created_at) SELECT '00000000-0000-0000-0000-000000000006',
  'manager', now() WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = 'manager')`; down: `DELETE FROM
  roles WHERE id = '00000000-0000-0000-0000-000000000006'` (R2). Plain files if both backends accept
  the SQL (`TestSQLConstructs`), else `.postgres`/`.sqlite` pairs
- [X] T016 In `internal/keystone/auth.go` (role queries at ~367 and ~576, validation re-read at ~835)
  and `internal/keystone/s3tokens.go` (~228): pass each role list through `common.ImpliedRoles`
  before it is put in the claims or rendered (R1). Application credentials created without `roles`
  keep taking the creator's token roles
- [X] T017 `requireLiveProject` (`internal/keystone/auth.go`) also selects `p.domain_id` and returns it;
  `ValidateTokenContext` sets it on an unserialised claims field (`json:"-"`); `internal/middleware/auth.go`
  stores it under `common.CallerDomainKey` (new constant in `internal/common/project.go`) beside
  `CallerProjectKey` (R3)
- [X] T018 Create `internal/common/policytest/harness.go` (a non-test file so every service's tests
  import it): `CompareRoutes(t, engine *gin.Engine, record []common.RouteEntry)` and
  `Run(t, Cases)` that, per route (and per action key) × caller {reader, member, manager, admin,
  operator-role-only} × entry from `apiversiontest.Entries(t)`, sends the request with the seeded ids
  substituted and asserts refused (the exact status, body shape and message the case names) or
  allowed (any answer that is not the refusal) (R11)
- [X] T019 [P] R10, Compute: in `internal/nova/testrouter_test.go` `testAuthMiddleware` (line 39) set
  `roles` to `member, reader` when `X-Test-Roles` is absent; do the same in every other Nova test
  helper that sets claims (`authz_test.go` `authzCtx`, `server_filter_test.go` `serverFilterCtx`,
  `microversion_test.go` `mvCtx`, `console_test.go`, `no_hypervisor_test.go`; find the rest with
  `grep -ln 'Set("roles"' internal/nova/*_test.go`)
- [X] T020 [P] R10, Block Storage: the same in `internal/cinder/volumes_db_test.go`
  (`newCinderTestRouter`, `cinderRouter`), `quota_enforcement_test.go` `quotaRouter`,
  `reservation_helpers_test.go` `backingRouter`, and every other helper the grep finds in
  `internal/cinder`
- [X] T021 [P] R10, Network: the same in `internal/neutron/network_db_test.go`
  `newNeutronTestRouter`, `error_envelope_test.go` `newEnvelopeRouter` and the helpers the grep finds
  in `internal/neutron` (56 files set roles; change helpers, not tests)
- [X] T022 [P] R10, Image: the same in `internal/glance/images_db_test.go` `newGlanceTestRouter`,
  `image_tag_cache_test.go` `newGlanceCacheRouter` and the helpers the grep finds in `internal/glance`
- [X] T023 [P] R10, Identity: the same in `internal/keystone` (`identity_surface_test.go`
  `newIdentityTestRouter`, `identity_conformance_test.go`, `token_audit_test.go` `newTokenRouter`,
  `list_filters_test.go` `filterCtx`, and the helpers the grep finds); a test that mints a token
  through Keystone keeps the roles Keystone gives it
- [X] T024 [P] In `test/contract/helpers.go`: `CallerClients(t, roles ...string)` (R12) — as the
  admin, create a user with a random name and password on the test project, assign each named role
  (gophercloud `identity/v3/users.Create`, `roles.Assign`), authenticate it, return its service
  clients; `t.Cleanup` deletes the user. Document it in `test/contract/README.md`
- [X] T025 Run T003–T009 green on both backends; run both full test commands: no failure beyond
  `/tmp/issue-677/baseline.txt` (nothing enforces a persona yet, so R10's defaults change no verdict)

**Checkpoint**: tokens carry the chain, `manager` is seeded, the enforcer and wrapper exist and are
used by nobody yet.

---

## Phase 3: User Story 1 — A reader can look but not touch, in Block Storage under `actual` (P1) 🎯 MVP

**Goal**: every Block Storage route and action key under the persona of its `actual` column, with
upstream's refusal shape (FR-005, FR-008, FR-010, FR-011).

**Independent Test**: with `api_version: actual`, a reader-only user on a project holding a volume
runs every read, write and action of contracts/block-storage-policy.md (quickstart §4).

### Tests for User Story 1 (RED first)

- [X] T026 [P] [US1] RED: create `internal/cinder/policy_routes_test.go` on `policytest`: the engine
  `RegisterRoutes` builds compared with the record (the 131 routes of the family tables; the 12 of
  *Removed and added routes* sit in a `pendingRemoval` set the comparison skips, which T075 empties),
  and one case
  per route and per action key (16) of contracts/block-storage-policy.md with its `actual` and
  `previous` persona, *When* column, and refusal: `403` `{"forbidden": {"code": 403, "message":
  "Policy doesn't allow <bold rule> to be performed."}}`; for every step written `volume:get` (a rule
  with `Hide`), `404` "Volume <id> could not be found."; `before` rules answer `403` for a non-existent
  id. Seed one
  volume, snapshot, backup, transfer, group, group snapshot, type, QoS spec and attachment in project
  P (stub mode)
- [X] T027 [P] [US1] RED: in `internal/cinder/admin_gaps_test.go`: under both entries a member-only
  caller gets `403` naming the rule on `os-force_detach`, `GET /v3/qos-specs`, `GET
  /v3/qos-specs/{id}`, `GET /v3[/{project_id}]/os-services`, `GET
  /v3[/{project_id}]/types/{id}/os-volume-type-access` (FR-011); an administrator succeeds. Every
  Block Storage refusal text that is not upstream's (e.g. "Policy doesn't allow cinder:CreateVolumeType
  to be performed. Admin role required.") is gone: grep-style assertion over the refusal bodies the
  route test collects
- [X] T028 [P] [US1] RED: in `internal/cinder/response_attributes_test.go`: for each rule of
  contracts/block-storage-policy.md *Response-attribute rules* whose attribute Lightstack renders
  today, a caller failing the rule gets the body without it and a caller passing it with it, per entry
  (e.g. `os-vol-host-attr:host` admin-only, `os-vol-tenant-attr:tenant_id` reader / owner,
  `limits_extension:used_limits` usage fields). `GET …/limits` is never refused. Attributes Lightstack
  does not render are listed in the test's comment, not added
- [X] T029 [US1] **Gate**: run T026–T028; confirm every reader write case and every FR-011 case fails
  because nothing refuses today, and the route comparison fails on the missing record. Present the
  test strategy to the user and wait for approval

### Implementation for User Story 1

- [X] T030 [US1] Create `internal/cinder/policy.go`: one `common.Rule` per upstream rule of
  contracts/block-storage-policy.md, `Checks` from its new default and `Deprecated` from its deprecated
  default, translated by data-model.md's notation table (empty deprecated rule → `{Any, None}`,
  `rule:admin_or_owner` → `AdminOr({Any, Project})`, none → unset); `volume:get` with `Hide`; the four
  action tables (`VolumeAction` 12 keys, `SnapshotAction` 1, `VolumeTypeAction` 2, `BackupAction` 1
  until T077); the renderers: `Forbidden` = `403` `forbidden` envelope with
  `common.PolicyDoesntAllow(rules[failed].Name)`, `NotFound` = `404` "Volume <id> could not be found."
  with the route's volume id. `Service` gets an `enforcer` built from
  `release.BlockStorage.EnforceNewDefaults` in `NewService` (no `api_version` conditional anywhere
  else, FR-010)
- [X] T031 [US1] In `internal/cinder/volumes.go` `RegisterRoutes` (line 67): register every route
  through `common.Routes(r, svc.enforcer)` with its rule and *When*; the four action routes through
  `POSTActions`
- [X] T032 [P] [US1] Volumes and volume actions, `internal/cinder/volumes.go`: call
  `p.Authorize(c, common.Target{Projects: []string{volumeProject}})` right after each handler's visibility lookup (show,
  update, delete, metadata routes, `VolumeAction` line 1379 once after it resolves the volume); the steps written
  `volume:get` run first. Replace the inline admin checks of the admin actions with the table's rules
- [X] T033 [P] [US1] Snapshots, snapshot metadata and `SnapshotAction` (line 2208) in
  `internal/cinder/volumes.go`: the same, including a snapshot create's body `volume_id` lookup as the
  contract row describes
- [X] T034 [P] [US1] Types, extra specs, type access and `VolumeTypeAction` in
  `internal/cinder/volume_types.go` and `volume_type_access.go`: `before` rules per the contract;
  `GET …/os-volume-type-access` admin-only (FR-011)
- [X] T035 [P] [US1] Backups and `BackupAction` (`internal/cinder/backups.go:356`), transfers
  (`transfers.go`), groups and group snapshots (`groups.go`), manage/unmanage (`manage.go`): after-lookup
  `authorize`, `before` rules for creates and lists
- [X] T036 [P] [US1] QoS specs (`internal/cinder/qos_specs.go`): `GET` list and show admin-only
  (FR-011), writes admin; quota sets (`quotas.go`) with the path's project as the target; limits,
  `os-services` (admin-only, FR-011), extensions, availability zones per the contract
- [X] T037 [US1] Apply the response-attribute rules of contracts/block-storage-policy.md to the
  attributes Lightstack renders, through `svc.enforcer.Allowed` with the caller's project as target,
  never refusing (T028) — volume, snapshot, type, backup, group views and `GET …/limits`
- [X] T038 [US1] Remove every `common.RequireAdmin` call left in `internal/cinder` (`grep -n
  RequireAdmin internal/cinder/*.go` empty) and every Lightstack-worded Block Storage refusal text
- [X] T039 [US1] Run T026–T028 green on both backends; run the cinder and nova packages (Compute's
  boot-from-volume calls `provisionVolume`); fix any test that relied on a reader or role-less caller
  writing (a test of a non-member sets its roles explicitly, R10)
- [X] T040 [P] [US1] Contract: create `test/contract/cinder/personas_test.go`: per family (volumes,
  snapshots, backups, transfers, groups, types, QoS, quotas, limits) one read and one write as
  `CallerClients(t, "reader")`, `"member"` and the admin's override on another project's volume; the
  expected verdict and message from the selected entry's `EnforceNewDefaults` (FR-019)

**Checkpoint**: under `actual`, a reader reads and nothing else; the admin-only gaps are closed.

---

## Phase 4: User Story 2 — Under `previous`, Block Storage keeps Gazpacho's old defaults (P1)

**Goal**: the same table read with `NewDefaults` false (FR-009).

**Independent Test**: repeat quickstart §4 with `api_version: previous` (quickstart §5).

### Tests for User Story 2 (RED first)

- [X] T041 [P] [US2] RED: in `internal/cinder/previous_defaults_test.go` (entry `previous`): a
  reader-only caller creates, updates and deletes a volume; a caller holding only `heat_stack_owner`
  creates a volume (`volume:create`'s deprecated rule is empty: any) and reads it (owner);
  `os-reset_status`, `os-force_detach`, `os-unmanage`, type
  and QoS management and quota update answer `403` for reader and member; `os-reimage` answers `403`
  for a reader (no deprecated default). The same requests under `actual` give the `actual` column
- [X] T042 [US2] **Gate**: run T041. Cases that already pass because T030 built the deprecated column
  are expected; confirm the remaining ones fail for the right reason (or that none remain), present
  the strategy and wait for approval

### Implementation for User Story 2

- [X] T043 [US2] Fix every `previous` divergence T041 or T026's `previous` cases show in
  `internal/cinder/policy.go` (deprecated personas) — no handler change, no `api_version` branch
  (FR-010: `grep -n 'apiversion\.\(Actual\|Previous\)\|EnforceNewDefaults' internal/cinder/*.go`
  shows only `policy.go`/`NewService`)
- [X] T044 [US2] Run T026 and T041 green for both entries on both backends; run `test/contract/cinder`
  against a server started with `previous`

**Checkpoint**: one table, two readings.

---

## Phase 5: User Story 3 — A reader is read-only in every other service, under both values (P1)

**Goal**: Compute, Network, Image and Identity register every route under the persona of its
contract, with each service's refusal shape and message (FR-005, FR-016). Manager and administrator
rows are in the same tables; the behaviour changes beyond a route's persona are US4a's.

**Independent Test**: for each service and value, one read and one write per resource family as a
reader-only user (quickstart §7).

### Tests for User Story 3 (RED first)

- [X] T045 [P] [US3] RED: create `internal/nova/policy_routes_test.go` on `policytest`: every route
  (77), server action (34) and other action key (6) of contracts/compute-policy.md with persona,
  *When* and `403` `{"forbidden": …"Policy doesn't allow <rule> to be performed."}`; `404` first for
  an invisible server; `os-getVNCConsole`/`os-getSerialConsole`/`os-getSPICEConsole` refused before
  the lookup; a refused server action writes no `instance_actions` row (today a refused `evacuate`
  or `os-resetState` is recorded, `handlers.go:2745`)
- [X] T046 [P] [US3] RED: create `internal/neutron/policy_routes_test.go` on `policytest`: the 104
  user routes of contracts/network-policy.md §2 with persona and the shapes of §1.3: a refused show
  answers `404` with the bare body `{"type":"HTTPNotFound","message":"The resource could not be
  found.","detail":""}`; a refused update/delete `403` when the caller passes the show rule, else
  `404`; a list filtered, never refused (a reader-only caller of another project sees shared and
  external networks only); a refused create `403` "rule:<action> is disallowed by policy" (no
  parentheses without attributes, §1.4); the four member actions refused for a reader (FR-017b)
- [X] T047 [P] [US3] RED: create `internal/glance/policy_routes_test.go` on `policytest`: the 51 routes of
  contracts/image-policy.md plus the 2 version routes (`Unenforced`), with persona and its refusal shapes: a refused get
  `404`; a refused write `403` when the caller passes `get_image`, else `404`; a refused list `403`; message "You are
  not authorized to complete <rule> action."; a reader is refused the image download (`download_image`)
- [X] T048 [P] [US3] RED: create `internal/keystone/policy_routes_test.go` on `policytest`: the 66
  routes and `GET /` of contracts/identity-policy.md with persona; `403` "You are not authorized to
  perform the requested action: identity:<rule>."; the lookup's `404` before `403` where the
  contract's *When the target is looked up* says so; a reader is refused `POST` and `DELETE
  /v3/users/{self}/credentials/OS-EC2[/{access}]` and may list and show its own
- [X] T049 [P] [US3] RED: refusal texts, one test per service, asserting each Lightstack text of the
  contracts' *refusal texts to replace* tables no longer appears and its upstream form does:
  `internal/nova/refusal_texts_test.go` (`quotas.go`, `tenant_usage.go`, `advanced_actions.go`,
  `common/project.go:98`), `internal/neutron/refusal_texts_test.go` (`network.go:562,576,1228`,
  `ports.go:941`, `floatingip.go:231`, `router_gateway.go:87` — plain-rule forms here, attribute forms
  in T062), `internal/glance/refusal_texts_test.go` (the `images.go`, `stores.go`, `cache.go` rows),
  `internal/keystone/refusal_texts_test.go` (the 38 `keystone:identity-management` sites, `handlers.go`,
  `ec2_credentials.go`, `credentials.go`, `domains.go:320` rows)
- [X] T050 [US3] **Gate**: run T045–T049; confirm the reader-write cases fail because nothing refuses,
  the route comparisons fail on the missing records, and the text cases fail on today's texts.
  Present the strategy and wait for approval

### Implementation for User Story 3

- [X] T051 [P] [US3] Compute: create `internal/nova/policy.go` (rules, route table, action tables,
  refusal); register `RegisterRoutes` (`handlers.go:381`) through the wrapper; `ServerAction`
  (`handlers.go:2642`) authorizes once after `resolveServerOr404` and before `recordInstanceAction`
  (line 2745); the console actions as `before`; `authorize` after each by-id lookup in `handlers.go`,
  `server_update.go`, `diagnostics.go`, `tags.go`, `servergroups.go`, `migrations.go`,
  `volume_attachment.go`, `interface_attach.go`, `console.go`, `flavors.go`, `aggregates.go`,
  `quotas.go`, `tenant_usage.go`; rule names per the contract (`os_compute_api:…`), replacing
  `flavor-create`, `os-hypervisors:index`, `os-aggregates:action`, …; `FlavorAction` and
  `AggregateAction` resolve the key before the check (unknown key `400` first); the four console
  actions (`os-getVNCConsole`, `os-getSPICEConsole`, `os-getRDPConsole`, `os-getSerialConsole`)
  answer upstream's `404` itemNotFound above microversion 2.5, before any lookup or policy (contract
  *Microversion bounds of the console actions*)
- [X] T052 [P] [US3] Network: create `internal/neutron/policy.go` — rules from contracts/network-policy.md §2 and §7
  translated by data-model.md's notation table; every `get_*` rule with `Hide`; every `update_*`, `delete_*` and the
  four member actions with `Show` = the resource's `get_*` rule; the renderers: `Forbidden` prints the whole left-nested
  match rule from the rules passed (§1.4), `NotFound` the body §1.3 gives the refused rule: the bare pecan body for a
  show (`Hide`), the `NeutronError`-wrapped `HTTPNotFound` for an update, delete or member action (`Show` failed).
  Register `RegisterRoutes` (`network.go:148`) through the wrapper. Each handler builds its `Target` from the lookup it
  already does: `Projects` = the resource's project, or the related project its rule names — the network's for subnets
  and ports (`X(net)`), the security group's for rules (`X(sg)`), the parent's for port forwardings and QoS rules
  (`X(parent)`, §1.6's choice: the parent's project); `Shared` = the network is shared or external. `list_scope.go`
  `projectScope` (line 54) drops the own-project clause for a caller who fails the reader check (through `Allowed`) and
  keeps the shared/external clauses. The four member actions enforce member of the router's or trunk's project (FR-017b:
  `404` if not visible, then `403`)
- [X] T053 [P] [US3] Image: create `internal/glance/policy.go` — rules from contracts/image-policy.md
  translated by data-model.md's notation table; `get_image` with `Hide`; every write with `Show` =
  `get_image`; the renderers (`403` "You are not authorized to complete <rule> action.", `404`).
  Register `RegisterRoutes` (`images.go:99`) through the wrapper, `GET /` and `GET /v2` included
  (`Unenforced`, moved from `cmd/lightstack/main.go` into `RegisterRoutes`); `Authorize` after the visibility
  lookup in `images.go`, `import.go`, `tasks.go`, `metadefs.go`, `cache.go`, `stores.go`, with
  `Projects` = [owner] (`member@owner`), [consumer] (`member@consumer`), [owner, consumer]
  (`reader@owner|consumer`); `download_image` is `member@visible`: `AdminOr({Member, None})` after
  the visibility lookup
- [X] T054 [P] [US3] Identity: create `internal/keystone/policy.go` — rules from
  contracts/identity-policy.md translated by data-model.md's notation table (`self`, `owner`,
  `subject` → `{Any, User}`; `self+member`/`owner+member` → `{Member, User}`; `project` →
  `{Any, Project}`; `domain-of-project` → `{Any, Domain}`; `manager:role-name` →
  `{Manager, ManagedRole}`; `create_application_credential` without `AdminOr`); the renderer (`403`
  "You are not authorized to perform the requested action: <rule>."). Register `RegisterRoutes`
  (`handlers.go:39`) through the wrapper (`/`, `/v3`, `POST /v3/auth/tokens`,
  `POST /v3/users/{id}/password` `Unenforced`; `GET /` moves from `cmd/lightstack/main.go` into
  `RegisterRoutes`); replace the 38
  `RequireAdmin(c, "keystone:identity-management")` sites and `denyIfNotSelfOrAdmin`'s 12 callers with
  the route's rule; `Target.User` = the URL user, or the looked-up credential's owner; EC2 credential
  create and delete member of the credential's owner, after the credential lookup
- [X] T055 [US3] Delete `common.RequireAdmin` and its message from `internal/common/authz.go` once
  `grep -rn RequireAdmin internal cmd` is empty (FR-003, SC-004); fold `common/project.go:98`'s text
  into the callers' rules
- [X] T056 [US3] Run T045–T049 green for both entries on both backends; run every package; fix tests
  that relied on a role-less or reader caller writing
- [X] T057 [P] [US3] Contract: create `test/contract/nova/personas_test.go`,
  `test/contract/neutron/personas_test.go`, `test/contract/glance/personas_test.go`,
  `test/contract/keystone/personas_test.go`: per resource family one read and one write as reader
  (read ok, write refused with upstream's message) and member (both ok), and the admin's override
  (FR-019)

**Checkpoint**: every service refuses a reader's writes, in its own upstream voice.

---

## Phase 6: User Story 4 — Higher roles include lower ones (P1)

**Goal**: member, manager and admin tokens pass every lower persona; an operator-defined role alone
passes none (FR-007, US4).

**Independent Test**: one read and one write per service for reader-, member-, manager- and
admin-only users.

### Tests for User Story 4 (RED first)

- [X] T058 [P] [US4] RED: create `internal/keystone/role_chain_e2e_test.go` (database, in-process
  Keystone + one router per service built with the production middleware, not the test helper): a
  user assigned only `manager` issues a token and creates a volume, a server, a network and an image;
  a user assigned only `heat_stack_owner` is refused a read in Compute, Network, Image and Identity
  under both entries and in Block Storage under `actual`, and allowed a Block Storage read under
  `previous` (owner)
- [X] T059 [US4] **Gate**: run T058; the token half passes since Phase 2 — confirm what fails and why
  (it may all pass: then say so and record it), present and wait for approval
  — *Recorded*: T058 passed on both backends at its first run, since Phase 2 and the service tables
  were already in place; with `ImpliedRoles` left unexpanded it fails at the manager's image create
  (`403`), so it does catch a broken chain

### Implementation for User Story 4

- [X] T060 [US4] Fix whatever T058 shows (expected: nothing beyond Phase 2 and the service tables);
  run T058 green on both backends

**Checkpoint**: the chain holds end to end.

---

## Phase 7: User Story 4a — Manager and administrator operations are theirs alone, in every service (P2)

**Goal**: the manager and administrator rows that change behaviour beyond a route's persona, and
every field-level and sub-rule (FR-017, FR-017a, FR-017b, R14).

**Independent Test**: each manager and admin row named in US4a as member-, manager- and admin-only
users, both values.

### Tests for User Story 4a (RED first)

- [X] T061 [P] [US4a] RED: create `internal/nova/subrules_test.go` (contracts/compute-policy.md *Sub-rules
  and field-level rules*, R14): `?all_tenants` from a non-administrator on list and detail → `403`
  naming `os_compute_api:servers:index:get_all_tenants` / `detail:` (replaces
  `server_filter_test.go`'s silent-ignore expectation, SPEC-023); `GET /os-migrations` for a manager
  with `?project_id=<own>` → `200`, without it or for another project → `403`
  `…:os-migrations:index:all_projects`; host fields nulled in `/os-migrations` and omitted per server
  for non-administrators; `migrate`/`os-migrateLive` with `host` check `…:migrate:host` /
  `…:migrate_live:host` instead of the base rule (manager without host ok, with host `403`); server
  diagnostics, `os-availability-zone/detail`, `shelveOffload`, `GET /servers/{id}/migrations/{m}`
  admin-only; zero-disk flavor create and an interface on an external network refused with their own
  upstream messages; tags on another project's server `403`, not `404`; `os-resetNetwork` → `400`
- [X] T062 [P] [US4a] RED: create `internal/neutron/field_rules_test.go` (contracts/network-policy.md
  §3, §1.4 examples): every attribute of §3.1 Lightstack accepts, refused with the full left-nested
  match rule in §3.2's order (port `mac_address` create member / update manager of the network's
  project, `fixed_ips` with an address also on another project's shared network, `allowed_address_pairs`,
  `network:` device owner, `binding:host_id` admin or service and hidden from others' reads, network
  `shared` and `router:external`, router `distributed`/`ha` admin and hidden from others' reads,
  gateway `enable_snat`/`external_fixed_ips`, subnet-pool `shared`/`is_default`, address-scope
  `shared`, RBAC wildcard target and `access_as_external`, floating IP address admin or manager);
  §5's rows: agents and IP availability admin (others `200 []` / bare `404`), router l3-agents and
  network dhcp-agents `403`, QoS policy and bandwidth-limit rule writes manager, metering writes
  manager and reads own only, quotas of another project per §2.8 (`AdminRequired` for details),
  auto-allocated topology naming another project `403`, subnet create on another project's shared
  network `403` "rule:create_subnet is disallowed by policy"
- [X] T063 [P] [US4a] RED: create `internal/glance/visibility_rules_test.go` (contracts/image-policy.md
  *Field-level rules* and *Lightstack today vs upstream*): `visibility: public` admin, `community`
  member, a foreign `owner` `403`; a visible foreign image answers `403` on PATCH, stage, import,
  delete, tags; the administrator reaches any project's image there; a deactivated image's download
  `403` for non-admins; image members per the contract rows (consumer `modify_member`, owner refused);
  metadef namespace writes and the tasks API admin-only; metadef list and show only what the caller
  may read
- [X] T064 [P] [US4a] RED: create `internal/keystone/identity_rows_test.go` (contracts/identity-policy.md
  *Lightstack today vs upstream*): `GET`/`DELETE /v3/auth/tokens` without `X-Auth-Token` → `401`, with
  a caller who is neither admin, service nor the subject's user → `403`, invalid subject on `GET` →
  `404`; `PATCH /v3/users/{self}` by a non-admin → `403` `identity:update_user`; `GET
  /v3/projects/{own}` and `GET /v3/domains/{own project's}` for a member → `200`; `GET
  /v3/roles/{manager}` for a manager → `200`, `404` before `403` on role, group, domain and grant
  routes; application-credential create by an administrator for another user → `403`; EC2 credential
  and application-credential reads check the credential's owner (`404` lookup first, then `403`);
  `POST /v3/users/{id}/password` keeps working; enabled-domain delete message per the contract
- [X] T065 [US4a] **Gate**: run T061–T064; confirm each fails for the documented reason. Present the
  strategy and wait for approval
  — *Approved 2026-12-22*: port `mac_address` and `binding:host_id` accepted and stored behind their
  rules (a changed binding host applied as Compute's binding is); `allowed_address_pairs` answers
  upstream's `400` "Unrecognized attribute(s)" (extension not advertised); Image create accepts
  `owner`; a zero-disk boot-from-volume guard case joins T061; where a test followed upstream over a
  contract, the contract is corrected in T066–T069

### Implementation for User Story 4a

- [X] T066 [P] [US4a] Compute (`internal/nova/server_filter.go:90`, `migrations.go`,
  `handlers.go` migrate/live-migrate, `diagnostics.go`, `tags.go`, server create in `handlers.go`,
  `interface_attach.go`): the sub-rules of T061 through `svc.enforcer`; delete the `all_tenants`
  silent-ignore code and its SPEC-023 comment
- [X] T067 [P] [US4a] Network (`ports.go`, `network.go`, `router.go`, `router_gateway.go`,
  `floatingip.go`, `subnet_pools.go`, `address_scopes.go`, `rbac.go`, `qos*.go`, `metering*.go`,
  `agents.go`, `network_ip_availability.go`, `quotas*.go`, `auto_allocated_topology.go`): the field
  rules passed to `enforcer.Authorize(c, t, base, attrRules…)` in §3.2's order (`Forbidden` prints them); the hidden
  attributes stripped from non-admin views; the §5 rows. Lightstack's own field checks (floating-IP
  address, router gateway, device owner) move onto the shared check
- [X] T068 [P] [US4a] Image (`images.go`, `import.go`, `metadefs.go`, `tasks.go`): visibility and
  owner rules, the administrator override on PATCH/stage/import (today `WHERE project_id = caller`),
  the `403`/`404` decision, deactivated download, members, metadef and tasks admin, metadef
  visibility filter
- [X] T069 [P] [US4a] Identity (`handlers.go`, `domains.go`, `application_credentials.go`,
  `ec2_credentials.go`, `credentials.go`, `cmd/lightstack/main.go` Keystone wiring): move `GET`/`DELETE
  /v3/auth/tokens` from the unauthenticated `auth` group behind the auth middleware with
  `identity:validate_token` / `identity:revoke_token`, and `POST /v3/s3tokens` / `/v3/ec2tokens` with
  `identity:s3tokens_validate` / `identity:ec2tokens_validate` (admin or service, before the
  signature check); the remaining rows of T064
- [X] T070 [US4a] Run T061–T064 and every package green, both entries, both backends; then the four
  services' contract `personas_test.go` gain the manager rows (a manager-only user succeeds on the
  family's manager operations, a member is refused) and run against both values

**Checkpoint**: every persona row and field rule is upstream's.

---

## Phase 8: User Story 5 — Block Storage functions live at upstream's paths (P2)

**Goal**: restore at `…/restore`, `PATCH` and `quota-sets` gone, no `405` from Block Storage, the
action routes' `400`s as upstream (FR-012, FR-013, FR-013a, R7).

**Independent Test**: quickstart §6.

### Tests for User Story 5 (RED first)

- [X] T071 [P] [US5] RED: create `internal/cinder/restore_route_test.go`: `POST
  /v3/backups/{id}/restore` with `{"restore": {"volume_id": …}}` and with `{"restore": {"name": …}}`
  answers `202` `{"restore": {"backup_id", "volume_id", "volume_name"}}` (contracts/block-storage-api.md);
  `backup:restore` refused for a reader under `actual`, allowed under `previous`; `{"restore": …}` on
  `…/action` → `400` "There is no such action: restore. Verify the request body and Content-Type
  header and try again."
- [X] T072 [P] [US5] RED: create `internal/cinder/removed_routes_test.go` with a router built as
  `createCinderServer` builds it: `PATCH` on the four volume and snapshot paths and every method on the
  8 `quota-sets` paths → `404` with Lightstack's not-found envelope; an unrouted method on a served
  path (e.g. `PATCH /v3/types/{id}`) → `404`, never `405`; `os-quota-sets` still served
- [X] T073 [P] [US5] RED: create `internal/cinder/action_dispatch_test.go` (contracts/block-storage-api.md
  *Action routes*): on each of the four action routes, flat and project-scoped, under both entries, a
  body with two keys → `400` "Malformed request body"; an unknown key (`"os-nonsense"`) → `400`
  "There is no such action: os-nonsense. Verify the request body and Content-Type header and try
  again."; both for a non-existent id (before the lookup) and for a reader under `actual` (before the
  policy); "unknown action" appears in no answer
- [X] T074 [US5] **Gate**: run T071–T073; confirm they fail on the missing route and the served
  `PATCH`/`quota-sets`. Present and wait for approval
  — *Approved 2026-12-22*: the action-route check moves into the shared wrapper and fails closed
  (a reader reached a private type's admin-only `addProjectAccess` through a two-key body);
  `{}` and non-JSON are "Malformed request body"; restore answers upstream's `restore_summary` with
  `volume_name`, names a new volume `restore_backup_<id>` and refuses unknown body keys

### Implementation for User Story 5

- [X] T075 [US5] In `internal/cinder/volumes.go` `RegisterRoutes`: stop registering the 4 `PATCH` and 8
  `quota-sets` routes; delete the handlers or aliases only they used; empty T026's `pendingRemoval`
  set and add the restore route (T077) to its cases
- [X] T076 [US5] In `cmd/lightstack/main.go` `createCinderServer` (line 917): `r.HandleMethodNotAllowed
  = false` (line ~925) and drop its `NoMethod` handler, with a comment citing R7
- [X] T077 [US5] In `internal/cinder/backups.go`: route `POST /v3/backups/:id/restore` to
  `RestoreBackup` (line 250) reading the body's `restore` object, rule `backup:restore` after the
  backup lookup; `BackupAction` (line 356) stops dispatching `restore`; the `BackupAction` action table
  loses `restore`
- [X] T078 [US5] The action routes' `400`s live in the shared wrapper (`common.Router.POSTActions`,
  approved at T074): a body that is not a JSON object with exactly one key → `400` "Malformed request
  body" (`{}` and non-JSON included, as upstream's dispatcher); a key the route does not serve → `400`
  with the service's `Enforcer.NoSuchAction` text (Block Storage: "There is no such action: <key>.
  Verify the request body and Content-Type header and try again."), both before lookup and policy,
  for every service's action routes; `Router.Authorize` fails closed (`500`) on a route without a
  rule. In `internal/cinder`: delete the handlers' own "unknown action" / multi-key answers
  (`backups.go`, `volume_type_access.go`, `volumes.go`), now unreachable; a reader under `actual`
  sending a two-key body to a private type's `…/action` is refused before the handler (FR-013a)
- [X] T079 [US5] Run T071, T072, T073, T026 green; contract: create `test/contract/cinder/release_paths_test.go`
  (restore through gophercloud `backups.RestoreFromBackup` or a raw request, removed paths `404`, the
  version document of T084) and run it against both values

**Checkpoint**: Block Storage's paths are upstream's.

---

## Phase 9: User Story 6 — Snapshot metadata, quota totals, and leftover creates (P2)

**Goal**: Gazpacho's snapshot-metadata schema (FR-014, R8), quota usage overflow (FR-015, R9), and a
create whose own undo failed is completed by the same process's sweep (FR-015a, R16).

**Independent Test**: quickstart §6 (schema) plus the unit tests below.

### Tests for User Story 6 (RED first)

- [X] T080 [P] [US6] RED: create `internal/cinder/snapshot_metadata_schema_test.go`: every row of
  contracts/block-storage-api.md *Snapshot metadata* for `POST …/metadata` and `PUT …/metadata/{key}`,
  flat and project-scoped, under both entries: `400` `badRequest` with the exact message, stored
  metadata unchanged (read back); a key of 256 characters no longer answers `500`; several bad keys
  sorted with "do not match"
- [X] T081 [P] [US6] RED: create `internal/cinder/quota_overflow_test.go`: with `gigabytes` unlimited
  (`-1`) and usage at `2147483647 − 1`, a 2 GiB volume create → `413`, `Retry-After: 0`, the exact
  `overLimit` message naming `['gigabytes']`; the same for `os-extend`, snapshot create, backup create
  (`backup_gigabytes`), transfer accept, manage volume, manage snapshot and restore into a new volume
  (FR-015; `os-retype` is not one, see T085) — several resources named sorted; a request exactly reaching
  `2147483647` succeeds; the overflow is checked before the limit (a limited quota also exceeded
  reports the overflow)
- [X] T082 [P] [US6] RED: in `internal/reservation/holds_test.go`: `Holds` counted — two holds on one
  id, one release, still `Held`; both released, not held; release twice does not go negative. Move
  `internal/glance/sweep_db_test.go`'s `writeHolds` case (lines 221–229) here
- [X] T083 [P] [US6] RED: in `internal/cinder/sweep_db_test.go` (both backends, R16):
  - hold the volume row's write lock past the backend's wait (PostgreSQL: `SELECT … FOR UPDATE` in an
    open transaction with a short `lock_timeout` on the pool under test; SQLite: an open immediate
    transaction past the busy timeout) and call `abandonVolume` → row still `creating`;
  - release the lock, `SweepInterruptedReservations` with no hold → row gone and the fake backing's
    `DeleteVolume` called; project usage no longer counts it;
  - the same row while `svc.creates.Hold(id)` is held → untouched;
  - a row an administrator set to `error` before the sweep → untouched, backing kept;
  - a finalised (`available`) row → untouched;
  - the same five for snapshots (`abandonSnapshot`, `DeleteSnapshot`);
  - the stopped-owner sweep's existing cases stay green (`error`);
  - real `local` backing (the constitution's stub-and-real gate): `paths.SetBase(t.TempDir())`,
    `svc.cephClient = storage.NewCephClient("local", "", "")`, a leftover volume whose file exists
    under `storage.LocalVolumeDir()` → after the sweep the row and the file are gone
- [X] T084 [P] [US6] RED: in `internal/cinder` version-document tests: `GET /` and `GET /v3` show
  `3.71`, `3.0` and `updated` `2023-08-31T00:00:00Z` under both entries (FR-001, FR-002, SC-006)
- [X] T085 [US6] **Gate**: run T080–T084; confirm each fails for the right reason (T084 may already
  pass after T014: record it). Present and wait for approval
  - Recorded: T080 fails everywhere (no schema check, `POST {}` wipes the metadata, a 256-character
    key `500`); T081 answers `202` on all five routes; T082 does not compile (`Holds` missing); T083
    leaves the leftover `creating`; T084 already passes.
  - Approved 2026-12-23: (1) `os-retype` is no overflow route — upstream's retype reserves only the
    per-type quotas (`reserve_vol_type_only`), which Lightstack does not track; the test expects
    upstream's `202`. (2) The overflow names its resources sorted (`sorted(overflows)`). (3) Manage
    volume, manage snapshot and restore into a new volume join T081. (4) `POST …/metadata` merges as
    upstream (`delete=False`); `PUT …/snapshots/{id}/metadata` (replace-all, `update_all`, the create
    schema) is served flat and project-scoped with `volume:update_snapshot_metadata`. (5) A top-level
    `"type"` key is an ordinary extra key, where upstream's stray `properties.type` crashes jsonschema
    (`500`). The contract says Lightstack has no per-type quotas, so the overflow names `gigabytes`
    alone where upstream may add `gigabytes___DEFAULT__`.

### Implementation for User Story 6

- [X] T086 [P] [US6] In `internal/cinder/volumes.go` (`SetSnapshotMetadata`, `UpdateSnapshotMetadataKey`):
  the schema check in upstream's keyword order (R8), rendering a string value bare, other values in
  JSON and keys as Python's repr, run before any write, in the new file
  `internal/cinder/snapshot_metadata_schema.go`; `POST …/metadata` merges; the new
  `PUT …/snapshots/{id}/metadata` replaces all (flat and project-scoped, its persona row);
  `PUT …/metadata/{key}` answers upstream's "Request body and URI mismatch" (T085)
- [X] T087 [P] [US6] In `internal/cinder/quotas.go` `checkLockedCinderQuota` (line 432) and its
  callers: compare `in_use + delta` with `math.MaxInt32` for every resource of the request before the
  limit, for unlimited quotas too; a new `quotaOverflow(resources []string)` error, resources sorted, that
  `sendQuotaError` maps to `413` `overLimit` with `Retry-After: 0` and upstream's message (R9).
  `Retry-After: 0` is set on every Block Storage quota refusal, as upstream sends it on every
  `QuotaError` (`exception.py:614-618`)
- [X] T088 [US6] Create `internal/reservation/holds.go`: `Holds` (`Hold(id string) (release func())`,
  `Held(id string) bool`, counted, mutex-guarded, each release once through `sync.OnceFunc`) — Image's
  `writeHolds` moved; delete
  `internal/glance/inflight.go` and change `images.go:53,1109`, `web_download.go:172` and
  `sweep_db_test.go:88,204` to `reservation.Holds`
- [X] T089 [US6] In `internal/cinder`: `Service.creates reservation.Holds`; `provisionVolume`
  (`volumes.go:519`) and `provisionSnapshot` (`:1923`) start with `defer svc.creates.Hold(spec.ID)()`
  before the reserving transaction; `sweep.go` `SweepInterruptedReservations` gains, per kind, a read
  of `creating` rows with `reserved_by = node AND reserved_owner = self`, skips held ids, and for the
  rest runs the create's own undo, `abandonVolume` / `abandonSnapshot` (`DELETE … WHERE id = $1 AND
  status = 'creating'`, then the backing unless a row reset meanwhile survives; the id is the key and
  a row's reservation never changes, so the owner needs no second compare). Rewrite the doc comments
  of `SweepInterruptedReservations` (the "never swept … successor" paragraph) and `abandonVolume`
  ("stays creating until this node's next start") to say the own-leftover removal and cite Article II
  limit 4
- [X] T090 [US6] Run T080–T084, the glance sweep tests and every package green on both backends;
  extend `test/contract/cinder/release_paths_test.go` with one bad snapshot-metadata key (`400` and
  the regex message). The overflow is not reachable from a contract test (it needs usage near 2^31):
  the test's comment says so and names T081

  - Approved 2026-12-23 after T090: snapshot metadata key answers as upstream — `GET`/`DELETE
    …/metadata/{key}` for a missing key `404` "Snapshot <id> has no metadata with key <key>.", the
    delete's key lookup before `volume:delete_snapshot_metadata`, a delete `200` (was `204`);
    `TestCinderSnapshotMetadataKey`

**Checkpoint**: Gazpacho's checks are in, and nothing stays `creating` while the process lives.

---

## Phase 10: User Story 7 — The evidence is on record (P3)

**Goal**: the compatibility report, upgrade notes and project guidance say what changed (FR-021).

- [X] T091 [P] [US7] `docs/compatibility/OPENSTACK_COMPATIBILITY_REPORT.md`: Block Storage per release
  (`3.0`–`3.71`, `updated`, the policy defaults per value, removed and added paths) and the persona
  enforcement per service, with register entry 9 named for Network's member actions
- [X] T092 [P] [US7] `docs/UPGRADING.md`: `reader` is enforced in every service (Block Storage under
  `actual` only); tokens list implied roles and `manager` is seeded; manager- and admin-only operations
  closed to members (FR-011, FR-017); users holding only operator-defined roles lose access as
  upstream; `all_tenants` from a non-administrator is refused; Identity: self-service user update
  closed, token validation and revocation need a caller token, project and domain show open to
  members; Network: readers can no longer change router interfaces or trunk subports; `PATCH`
  volume/snapshot → `PUT`, `quota-sets` → `os-quota-sets`, restore → `…/restore`; Block Storage
  answers `404`, not `405`, for an unrouted method; snapshot metadata validated; quota overflow `413`;
  `/v3/s3tokens` and `/v3/ec2tokens` need a token holding `admin` or `service` (RGW's
  `rgw_keystone_admin_*` user); Compute's four `os-get*Console` actions exist at 2.1–2.5 only
- [X] T093 [P] [US7] `CLAUDE.md`: the *Project Isolation* bullet on `?all_tenants` ("silently ignored,
  not refused") → refused `403` as upstream; the `common.HasRole` / `common.OwnerOrAdmin` guidance gains
  `common.Enforcer` and the route wrapper as the only persona check; the *Two database backends*
  paragraph names the own-leftover sweep; check the 039 Active Technologies entry against what was
  built
- [X] T094 [US7] Spec evidence check (SC-001): re-run the contract count scripts against the final
  `RegisterRoutes` of each service (contracts' *Counts* sections) and update the numbers in the
  contracts, spec and plan where removal or addition changed them

---

## Phase 11: Polish & Cross-Cutting

- [X] T095 `test/quick_test.sh`: a personas smoke (a reader-only user reads a volume and is refused a
  create with the selected value's verdict; a member's token lists `member` and `reader`); run it
  against both values (FR-020)
- [X] T096 Run both full test commands, `go vet ./...`, `make lint`, and the whole contract suite once per value ×
  backend (a server on PostgreSQL and one on `sqlite:///…`, each with `actual` and `previous`: four runs; constitution
  *Before Merge*: both backends exercised); compare with `/tmp/issue-677/baseline.txt`: no new failure, no test skipped
  for the role change (SC-005)
  - Recorded 2026-12-23: unit suites green on both backends, `go vet` clean, lint 0 issues. Contract
    suite, 4 runs (stub server on SQLite and on a scratch PostgreSQL database × both values): 357
    pass, 18 skip, 2 fail each; the base (`1d1d234`, same runner) fails the same two in all four runs
    (`TestWS4_MetadataUserDataKey`: no metadata listener in the stub config;
    `TestGlanceDownloadImageData_Contract`: stub storage returns zeros), with the same 18 skips. The
    first run also failed contract tests this feature made stale — `os-resetNetwork` (now `400`), the
    legacy console actions (sent with no microversion, now named `2.5`, and `404` pinned at `2.6`),
    image members on a `private` image (upstream refuses: only `shared` images have members) — fixed
    in the tests; and a regression: an administrator naming a non-UUID project in
    `…/auto-allocated-topology/{project}` answered `500` on PostgreSQL and stored a network under it
    on SQLite — now `400` "invalid project_id", as network create (`namedProject`,
    `TestNeutronAutoAllocatedTopologyInvalidProject`)
- [ ] T097 Horizon (constitution *Before Merge*, UI-affecting): run `test/horizon_compat_test.sh`
  against a server with `actual` and one with `previous`; then log in to Horizon as a member-only and
  as a reader-only user and check the project overview, the volumes, instances, networks and images
  panels (reads load; a reader's create buttons answer Horizon's error message with the `403`), the
  project switcher (members' project show is open now) and token re-validation (Horizon validates
  with its own caller token). Record the outcome in the PR description; a Horizon break is a finding,
  not a skip
- [X] T098 Walk quickstart.md §1–§8 against a stub server for both values; correct the quickstart
  where it differs from what the code now does
  - Recorded 2026-12-23: §2–§7 walked with python-openstackclient 10.4.0 against a stub server on
    SQLite, both values; every outcome as written. Corrected: §1's test names; §3 (`token issue`
    shows no roles — read them from `GET /v3/auth/tokens`); §6 (the version list is at `GET /`,
    `/v3/` redirects); §7 (the client falls back to the plain zone list after the detail's `403`).
- [X] T099 SC-004 check: `grep -rn 'HasRole(c, common.Role\(Admin\|Manager\|Member\|Reader\))'
  internal --include='*.go' | grep -v _test` lists only uses that shape output or pick a visibility
  scope, none deciding a refusal; every refusal goes through `common.Enforcer`
  - Recorded 2026-12-24, after the review fixes: 39 uses, all `RoleAdmin`. Every one picks a visibility
    or listing scope or shapes output, except one that reproduces upstream's own hard-coded
    `context.is_admin` check, not a policy rule: Network's removal of a `default` security group
    (`SecurityGroupCannotRemoveDefault`). Image's two hard-coded checks (owner change, deactivated
    download) go through the enforcer as `context_is_admin`. `neutron/network.go` `create_subnet`'s
    `HasRole` picks the `404` for a network neither shared nor external; its `403` comes from the
    enforcer.
  - Re-run 2026-12-30, after the third review's fixes: 27 uses, all `RoleAdmin`, each picking a
    visibility or listing scope or shaping output; Network's `is_admin` checks go through `isAdmin`,
    and its scope through `globalScope` and `listsEveryProject`, which the grep does not match.
- [X] T100 Update the `## Checklist` comment on cloud-storage#677 (tick the done items, keep the
  rest) and the requirements checklist notes

---

## Phase 12: Branch review fixes (reviews of 2026-12-23, 2026-12-25 and 2026-12-30)

The branch review of 2026-12-23 found 0 Critical, 13 Major, 37 Minor and 12 Nit findings. SRC-1
(tokens issued before the upgrade lack implied roles) is waived: nothing is deployed. Every other
finding is fixed test-first; where a finding offered "fix or record", it is fixed.

- [X] T101 Shared policy (`internal/common`): the persona harness fails an allowed caller on any policy
  refusal (`Suite.RefusalText`, SRC-15); `…/action` bodies read as upstream's dispatchers (keyless
  one-element body `404`, Block Storage's `None`, SRC-16); `Router.Authorize(c, t, before, after...)`
  replaces Network's fail-open copy (SRC-17); `Rule.Required` keeps the logged persona (SRC-30);
  `Target.ShowOn`; `SameProjectID`, `MarkEvaluated` exported; `Router.HEAD` deleted (SRC-33, -40, -42)
- [X] T102 Identity: password change refuses a disabled user and ends the user's tokens, as an
  administrator's password or `enabled:false` update does (SRC-2); body `400`s before the policy on
  every body route (SRC-12); grant lookups role → user → project (SRC-13); `list_domain_roles`,
  `create_domain_role`, `list_role_assignments_for_tree` (SRC-14); self links at the listener's port
- [X] T103 Block Storage: quota checks never wrap and sizes follow upstream's `volume_size` schema
  (SRC-3); administrator actions write the authorized row's project (SRC-4); `create_from_image`,
  `extend_attached_volume` (SRC-5); type views and private-type visibility on every by-id route and
  `is_public` (SRC-23, -24, -26); boot-volume overflow is Compute's quota refusal (SRC-25); `ownRow`
  `500` on database errors (SRC-27); volume metadata and extra-spec creates merge; extra-spec delete
  `202`; extend-not-larger text (SRC-43, -49)
- [X] T104 Network: writes look up with the read scope, `403` for a readable resource (SRC-6, -34);
  shared address scopes readable (SRC-7); metering rules of others' shared labels hidden (SRC-8); MAC
  paths tested (SRC-11); topology `None` (SRC-31); external-network subnet create `403` (SRC-32);
  `resourceKind`, `CreatePort` split, helper cleanups (SRC-33, -35, -36, -48, -49)
- [X] T105 Compute: zero-disk rule on resize and rebuild (SRC-10); `all_tenants` scoping keeps its
  `HasRole` (SRC-18); unwired action keys `500` (SRC-19); remote-consoles schema before the lookup,
  availability after the policy (SRC-20); `network:attach_external_network` through the enforcer
  (SRC-21); migration reads `404` only on no rows, `NULL` columns rendered (SRC-22, -44, -45, -46)
- [X] T106 Image: list, create and namespace create check the request before the policy (SRC-9);
  metadef show text, one read (SRC-28); unknown tag delete `404` (SRC-29); `context_is_admin` through
  the enforcer (SRC-47); a non-administrator's `/owner` patch `403` whatever the value
- [X] T107 Tests and scripts: persona contract tests leak nothing and lock their own server; shared
  `contract.CallerClientsOn`/`NewProject` (SRC-37, -38, -39); `multi_tenant_test.sh`,
  `console_test.sh`, `quick_test.sh` (OTHER-1, -2); coverage of the listed branches (SRC-41)
- [X] T108 Docs: quickstart §8 runs both values for real (MD-1); s3tokens and RGW accepted roles
  without `reader` (MD-2, also the two RGW scripts); UPGRADING, counts, references, FR-014, compat
  report, CLAUDE.md, constitution sync, long lines (MD-3 to MD-11)
- [X] T109 Gates after the fixes (2026-12-24): `gofmt`, `go vet`, `golangci-lint` clean; unit tests green
  on SQLite and PostgreSQL; the contract suite and `test/quick_test.sh` green against a fresh server for
  `actual` and `previous`, on SQLite and PostgreSQL. The suite exposed one more stricter-than-upstream
  body check (a service create required `name`; upstream requires `type` alone), fixed test-first
- [X] T110 CLI conformance (2026-12-29): the member cases share the image before adding a member, as
  Glance requires (`image_members.py:77`), through one helper; the application-credential cases expect
  the admin's whole role chain. An application credential created with `roles` now carries the roles
  they imply as well, each checked against the token (`users.py:713-721`), fixed test-first
- [X] T111 Second branch review (2026-12-25: 0 Critical, 9 Major, 44 Minor, 10 Nit), fixed test-first:
  - Shared: Compute and Block Storage refuse a body over 114688 bytes `413` before authentication,
    oslo's sizelimit (`middleware.RequestSizeLimitMiddleware`, SRC-11); the persona harness fails an
    allowed caller answering 5xx but 501 (SRC-10)
  - Identity: token roles re-read from the assignments at every validation, a scoped token with no role
    left refused (`readProjectScope`, `applyLiveScope`, SRC-1); `services` without its unique key, a
    nameless service without `name`, `links.self` on every service (fragment
    `677-services-no-unique-key`, SRC-8); grant ids checked in upstream's order (SRC-21); password change
    and revocation proven in one transaction (SRC-22); keystone's validator message on credential PATCH
    (SRC-23); absolute EC2 credential self links (SRC-24)
  - Block Storage: administrator reach on every by-id lookup, creates in the caller's project, QoS specs
    deployment-wide (`scanReachable`, `ownRow`, SRC-2); volume types resolved as upstream, no type
    created by retype (SRC-3); one volume `404` text (SRC-25); UTC times (SRC-26); lookup errors `500`
    (SRC-27); extra-spec writes under a row lock (SRC-28); restore's status and size checks (SRC-29);
    extend's per-volume ceiling (SRC-30); volume metadata key delete `200` and `404` (SRC-31); non-UUID
    ids `404` on PostgreSQL; a volume create stores its `metadata` (found by SRC-55's contract test); one
    `common.FieldSchemaMessage` for Compute, Block Storage and Identity, a string value bare
  - Compute: resize onto a zero-disk flavor `400` for everyone (SRC-7); an action recorded once its work
    begins (`startAction`, SRC-34); every action body against upstream's schema before the policy and
    the lookup, list filters before `all_tenants` (`action_schema.go`, `serverListFilter`, SRC-35,
    SRC-37); `remote-consoles` `404` below 2.6 (SRC-36); `allow_all_filters` through the enforcer
    (SRC-38); server group delete `404` for a non-UUID id (SRC-39); one migration list renderer (SRC-40);
    `os-getConsoleOutput` honours `length`, `resize` takes an integer `flavorRef` and refuses an unknown
    flavor `400`
  - Image: deactivate/reactivate by status (SRC-4); metadef namespace and resource-type lists hide
    (SRC-5); `owner` rendered (SRC-6); no empty association `prefix` (SRC-14); an ownerless private image
    hidden, also from Compute and Block Storage (`common.VisibleImage`, SRC-15); `owner` length before
    the policy (SRC-16); member bodies as upstream (SRC-17); metadef namespace owner and visibility
    defaults (SRC-18)
  - Network: non-UUID ids `404` on PostgreSQL (SRC-9); an undone bound port create converges its node
    (SRC-42); the `service` role widens scope (`globalScope`, SRC-43); every MAC form netaddr parses
    (SRC-44); the node effects of a port-API binding asserted (SRC-45)
  - Tests, scripts and docs: shared `PersonaStep`/`CheckPersonas`/`PolicyRefusal` in the contract
    helpers (SRC-48), Block Storage persona steps for backups, transfers, groups and manage (SRC-47),
    contract comments and helpers (SRC-55); `glance_activation_test.sh` uploads before deactivating,
    `cinder_actions_test.sh` retypes to an existing type; UPGRADING, spec, plan, research, data model,
    quickstart, contracts, CLAUDE.md and the compatibility report (MD-1 to MD-7)
- [X] T112 Gates after the second review's fixes (2026-12-29): `gofmt`, `go vet`, `golangci-lint` clean,
  `go mod tidy` clean; unit tests green on SQLite and PostgreSQL; the contract suite and
  `test/quick_test.sh` green against a fresh server for `actual` and `previous` on SQLite and for `actual`
  on PostgreSQL; CLI conformance 233/233 for `actual` and `previous`
- [X] T113 Third branch review (2026-12-30: 2 Critical, 9 Major, 38 Minor, 8 Nit), fixed test-first:
  - Block Storage: a finished create and an administrator's `os-reset_status` release the reservation,
    so the sweep never removes a volume or snapshot reset to `creating` (SRC-1); volume metadata
    checked against upstream's schema on create and both writes (SRC-3, SRC-20); upstream's
    `VolumeSizeExceedsLimit` text (SRC-21), resource `404` texts (SRC-22), reset status validated
    (SRC-23), delete `202` (SRC-24); `scanReachable`, `deleteMetadataKey` and admin-reach rows
    (SRC-25 to SRC-27)
  - Network: a listing widens only where its rule holds without a project (`listsEveryProject`), so a
    `service` caller lists only what its rules grant (SRC-2); a readable foreign port's floating-IP
    association `400` (SRC-28); MAC filter converted (SRC-29); the listed project's default group
    ensured under `create_default_security_group` (SRC-30)
  - Compute: every body route and the listings' query checked against upstream's schemas before the
    policy (`schema.go`, `body_schema.go`, SRC-6); non-admin filters per microversion (SRC-4);
    `rotation` honoured (SRC-5); Nova's string `minimum` and integral floats (SRC-7); metadata and
    rebuild constraints (SRC-31); snapshot metadata stored (SRC-32); canonical UUID binding (SRC-33);
    strict `all_tenants` (SRC-34); console control characters stripped (SRC-35); dead checks removed
    (SRC-36)
  - Shared and Identity: oslo's sizelimit split — `Content-Length` before authentication, the read
    after it — on Compute, Block Storage and Identity, tested on the real engines (SRC-8, SRC-11,
    SRC-12); unscoped callers bind no project (SRC-13); one `401` for a project without a role, at
    issue and validation (SRC-14); token bodies from the validated claims (SRC-15); s3tokens domain
    test (SRC-16)
  - Image: a null `owner` as upstream (SRC-17); member ids matched without case or dashes
    (`common.MemberIDMatches`, SRC-18); compare-and-set race tests (SRC-19); protected namespace
    delete `403`, namespace rename on update, list associations (MD-5)
  - Tests, scripts and docs: Network reader steps show by id (SRC-9); token role list, admin-only
    Block Storage steps and dispatcher bodies in the contract suite (SRC-10); `CallerClients` in
    `rbac_test.go`, quota cleanup, `Personas[C]` (SRC-37, SRC-38, SRC-42, SRC-45); scripts fail on a
    failed check (OTHER-1 to OTHER-3); function lengths (SRC-39 to SRC-41); MD-1 to MD-9
- [X] T114 Gates after the third review's fixes (2026-12-30): `gofmt`, `go vet`, `golangci-lint`,
  `go mod tidy` clean; unit tests green on SQLite and PostgreSQL; the contract suite and
  `test/quick_test.sh` green against a fresh server for `actual` and `previous` on SQLite and for
  `actual` on PostgreSQL; CLI conformance 233/233 for `actual` and `previous`

---

## Dependencies & Execution Order

### Phase dependencies

- **Setup (Phase 1)** → **Foundational (Phase 2)** → every story.
- **US1 (Phase 3)** → **US2 (Phase 4)** (same table, second reading) and **US5 (Phase 8)** (the
  route record).
- **US3 (Phase 5)** needs Phase 2 only; it may run beside US1.
- **US4 (Phase 6)** needs Phase 2 plus at least one service's table per service it exercises: run it
  after US1 and US3.
- **US4a (Phase 7)** needs US3 (the service tables).
- **US6 (Phase 9)** needs Phase 2; T089 also needs US1's `RegisterRoutes` change only for merge
  order, not logic. T088 touches `internal/glance`, so run it after T053/T068 or coordinate the files.
- **US7 (Phase 10)** and **Polish (Phase 11)** come last.

### Within each story

RED tests → gate (user approval) → implementation → green. Tests marked [P] in one phase touch
different files.

### Story order

Foundational → US1 (MVP) → US2 → US3 → US4 → US4a → US5 → US6 → US7 → Polish. US3 and US6 can
proceed beside US1/US2 when staffed.

---

## Parallel Opportunities

- Phase 2 RED: T003–T009 (seven files). Implementation: T014, T015 beside T011–T013; T019–T024 (one
  package each).
- US1: T026–T028 RED; T032–T036 (separate Cinder files) after T030–T031.
- US3: T045–T049 RED (one per service); T051–T054 (one service each); T057 (four contract packages).
- US4a: T061–T064 RED; T066–T069.
- US5: T071–T073 RED.
- US6: T080–T084 RED; T086 and T087 (separate files).
- US7: T091–T093.

### Example: US3 implementation in parallel

```text
Task: "T051 Compute policy.go, registration, ServerAction authorize"
Task: "T052 Network policy.go, refusal composer, list_scope reader clause"
Task: "T053 Image policy.go, 404/403 on get_image"
Task: "T054 Identity policy.go, the 38 RequireAdmin sites"
```

---

## Implementation Strategy

### MVP (US1)

Phase 1 → Phase 2 → Phase 3: under `actual`, Block Storage refuses a reader's writes and closes the
admin-only gaps. Stop and validate with quickstart §4.

### Incremental

US2 (Gazpacho reading) → US3 (the other services) → US4/US4a (chain end to end, manager and admin
rows, field rules) → US5 (paths) → US6 (schema, overflow, leftovers) → US7 (docs) → Polish.

### Counts

| Phase | Tasks |
|---|---|
| Setup | 2 (T001–T002) |
| Foundational | 23 (T003–T025) |
| US1 | 15 (T026–T040) |
| US2 | 4 (T041–T044) |
| US3 | 13 (T045–T057) |
| US4 | 3 (T058–T060) |
| US4a | 10 (T061–T070) |
| US5 | 9 (T071–T079) |
| US6 | 11 (T080–T090) |
| US7 | 4 (T091–T094) |
| Polish | 6 (T095–T100) |
| Review fixes | 14 (T101–T114) |
| **Total** | **114** |
