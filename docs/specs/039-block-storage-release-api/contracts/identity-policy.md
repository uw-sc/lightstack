# Contract: Identity API persona table (Keystone, both releases)

Per registered route, which upstream rule Keystone checks, when it checks it relative to the
target lookup, which persona passes for a project-scoped (or unscoped) token, and what a refusal
answers. The table holds for `actual` and `previous` alike. The one release difference is
`identity:revoke_tokens_for_user`, which exists in Hibiscus alone; Lightstack registers
`DELETE /v3/users/:id/tokens` under `actual` only (SPEC-037).

## Sources

- Rule strings: `keystone/common/policies/*.py` in `stable/2026.1` and `stable/2026.2`, extracted
  by an AST read of the files (a throwaway script, not in the repository). 203
  and 204 rules. The only difference is the added `revoke_tokens_for_user`.
- Enforcement and order (line numbers from `stable/2026.2`): `keystone/api/{auth,users,projects,
  groups,roles,role_assignments,domains,services,endpoints,credentials,s3tokens,ec2tokens}.py` and
  `keystone/common/rbac_enforcer/enforcer.py:325-497`. `keystone/api/` differs between the two
  releases only in `users.py` (the new `UserTokensResource`, access-rule arguments), `auth.py`
  (revoke `cascade`) and `_shared/` (delegated-method set).
- Scope: enforced in both releases (`oslo.policy` 2026.1 defaults `enforce_scope=True`; 2026.2
  always enforces, `policy.py:1121-1147`). Every rule this table names lists `project` in
  `scope_types`, except `get_auth_projects`, which has no `scope_types`. oslo treats a token
  without system or domain scope (project-scoped or unscoped) as `project`, so no route here
  refuses on scope. A scope refusal would read as `ForbiddenAction(action=<rule>)`
  (`enforcer.py:135-136`).
- Clauses that never hold for Lightstack tokens: `system_scope:all`, `domain_id:%(…)s` (the
  credential `domain_id` is `None` for a project-scoped token, `common/context.py:65`),
  `token.domain.id:…`, and `is_admin:1`.

## Personas

Roles are as the token carries them, implied roles included (`admin` → `manager` → `member` →
`reader`).

| Persona | Upstream check | Meaning |
|---|---|---|
| `admin` | `admin_required` = `role:admin or is_admin:1` | administrator, any project |
| `self` | `user_id:%(user_id)s` (URL) or `user_id:%(target.user.id)s` | the token's user is the user named; any role, unscoped included |
| `owner` | `user_id:%(target.credential.user_id)s` / app credential's `user_id` | the token's user owns the looked-up credential |
| `self+member` / `owner+member` | `role:member and user_id:%(target.credential.user_id)s` | as above, and `member` in the token |
| `project` | `project_id:%(target.project.id)s` | the token is scoped to the target project; any role |
| `domain-of-project` | `token.project.domain.id:%(target.domain.id)s` | the target domain is the domain of the token's project; any role |
| `manager:role-name` | `role:manager and rule:domain_managed_target_role` | `manager` in the token, and the target role is named `manager`, `member` or `reader` |
| `subject` | `token_subject` = `user_id:%(target.token.user_id)s` | the X-Subject-Token belongs to the caller's user |
| `service` | `service_role` = `role:service` | |
| `any` | empty rule | any authenticated caller |
| `none` | not enforced (`@unenforced_api`) | no token needed |

## Refusal shape

`403` in Keystone's envelope, `{"error": {"code": 403, "message": …, "title": "Forbidden"}}`.
Lightstack renders it through `common.MarkIdentityErrors` (`internal/keystone/handlers.go:58`).
The message is "You are not authorized to perform the requested action: <rule>."
(`keystone/exception.py:395-398`, raised by `enforcer.py:121-136` with `action=<rule>`). For
example: "You are not authorized to perform the requested action: identity:ec2_create_credential."

An unauthenticated call to an enforced route answers `401` before any rule
(`_assert_is_authenticated`, `enforcer.py:413`).

### When the target is looked up (404 vs 403)

`enforce_call` builds its target before it checks the rule (`enforcer.py:425-470`). Three shapes
occur:

- **policy → 404**: the resource sets `build_target` or `target_attr` and swallows `NotFound`
  (users, projects, groups, domains `GET`, credentials). A missing target fails every non-admin
  clause, so a non-admin gets **403** whether or not the resource exists, and an administrator gets
  404.
- **404 → policy**: no explicit target, and the resource class has `member_key` plus
  `get_member_from_driver`. The enforcer loads the target itself and re-raises `NotFound`
  (`enforcer.py:183-251`, `:434-447`). This applies to `DELETE /v3/groups/:id`,
  `PATCH`/`DELETE /v3/domains/:id` and `GET`/`PATCH`/`DELETE /v3/roles/:id`. The grant routes behave
  the same way: their `build_target` raises for a missing role, user or project
  (`projects.py:362-390`), and `revoke_grant` alone tolerates a missing user. The EC2 get and delete
  routes also look up the credential first (`users.py:170-179`).
- **schema → …**: `@validation.request_body_schema`/`request_query_schema` run before the handler,
  so a malformed body or query answers 400 before any rule (users `POST`/`PATCH`; projects `GET`
  list, `POST`, `PATCH`; groups `POST`/`PATCH`; roles `GET` list, `POST`, `PATCH`; domains `GET`
  list, `POST`, `PATCH`; services `GET`, `POST`, `PATCH`; endpoints `GET`, `POST`; credentials
  `GET` list, `POST`, `PATCH`; role assignments; app credential `POST`).

## Version and authentication

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/` | — | — | `none` | — |
| GET | `/v3` | — | — | `none` | — |
| POST | `/v3/auth/tokens` | not enforced (`auth.py:319-320`) | — | `none` (the body's credentials) | 401 on bad credentials |
| GET | `/v3/auth/tokens` | `identity:validate_token` (`HEAD` → `check_token`) (`auth.py:279-292`) | caller authenticated (401) → subject token validated during target extraction (404 "Could not find token: <id>.", `enforcer.py:258-292`; a token that does not validate — garbage, expired, revoked, its project deleted or disabled — is TokenNotFound, `token/provider.py` `validate_token`; Lightstack names it `requested`, never echoing the token) → policy | `admin`, `service`, `subject` | 403 |
| DELETE | `/v3/auth/tokens` | `identity:revoke_token` (`auth.py:338-347`) | caller authenticated → subject validated (404) → policy | `admin`, `subject` | 403 |
| GET | `/v3/auth/projects` | `identity:get_auth_projects` (empty; `auth.py:123-129`) | — | `any` | — |
| POST | `/v3/s3tokens` | `identity:s3tokens_validate` = `rule:service_or_admin` (`s3tokens.py:102-108`) | policy first | `admin`, `service` | 403 |
| POST | `/v3/ec2tokens` | `identity:ec2tokens_validate` = `rule:service_or_admin` (`ec2tokens.py:64-70`) | policy first | `admin`, `service` | 403 |

## Users

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v3/users` | `identity:list_users` (`users.py:297-316`) | policy | `admin` | 403 |
| POST | `/v3/users` | `identity:create_user` (`users.py:342-351`) | schema → policy | `admin` | 403 |
| GET | `/v3/users/:id` | `identity:get_user` (`users.py:237-247`) | policy → 404 | `admin`, `self` | 403 |
| PATCH | `/v3/users/:id` | `identity:update_user` (`users.py:252-261`) | schema → policy → 404; a new `password` or `enabled: false` writes a user revocation event (`identity/core.py:1375-1379`) | `admin` (**not** `self`) | 403 |
| DELETE | `/v3/users/:id` | `identity:delete_user` (`users.py:272-283`) | policy → 404 | `admin` | 403 |
| POST | `/v3/users/:id/password` | not enforced (`users.py:366-383`); the original password authorizes | body schema 400 → a user that does not exist or a wrong original password: AssertionError "Invalid user / password" (`identity/backends/sql.py:63-74`) → 401 with SecurityError's generic text "The request you have made requires authentication." (`insecure_debug` off; `exception.py:260-316`) → a disabled user: `UserDisabled` 401 "The account is disabled for user: <id>." (`sql.py:75-76`, `exception.py:357-358`) → changed; a user revocation event ends the user's tokens (`identity/core.py:1702`) | `none`: no token needed, no role, no self check | — |
| GET | `/v3/users/:id/projects` | `identity:list_user_projects` (`users.py:392-398`) | policy (target user; missing → non-admin 403) → list | `admin`, `self` | 403 |
| GET | `/v3/users/:id/groups` | `identity:list_groups_for_user` (`user_id:%(user_id)s`, the URL; `users.py:411-422`) | policy → list | `admin`, `self` | 403 |
| DELETE | `/v3/users/:id/tokens` | `identity:revoke_tokens_for_user` = `rule:admin_or_owner` (2026.2 only; `users.py:949-966`) | policy → 404 user | `admin`, `self` | 403 |

## Application credentials

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| POST | `/v3/users/:id/application_credentials` | `identity:create_application_credential` = `user_id:%(user_id)s` (no admin clause), then inline `oslo_context.user_id != user_id` (`users.py:769-785`) | schema → policy → delegated/restricted checks | `self` only; the **administrator is refused** for another user | 403 rule; inline: "You are not authorized to perform the requested action: Cannot create an application credential for another user." |
| GET | `/v3/users/:id/application_credentials` | `identity:list_application_credentials` (`rule:owner`, URL; `users.py:747-756`) | query schema → policy | `admin`, `self` | 403 |
| GET | `/v3/users/:id/application_credentials/:cred_id` | `identity:get_application_credential`; the URL `user_id` is replaced by the credential's (`users.py:182-215`, `:834-843`) | credential lookup (missing → URL user kept) → policy → 404 | `admin`, `owner` | 403 |
| DELETE | `/v3/users/:id/application_credentials/:cred_id` | `identity:delete_application_credential` (same rewrite; `users.py:851-863`) | lookup → policy → restricted check → 404 | `admin`, `owner` | 403 |

## EC2 credentials

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| POST | `/v3/users/:id/credentials/OS-EC2` | `identity:ec2_create_credential`, target `credential.user_id` = URL user (`users.py:473-485`) | **policy first** → `get_user` 404 → `get_project(tenant_id)` 404 → delegated-token 403 | `admin`, `self+member` | 403 `identity:ec2_create_credential` |
| GET | `/v3/users/:id/credentials/OS-EC2` | `identity:ec2_list_credentials` (`rule:owner`, URL; `users.py:456-464`) | policy → delegated 403 → `get_user` 404 | `admin`, `self` | 403 |
| GET | `/v3/users/:id/credentials/OS-EC2/:access` | `identity:ec2_get_credential`, target = the credential found by `sha256(access)` (`users.py:516-525`) | **credential lookup 404** ("Could not find credential: <sha256>.") → policy on the **credential's** user (the URL user is not checked against it) → `get_user(URL)` 404 → non-EC2 type 401 "EC2 access key not found." → delegated 403 | `admin`, `owner` | 403 |
| DELETE | `/v3/users/:id/credentials/OS-EC2/:access` | `identity:ec2_delete_credential` (`users.py:533-542`) | as `GET` | `admin`, `owner+member` | 403 `identity:ec2_delete_credential` |

## Projects and grants

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v3/projects` | `identity:list_projects` (`projects.py:164-178`) | query schema → policy | `admin` | 403 |
| POST | `/v3/projects` | `identity:create_project` (`projects.py:203-213`) | schema → policy | `admin` | 403 |
| GET | `/v3/projects/:id` | `identity:get_project` (`projects.py:107-116`) | policy (missing → non-admin 403) → 404 | `admin`, `project` | 403 |
| PATCH | `/v3/projects/:id` | `identity:update_project` (`projects.py:122-131`) | schema → policy → 404 | `admin` | 403 |
| DELETE | `/v3/projects/:id` | `identity:delete_project` (`projects.py:140-149`) | policy → 404 | `admin` | 403 |
| PUT | `/v3/projects/:id/users/:user_id/roles/:role_id` | `identity:create_grant` (`projects.py:421-436`) | role, user, project lookups (404) → policy | `admin` | 403 |
| DELETE | `/v3/projects/:id/users/:user_id/roles/:role_id` | `identity:revoke_grant` (`projects.py:447-462`) | role and project lookups (404; a missing user is tolerated) → policy | `admin` | 403 |
| GET | `/v3/projects/:id/users/:user_id/roles` | `identity:list_grants` (`projects.py:476-490`) | user and project lookups (404) → policy | `admin` | 403 |
| GET | `/v3/projects/:id/users/:user_id/roles/:role_id` | `identity:check_grant` (`projects.py:396-410`) | role, user, project lookups (404) → policy | `admin` | 403 |

## Groups

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v3/groups` | `identity:list_groups` (`groups.py:61-72`) | policy | `admin` | 403 |
| POST | `/v3/groups` | `identity:create_group` (`groups.py:89-98`) | schema → policy | `admin` | 403 |
| GET | `/v3/groups/:id` | `identity:get_group` (`groups.py:117-126`) | policy → 404 | `admin` | 403 |
| PATCH | `/v3/groups/:id` | `identity:update_group` (`groups.py:131-140`) | schema → policy → 404 | `admin` | 403 |
| DELETE | `/v3/groups/:id` | `identity:delete_group` (`groups.py:150-155`) | **404 → policy** (inferred target) | `admin` | 403 |
| GET | `/v3/groups/:id/users` | `identity:list_users_in_group` (`groups.py:163-181`) | policy (missing group swallowed) → 404 | `admin` | 403 |
| PUT | `/v3/groups/:id/users/:user_id` | `identity:add_user_to_group` (`groups.py:229-243`) | policy (missing swallowed) → 404 | `admin` | 403 |
| DELETE | `/v3/groups/:id/users/:user_id` | `identity:remove_user_from_group` (`groups.py:245-258`) | policy → 404 | `admin` | 403 |

## Roles and role assignments

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v3/roles` | `identity:list_roles`; with `?domain_id` `identity:list_domain_roles` (`roles.py:46-60`) | query schema → policy | `admin` (the `role:manager and not domain_id:None` clause never holds without domain scope) | 403 |
| POST | `/v3/roles` | `identity:create_role`; with a body `domain_id` `identity:create_domain_role` (`roles.py:76-88`) | schema → policy | `admin` | 403 |
| GET | `/v3/roles/:id` | `identity:get_role` (domain role: `get_domain_role`) (`roles.py:109-140`) | **404 → policy** (inferred target) | `admin`, `manager:role-name` | 403 |
| PATCH | `/v3/roles/:id` | `identity:update_role` (`roles.py:144-170`) | schema → **404 → policy** | `admin` | 403 |
| DELETE | `/v3/roles/:id` | `identity:delete_role` (`roles.py:178-205`) | **404 → policy** | `admin` | 403 |
| GET | `/v3/role_assignments` | `identity:list_role_assignments`; with `include_subtree` (any value but `0`) `…_for_tree` (`role_assignments.py:45-80`, `:98-127`) | query schema (`include_subtree` without `scope.project.id`: 400 "'scope.project.id' is a dependency of 'include_subtree'", `assignment/schema.py:381`) → with `include_subtree`, the project's lookup (404) → policy | `admin` | 403 |

## Domains

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v3/domains` | `identity:list_domains` (`domains.py:137-149`) | query schema → policy | `admin` | 403 |
| POST | `/v3/domains` | `identity:create_domain` (`domains.py:160-165`) | schema → policy | `admin` | 403 |
| GET | `/v3/domains/:id` | `identity:get_domain` (`domains.py:89-98`) | policy (missing swallowed) → 404 | `admin`, `domain-of-project` | 403 |
| PATCH | `/v3/domains/:id` | `identity:update_domain` (`domains.py:103-108`) | schema → **404 → policy** | `admin` | 403 |
| DELETE | `/v3/domains/:id` | `identity:delete_domain` (`domains.py:116-121`) | **404 → policy** → enabled domain 403 "Cannot delete a domain that is enabled, please disable it first." (`resource/core.py:916-922`) | `admin` | 403 |
| GET | `/v3/domains/:id/config` | `identity:get_domain_config` (`domains.py:190-228`) | domain lookup deferred → policy → 404 | `admin` | 403 |

## Services and endpoints

`ServiceResource` and `EndpointResource` set no `get_member_from_driver`, so the rule is checked
before any lookup.

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v3/services` | `identity:list_services` (`services.py:34-40`) | query schema → policy | `admin` | 403 |
| POST | `/v3/services` | `identity:create_service` (`services.py:47-52`) | schema → policy | `admin` | 403 |
| GET | `/v3/services/:id` | `identity:get_service` (`services.py:67-72`) | query schema → policy → 404 | `admin` | 403 |
| PATCH | `/v3/services/:id` | `identity:update_service` (`services.py:77-82`) | schema → policy → 404 | `admin` | 403 |
| DELETE | `/v3/services/:id` | `identity:delete_service` (`services.py:90-91`) | policy → 404 | `admin` | 403 |
| GET | `/v3/endpoints` | `identity:list_endpoints` (`endpoints.py:78-85`) | query schema → policy | `admin` | 403 |
| POST | `/v3/endpoints` | `identity:create_endpoint` (`endpoints.py:95-100`) | schema → policy | `admin` | 403 |
| DELETE | `/v3/endpoints/:id` | `identity:delete_endpoint` (`endpoints.py:143-144`) | policy → 404 | `admin` | 403 |

## Credentials

| Method | Path | Upstream rule(s) checked | When | Persona | Refusal |
|---|---|---|---|---|---|
| GET | `/v3/credentials` | `identity:list_credentials` (target: caller's own user, so it passes), then `identity:get_credential` as a filter on each row (`credentials.py:175-215`) | query schema → policy → filter | `any` (own rows); `admin` (all) | — (rows filtered out) |
| POST | `/v3/credentials` | `identity:create_credential`, target = the body credential (`credentials.py:219-234`) | schema → policy → delegated 403 | `admin`, `self` (`credential.user_id` is the caller) | 403 |
| GET | `/v3/credentials/:id` | `identity:get_credential` (`credentials.py:269-284`) | policy (missing → non-admin 403) → 404 → delegated 403 | `admin`, `owner` | 403 |
| PATCH | `/v3/credentials/:id` | `identity:update_credential`, twice: on the stored credential and on stored + body (`credentials.py:289-310`) | schema → policy → 404 → delegated → blob keys 400 → policy again | `admin`, `owner` | 403 |
| DELETE | `/v3/credentials/:id` | `identity:delete_credential` (`credentials.py:315-330`) | policy → 404 → delegated 403 | `admin`, `owner` | 403 |

## Sub-rules and inline checks

| Route | Condition | Upstream check | Refusal |
|---|---|---|---|
| GET `/v3/auth/tokens` | subject token of another user | `token_subject` fails unless `admin`/`service` | 403 `identity:validate_token` |
| DELETE `/v3/auth/tokens` | `?cascade=false` (2026.2) | none: it only selects the revocation | — |
| GET `/v3/roles/:id` | target role named `manager`, `member` or `reader`, caller holds `manager` | `domain_managed_target_role` (`common/policies/base.py:107`) | — (allowed) |
| GET `/v3/roles`, POST `/v3/roles` | `?domain_id` / body `domain_id` | `list_domain_roles` / `create_domain_role` (admin) | 403 with that rule's name |
| GET `/v3/role_assignments` | `?include_subtree` | `list_role_assignments_for_tree` (admin) | 403 |
| PATCH `/v3/credentials/:id` | body changes `user_id` to another user | second `update_credential` check on the merged credential | 403. N/A for Lightstack: its PATCH takes `blob` only (SPEC-037) |
| POST `…/application_credentials` | URL user ≠ token user, administrator included | inline `ForbiddenAction` (`users.py:781-785`) | 403 "…action: Cannot create an application credential for another user." |
| any EC2 route, any `/v3/credentials` route | token issued through a delegated method (trust, OAuth, `application_credential`, `ec2credential`) | `_require_primary_auth_for_ec2` / `_require_primary_auth` (`users.py:98-107`, `credentials.py:37-67`) | 403 "…action: Delegated tokens cannot access credentials directly." N/A today: Lightstack issues `password` and `token` tokens only (`AuthenticatePassword`, `AuthenticateToken`, `auth.go`) |
| POST `…/credentials/OS-EC2` | `tenant_id` | `get_project(tenant_id)` only; no role on it is required, and the credential keeps it (201). A credential for a project its user holds no role on authenticates nothing: `/v3/s3tokens` and `/v3/ec2tokens` answer 401 | 404 ProjectNotFound |

## Lightstack today vs upstream

Rows that differ. Lightstack file:line is at the branch's base, `18aea63`.

| Route | Lightstack today | Upstream (both releases) |
|---|---|---|
| GET `/v3/auth/tokens` | registered on the unauthenticated `auth` group (`handlers.go:54-57`; the server adds no auth middleware, `cmd/lightstack/main.go:821-851`): no X-Auth-Token needed, **any holder of a subject token may validate it**, and no `subject`/`admin`/`service` check (`handlers.go:308-333`); an invalid subject answers 401 "invalid token" (`handlers.go:315-322`) | caller authenticated; `identity:validate_token` (`admin`, `service`, `subject`); invalid subject 404 |
| DELETE `/v3/auth/tokens` | same group: no caller token, no `subject`/`admin` check (`handlers.go:336-374`); invalid subject 404 (matches) | caller authenticated; `identity:revoke_token` (`admin`, `subject`) |
| POST `/v3/s3tokens`, `/v3/ec2tokens` | public, self-validating (SPEC-014; `handlers.go:62-63`) | `admin`, `service` (`service_or_admin`), policy first: `401` without a token, `403` for another caller (clarification 2026-12-21) |
| PATCH `/v3/users/:id` | `self` may change `name`, `email`, `description` (`handlers.go:1476-1508`); texts "cannot update another user" (`:1478`), "admin role required to set password or enabled" (`:1506`) | `admin` only: `identity:update_user` |
| POST `/v3/users/:id/password` | token required (management group); `self` or `admin` (`handlers.go:1634-1636`); text "cannot change another user's password" (`:1635`) | not enforced: no token, no policy; the original password is the authorization |
| POST `/v3/users/:id/application_credentials` | `self` or `admin` (`denyIfNotSelfOrAdmin`, `application_credentials.go:98`) | `self` only; the administrator is refused |
| GET/DELETE `/v3/users/:id/application_credentials/:cred_id` | checks the URL user (`application_credentials.go:264`, `:328`), then looks up by (user, id): another user's credential named under one's own id → 404 | checks the credential's owner: 403 |
| POST `/v3/users/:id/credentials/OS-EC2` | `self` with any role (`ec2_credentials.go:77`); a non-admin's `tenant_id` is replaced by its token's project (`:88-91`) | `self+member` (a reader-only user is refused); `tenant_id` may name any existing project |
| DELETE `/v3/users/:id/credentials/OS-EC2/:access` | `self` with any role, URL user (`ec2_credentials.go:234`); a missing key answers 404 after the 403 | `owner+member` of the credential; the credential lookup 404 comes **before** the 403 |
| GET `/v3/users/:id/credentials/OS-EC2/:access` | URL `self` → 403 first, then (user, access) lookup (`ec2_credentials.go:201-215`) | credential lookup 404 first, then `owner` of the credential |
| GET `/v3/projects/:id` | `admin` only (`handlers.go:652`) | `admin` or `project` (any role on that project) |
| GET `/v3/domains/:id` | `admin` only (`domains.go:148`) | `admin` or `domain-of-project` |
| GET `/v3/roles/:id` | `admin` only (`handlers.go:925`), 403 before 404 | `admin` or `manager:role-name`; 404 before 403 |
| PATCH/DELETE `/v3/roles/:id`, DELETE `/v3/groups/:id`, PATCH/DELETE `/v3/domains/:id`, the 4 grant routes | `RequireAdmin` first, then the 404 (`handlers.go:1008,1064,1100,1155,1190,1243`, `groups.go:259`, `domains.go:205,300`) | the lookup's 404 first, then 403 |
| GET/PATCH/DELETE `/v3/credentials/:id` | registered on the `val` group (`handlers.go:177-179`): a malformed id answers 404 before the handler; then `credentialOwnerOrViewer` answers 404 for a missing credential **before** 403 (`credentials.go:130-148`) | non-admin: 403 first (a missing target fails the owner clause); admin: 404 |
| DELETE `/v3/domains/:id` (enabled) | 403 "cannot delete enabled domain; disable it first" (`domains.go:320`) | 403 "Cannot delete a domain that is enabled, please disable it first." (not a policy refusal) |

Rows not listed match: `admin`-only collections and writes (users, projects, groups, roles, role
assignments, domains, domain config, services, endpoints); `self`/`admin` user reads, user projects,
user groups, app credential list, EC2 list, user-token revocation; `/v3/credentials` list, create
and owner checks; `GET /v3/auth/projects`.

### Lightstack refusal texts to replace (FR-005)

| Lightstack file:line | Lightstack text | Upstream text |
|---|---|---|
| 38 `RequireAdmin(c, "keystone:identity-management")` sites: `handlers.go` (16), `groups.go` (8), `domains.go` (6), `services.go` (8); text `internal/common/authz.go:19-20` | Policy doesn't allow keystone:identity-management to be performed. Admin role required. | You are not authorized to perform the requested action: identity:<route's rule>. (e.g. `identity:list_users`, `identity:create_grant`, `identity:get_domain_config`) |
| `handlers.go:1374` | admin role required to create users | …: identity:create_user. |
| `handlers.go:1478`, `:1506` | cannot update another user / admin role required to set password or enabled | …: identity:update_user. |
| `handlers.go:1597` | admin role required to delete users | …: identity:delete_user. |
| `handlers.go:1635` | cannot change another user's password | none: upstream has no policy on this route |
| `ec2_credentials.go:60` (`denyIfNotSelfOrAdmin`, 12 callers) | cannot manage another user's resources | per caller: `identity:get_user` (`handlers.go:535`), `identity:list_user_projects` (`:1703`), `identity:list_groups_for_user` (`:1763`), `identity:list_application_credentials` / `create_application_credential` / `get_application_credential` / `delete_application_credential` (`application_credentials.go:25,98,264,328`), `identity:revoke_tokens_for_user` (`user_tokens.go:16`), `identity:ec2_create_credential` / `ec2_list_credentials` / `ec2_get_credential` / `ec2_delete_credential` (`ec2_credentials.go:77,158,201,234`) |
| `credentials.go:90` | cannot create credentials for another user | …: identity:create_credential. |
| `credentials.go:145` | cannot manage another user's credentials | …: identity:get_credential. / identity:update_credential. / identity:delete_credential. |
| `domains.go:320` | cannot delete enabled domain; disable it first | Cannot delete a domain that is enabled, please disable it first. |

## Counts

Derived by command:

- Registered routes: `RegisterRoutes` (`handlers.go:51-203`) **67** under `actual`, `GET /`
  included, and **66** under `previous` (`DELETE /v3/users/:id/tokens` is `actual`-only):
  `awk '/^func \(svc \*Service\) RegisterRoutes/,/^}/' internal/keystone/handlers.go | grep -cE '^\s*[A-Za-z0-9_.()]*\b(GET|POST|PUT|PATCH|DELETE)\("'`
  → 67, one inside `if svc.release.Identity.UserTokens`; the engine `ksPolicyEngine` builds serves
  67 and 66. The health routes `checker.Register` adds (`cmd/lightstack/main.go:831`) are not
  Identity API routes.
- Every one of the 67 appears exactly once in the family tables above (checked against the test's
  copy of these tables by `TestKeystoneRouteRecord`).
- Before this feature (commit `18aea63`): `RequireAdmin(c, "keystone:identity-management")` sites: 38.
  `denyIfNotSelfOrAdmin` callers: 12. The final code has neither; the routes' rules replace them.
- Upstream rules: 203 (2026.1) and 204 (2026.2), helpers included. The contract names 65 distinct
  `identity:` rules, each present in the 2026.2 extraction.
