package nova

import (
	"errors"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// Compute's policy: upstream Nova's rules (nova/policies/*.py, identical in 2026.1 and 2026.2) under
// their new defaults, the same for both entries. contracts/compute-policy.md lists every route's and
// action's rule, its persona and when it is checked (SPEC-039 R3, R4).

// The personas of nova/policies/base.py, as checks.
var (
	// anyCaller is "@".
	anyCaller = []common.Check{{Persona: common.Any, On: common.None}}
	// projectReader is PROJECT_READER_OR_ADMIN.
	projectReader = common.AdminOr(common.Check{Persona: common.Reader, On: common.Project})
	// projectMember is PROJECT_MEMBER_OR_ADMIN.
	projectMember = common.AdminOr(common.Check{Persona: common.Member, On: common.Project})
	// projectManager is PROJECT_MANAGER_OR_ADMIN.
	projectManager = common.AdminOr(common.Check{Persona: common.Manager, On: common.Project})
	// adminAPI is ADMIN: context_is_admin.
	adminAPI = common.AdminOr()
	// adminOrUser is ADMIN or user_id:%(user_id)s, the key-pair rules.
	adminOrUser = common.AdminOr(common.Check{Persona: common.Any, On: common.User})
)

// rule is an upstream rule with its new default.
func rule(name string, checks []common.Check) common.Rule {
	return common.Rule{Name: name, Checks: checks}
}

// Servers, metadata, tags, instance actions.
var (
	ruleServersIndex      = rule("os_compute_api:servers:index", projectReader)
	ruleServersDetail     = rule("os_compute_api:servers:detail", projectReader)
	ruleServersCreate     = rule("os_compute_api:servers:create", projectMember)
	ruleServersShow       = rule("os_compute_api:servers:show", projectReader)
	ruleServersUpdate     = rule("os_compute_api:servers:update", projectMember)
	ruleServersDelete     = rule("os_compute_api:servers:delete", projectMember)
	ruleServerDiagnostics = rule("os_compute_api:os-server-diagnostics", adminAPI)
	ruleInstanceActions   = rule("os_compute_api:os-instance-actions:list", projectReader)
	ruleInstanceAction    = rule("os_compute_api:os-instance-actions:show", projectReader)

	// Sub-rules of the server routes (contract *Sub-rules and field-level rules*).
	ruleServersIndexAllTenants  = rule("os_compute_api:servers:index:get_all_tenants", adminAPI)
	ruleServersDetailAllTenants = rule("os_compute_api:servers:detail:get_all_tenants", adminAPI)
	ruleServersCreateZeroDisk   = rule("os_compute_api:servers:create:zero_disk_flavor", adminAPI)
	ruleServersAllowAllFilters  = rule("os_compute_api:servers:allow_all_filters", adminAPI)
	ruleAttachExternalNetwork   = rule("network:attach_external_network", adminAPI)

	ruleMetadataIndex     = rule("os_compute_api:server-metadata:index", projectReader)
	ruleMetadataCreate    = rule("os_compute_api:server-metadata:create", projectMember)
	ruleMetadataUpdateAll = rule("os_compute_api:server-metadata:update_all", projectMember)

	ruleTagsIndex     = rule("os_compute_api:os-server-tags:index", projectReader)
	ruleTagsUpdateAll = rule("os_compute_api:os-server-tags:update_all", projectMember)
	ruleTagsDeleteAll = rule("os_compute_api:os-server-tags:delete_all", projectMember)
	ruleTagsUpdate    = rule("os_compute_api:os-server-tags:update", projectMember)
	ruleTagsDelete    = rule("os_compute_api:os-server-tags:delete", projectMember)
)

// Flavors, key pairs.
var (
	ruleFlavorCreate           = rule("os_compute_api:os-flavor-manage:create", adminAPI)
	ruleFlavorDelete           = rule("os_compute_api:os-flavor-manage:delete", adminAPI)
	ruleFlavorExtraSpecsIndex  = rule("os_compute_api:os-flavor-extra-specs:index", projectReader)
	ruleFlavorExtraSpecsCreate = rule("os_compute_api:os-flavor-extra-specs:create", adminAPI)
	ruleFlavorExtraSpecsShow   = rule("os_compute_api:os-flavor-extra-specs:show", projectReader)
	ruleFlavorExtraSpecsUpdate = rule("os_compute_api:os-flavor-extra-specs:update", adminAPI)
	ruleFlavorExtraSpecsDelete = rule("os_compute_api:os-flavor-extra-specs:delete", adminAPI)
	ruleFlavorAccess           = rule("os_compute_api:os-flavor-access", adminAPI)
	flavorActions              = map[string]common.Rule{
		"addTenantAccess":    rule("os_compute_api:os-flavor-access:add_tenant_access", adminAPI),
		"removeTenantAccess": rule("os_compute_api:os-flavor-access:remove_tenant_access", adminAPI),
	}

	ruleKeypairsIndex  = rule("os_compute_api:os-keypairs:index", adminOrUser)
	ruleKeypairsCreate = rule("os_compute_api:os-keypairs:create", adminOrUser)
	ruleKeypairsShow   = rule("os_compute_api:os-keypairs:show", adminOrUser)
	ruleKeypairsDelete = rule("os_compute_api:os-keypairs:delete", adminOrUser)
)

// Deployment views, usage, server groups, migrations.
var (
	ruleHypervisorsList       = rule("os_compute_api:os-hypervisors:list", adminAPI)
	ruleHypervisorsListDetail = rule("os_compute_api:os-hypervisors:list-detail", adminAPI)
	ruleHypervisorsStatistics = rule("os_compute_api:os-hypervisors:statistics", adminAPI)
	ruleAvailabilityZoneList  = rule("os_compute_api:os-availability-zone:list", anyCaller)
	ruleAvailabilityZoneDtl   = rule("os_compute_api:os-availability-zone:detail", adminAPI)
	ruleLimits                = rule("os_compute_api:limits", anyCaller)
	ruleServicesList          = rule("os_compute_api:os-services:list", adminAPI)
	ruleTenantUsageList       = rule("os_compute_api:os-simple-tenant-usage:list", adminAPI)
	ruleTenantUsageShow       = rule("os_compute_api:os-simple-tenant-usage:show", projectReader)

	ruleServerGroupsIndex  = rule("os_compute_api:os-server-groups:index", projectReader)
	ruleServerGroupsCreate = rule("os_compute_api:os-server-groups:create", projectMember)
	ruleServerGroupsShow   = rule("os_compute_api:os-server-groups:show", projectReader)
	ruleServerGroupsDelete = rule("os_compute_api:os-server-groups:delete", projectMember)

	ruleMigrationsIndex            = rule("os_compute_api:os-migrations:index", projectManager)
	ruleMigrationsIndexAllProjects = rule("os_compute_api:os-migrations:index:all_projects", adminAPI)
	ruleMigrationsIndexHost        = rule("os_compute_api:os-migrations:index:host", adminAPI)
	ruleServerMigrationsIndex      = rule("os_compute_api:servers:migrations:index", projectManager)
	ruleServerMigrationsIndexHost  = rule("os_compute_api:servers:migrations:index:host", adminAPI)
	ruleServerMigrationsShow       = rule("os_compute_api:servers:migrations:show", adminAPI)
	ruleServerMigrationsDelete     = rule("os_compute_api:servers:migrations:delete", projectManager)
	migrationActions               = map[string]common.Rule{
		"force_complete": rule("os_compute_api:servers:migrations:force_complete", projectManager),
	}
)

// Attachments, quotas, consoles, aggregates.
var (
	ruleVolumeAttachmentsIndex  = rule("os_compute_api:os-volumes-attachments:index", projectReader)
	ruleVolumeAttachmentsShow   = rule("os_compute_api:os-volumes-attachments:show", projectReader)
	ruleVolumeAttachmentsCreate = rule("os_compute_api:os-volumes-attachments:create", projectMember)
	ruleVolumeAttachmentsDelete = rule("os_compute_api:os-volumes-attachments:delete", projectMember)
	ruleInterfacesList          = rule("os_compute_api:os-attach-interfaces:list", projectReader)
	ruleInterfacesCreate        = rule("os_compute_api:os-attach-interfaces:create", projectMember)
	ruleInterfacesDelete        = rule("os_compute_api:os-attach-interfaces:delete", projectMember)

	ruleQuotaShow     = rule("os_compute_api:os-quota-sets:show", projectReader)
	ruleQuotaUpdate   = rule("os_compute_api:os-quota-sets:update", adminAPI)
	ruleQuotaDelete   = rule("os_compute_api:os-quota-sets:delete", adminAPI)
	ruleQuotaDefaults = rule("os_compute_api:os-quota-sets:defaults", anyCaller)
	ruleQuotaDetail   = rule("os_compute_api:os-quota-sets:detail", projectReader)

	ruleRemoteConsoles    = rule("os_compute_api:os-remote-consoles", projectMember)
	ruleConsoleAuthTokens = rule("os_compute_api:os-console-auth-tokens", adminAPI)
	ruleAggregatesIndex   = rule("os_compute_api:os-aggregates:index", adminAPI)
	ruleAggregatesCreate  = rule("os_compute_api:os-aggregates:create", adminAPI)
	ruleAggregatesShow    = rule("os_compute_api:os-aggregates:show", adminAPI)
	ruleAggregatesUpdate  = rule("os_compute_api:os-aggregates:update", adminAPI)
	ruleAggregatesDelete  = rule("os_compute_api:os-aggregates:delete", adminAPI)
	aggregateActions      = map[string]common.Rule{
		"add_host":     rule("os_compute_api:os-aggregates:add_host", adminAPI),
		"remove_host":  rule("os_compute_api:os-aggregates:remove_host", adminAPI),
		"set_metadata": rule("os_compute_api:os-aggregates:set_metadata", adminAPI),
	}
)

// serverActionRules are the rules of POST /servers/{id}/action, by key (contract *Server actions*): the
// keys the route serves. os-getRDPConsole is served but checks nothing — upstream answers it 400
// unconditionally — so its rule passes any caller and its handler never consults it. os-resetNetwork
// is no upstream key: the route answers it 400 "There is no such action".
var serverActionRules = map[string]common.Rule{
	"os-getRDPConsole":    {Checks: anyCaller}, // unnamed: no upstream rule
	"os-getVNCConsole":    ruleRemoteConsoles,
	"os-getSerialConsole": ruleRemoteConsoles,
	"os-getSPICEConsole":  ruleRemoteConsoles,
	"os-getConsoleOutput": rule("os_compute_api:os-console-output", projectMember),
	"suspend":             rule("os_compute_api:os-suspend-server:suspend", projectMember),
	"resume":              rule("os_compute_api:os-suspend-server:resume", projectMember),
	"shelve":              rule("os_compute_api:os-shelve:shelve", projectMember),
	"shelveOffload":       rule("os_compute_api:os-shelve:shelve_offload", adminAPI),
	"unshelve":            rule("os_compute_api:os-shelve:unshelve", projectMember),
	"confirmResize":       rule("os_compute_api:servers:confirm_resize", projectMember),
	"revertResize":        rule("os_compute_api:servers:revert_resize", projectMember),
	"evacuate":            rule("os_compute_api:os-evacuate", adminAPI),
	"migrate":             rule("os_compute_api:os-migrate-server:migrate", projectManager),
	"restore":             rule("os_compute_api:os-deferred-delete:restore", projectMember),
	"resize":              rule("os_compute_api:servers:resize", projectMember),
	"createImage":         rule("os_compute_api:servers:create_image", projectMember),
	"rebuild":             rule("os_compute_api:servers:rebuild", projectMember),
	"rescue":              rule("os_compute_api:os-rescue", projectMember),
	"pause":               rule("os_compute_api:os-pause-server:pause", projectMember),
	"unpause":             rule("os_compute_api:os-pause-server:unpause", projectMember),
	"lock":                rule("os_compute_api:os-lock-server:lock", projectMember),
	"unlock":              rule("os_compute_api:os-lock-server:unlock", projectMember),
	"forceDelete":         rule("os_compute_api:os-deferred-delete:force", projectMember),
	"os-migrateLive":      rule("os_compute_api:os-migrate-server:migrate_live", projectManager),
	"addSecurityGroup":    rule("os_compute_api:os-security-groups:add", projectMember),
	"removeSecurityGroup": rule("os_compute_api:os-security-groups:remove", projectMember),
	"changePassword":      rule("os_compute_api:os-admin-password", projectMember),
	"createBackup":        rule("os_compute_api:os-create-backup", projectMember),
	"os-resetState":       rule("os_compute_api:os-admin-actions:reset_state", adminAPI),
	"reboot":              rule("os_compute_api:servers:reboot", projectMember),
	"os-stop":             rule("os_compute_api:servers:stop", projectMember),
	"os-start":            rule("os_compute_api:servers:start", projectMember),
}

// The rules migrate and os-migrateLive check instead of their own when the body names a destination
// host (migrate_server.py:58-63, :113-118).
var (
	ruleMigrateHost     = rule("os_compute_api:os-migrate-server:migrate:host", adminAPI)
	ruleMigrateLiveHost = rule("os_compute_api:os-migrate-server:migrate_live:host", adminAPI)
)

// actionRuleInstead is the rule upstream checks in place of action's own for this body, if any:
// migrate naming a host from 2.56, os-migrateLive naming a non-null host.
func actionRuleInstead(c *gin.Context, action string, data any) (common.Rule, bool) {
	body, _ := data.(map[string]any)
	if host, _ := body["host"].(string); host == "" {
		return common.Rule{}, false
	}
	switch {
	case action == "migrate" && requestedMicroversion(c).AtLeast(microversionMigrateHost):
		return ruleMigrateHost, true
	case action == "os-migrateLive":
		return ruleMigrateLiveHost, true
	}
	return common.Rule{}, false
}

// newEnforcer is Compute's enforcer. Nova has no deprecated defaults left to honour, and nothing it
// refuses is hidden: an invisible resource is the lookup's 404, never the policy's.
func newEnforcer() common.Enforcer {
	return common.Enforcer{
		NewDefaults: true,
		// Upstream's PolicyNotAuthorized (nova/exception.py:208) for the first rule refused.
		Forbidden: func(c *gin.Context, rules []common.Rule, failed int) {
			common.SendError(c, common.NewForbiddenError(common.PolicyDoesntAllow(rules[failed].Name)))
		},
		// Upstream's dispatcher (nova/api/openstack/wsgi.py:538).
		NoSuchAction: func(key string) string { return "There is no such action: " + key },
	}
}

// RouteRecord is every route Compute serves and its rule (FR-019a).
func (svc *Service) RouteRecord() []common.RouteEntry { return svc.routes.Record() }

// authorize checks the route's rule on t, preceded by before: right after the handler's lookup for
// an after-lookup rule, or ahead of it for an action checked before its lookup.
func (svc *Service) authorize(c *gin.Context, t common.Target, before ...common.Rule) bool {
	return svc.routes.Authorize(c, t, before)
}

// check evaluates rules beyond the route's own on t — a request's sub-rules.
func (svc *Service) check(c *gin.Context, t common.Target, rules ...common.Rule) bool {
	return svc.enforcer.Authorize(c, t, rules...)
}

// projectTarget is a resource of project as a target.
func projectTarget(project string) common.Target {
	return common.Target{Projects: []string{project}}
}

// resolveServer resolves the server ref names as every server operation does (resolveServerOr404:
// 404 for one the caller cannot reach) and checks the route's rule on its owning project — upstream's
// common.get_instance followed by context.can(…, target={'project_id': instance.project_id}).
func (svc *Service) resolveServer(c *gin.Context, ref string) (id, owner string, ok bool) {
	id, owner, ok = resolveServerOr404(c, svc.pool, ref)
	if !ok || !svc.authorize(c, projectTarget(owner)) {
		return "", "", false
	}
	return id, owner, true
}

// resolveActionServer is resolveServer for a server action: it checks, in place of the action's own
// rule, the one the body selects instead (actionRuleInstead).
func (svc *Service) resolveActionServer(c *gin.Context, ref, action string, data any) (id, owner string, ok bool) {
	instead, selected := actionRuleInstead(c, action, data)
	if !selected {
		return svc.resolveServer(c, ref)
	}
	id, owner, ok = resolveServerOr404(c, svc.pool, ref)
	if !ok || !svc.check(c, projectTarget(owner), instead) {
		return "", "", false
	}
	return id, owner, true
}

// resolveServerUnscoped is resolveServer for the tag routes, whose upstream lookup filters on the
// uuid alone (server_tags.py:36, InstanceMapping.get_by_instance_uuid): another project's server is
// found, and its rule refuses the caller with 403 instead of the 404 the scoped lookup answers. A
// name still resolves in the caller's own project only, as targetInstance resolves it.
func (svc *Service) resolveServerUnscoped(c *gin.Context, ref string) (id, owner string, ok bool) {
	if parsed, err := uuid.Parse(ref); err == nil {
		err = svc.pool.QueryRow(c.Request.Context(),
			"SELECT id::text, project_id::text FROM instances WHERE id = $1", parsed.String(),
		).Scan(&id, &owner)
		switch {
		case err == nil:
			if !svc.authorize(c, projectTarget(owner)) {
				return "", "", false
			}
			return id, owner, true
		case !errors.Is(err, database.ErrNoRows):
			log.Error().Err(err).Str("instance_ref", ref).Msg("instance lookup failed")
			common.SendError(c, common.NewInternalServerError("failed to look up instance"))
			return "", "", false
		}
	}
	return svc.resolveServer(c, ref)
}

// callerUserTarget is the caller as the key-pair rules' target: upstream's key pairs are the
// caller's own (Lightstack reads no `user_id` parameter).
func callerUserTarget(c *gin.Context) common.Target {
	t := common.CallerTarget(c)
	t.User = c.GetString("user_id")
	return t
}
