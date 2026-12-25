package cinder

import (
	"slices"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// Block Storage's policy: upstream Cinder's rules (cinder/policies/, identical in 2026.1 and 2026.2),
// each with its new default and its deprecated one, read through upstream's enforce_new_defaults —
// the entry's EnforceNewDefaults (SPEC-039 R6). contracts/block-storage-policy.md lists every route's
// rules and when they are checked.

// The check strings of cinder/policies/base.py, as checks.
var (
	// adminAPI is admin_api: the admin role.
	adminAPI = common.AdminOr()
	// projectReader is xena_system_admin_or_project_reader.
	projectReader = common.AdminOr(common.Check{Persona: common.Reader, On: common.Project})
	// projectMember is xena_system_admin_or_project_member.
	projectMember = common.AdminOr(common.Check{Persona: common.Member, On: common.Project})
	// adminOrOwner is admin_or_owner: any role on the target's project.
	adminOrOwner = common.AdminOr(common.Check{Persona: common.Any, On: common.Project})
	// anyCaller is the empty check string.
	anyCaller = []common.Check{{Persona: common.Any, On: common.None}}
)

// rule is an upstream rule: its new default and its deprecated default (nil: none).
func rule(name string, checks, deprecated []common.Check) common.Rule {
	return common.Rule{Name: name, Checks: checks, Deprecated: deprecated}
}

// Volumes.
var (
	ruleVolumeCreate = rule("volume:create", projectMember, anyCaller)
	// ruleVolumeCreateFromImage is a create's rule when it names an image (volume/api.py:240-243).
	ruleVolumeCreateFromImage = rule("volume:create_from_image", projectMember, anyCaller)
	ruleVolumeGetAll          = rule("volume:get_all", projectReader, adminOrOwner)
	ruleVolumeGet             = common.Rule{Name: "volume:get", Checks: projectReader, Deprecated: adminOrOwner, Hide: true}
	ruleVolumeUpdate          = rule("volume:update", projectMember, adminOrOwner)
	ruleVolumeDelete          = rule("volume:delete", projectMember, adminOrOwner)
	ruleGetVolumeMetadata     = rule("volume:get_volume_metadata", projectReader, adminOrOwner)
	ruleCreateVolumeMetadata  = rule("volume:create_volume_metadata", projectMember, adminOrOwner)
	ruleUpdateVolumeMetadata  = rule("volume:update_volume_metadata", projectMember, adminOrOwner)
	ruleDeleteVolumeMetadata  = rule("volume:delete_volume_metadata", projectMember, adminOrOwner)
)

// volumeActions are the rules of POST …/volumes/{id}/action, by key: the rule the action is refused by
// (contract *Volume actions*, the bold rule). volumeActionsBefore are the rules upstream checks before
// it and volumeActionsAfter after it.
var (
	volumeActions = map[string]common.Rule{
		"os-attach":               rule("volume_extension:volume_actions:attach", projectMember, adminOrOwner),
		"os-detach":               rule("volume_extension:volume_actions:detach", projectMember, adminOrOwner),
		"os-extend":               rule("volume:extend", projectMember, adminOrOwner),
		"os-retype":               rule("volume:retype", projectMember, adminOrOwner),
		"os-unmanage":             rule("volume_extension:volume_unmanage", adminAPI, nil),
		"os-update_readonly_flag": rule("volume:update_readonly_flag", projectMember, adminOrOwner),
		"os-set_image_metadata":   rule("volume_extension:volume_image_metadata:set", projectMember, adminOrOwner),
		"os-unset_image_metadata": rule("volume_extension:volume_image_metadata:remove", projectMember, adminOrOwner),
		"os-reimage":              rule("volume:reimage", projectMember, nil),
		"os-force_detach":         rule("volume_extension:volume_admin_actions:force_detach", adminAPI, nil),
		"os-reset_status":         rule("volume_extension:volume_admin_actions:reset_status", adminAPI, nil),
		"os-set_bootable":         ruleVolumeUpdate,
	}
	// The two image-metadata actions and os-reset_status look the volume up without volume:get.
	volumeActionsBefore = map[string][]common.Rule{
		"os-attach":               {ruleVolumeGet},
		"os-detach":               {ruleVolumeGet},
		"os-extend":               {ruleVolumeGet},
		"os-retype":               {ruleVolumeGet},
		"os-unmanage":             {ruleVolumeGet},
		"os-update_readonly_flag": {ruleVolumeGet},
		"os-reimage":              {ruleVolumeGet},
		"os-force_detach":         {ruleVolumeGet},
		"os-set_bootable":         {ruleVolumeGet},
	}
	volumeActionsAfter = map[string][]common.Rule{
		"os-set_image_metadata":   {ruleVolumeGet, ruleUpdateVolumeMetadata},
		"os-unset_image_metadata": {ruleVolumeGet, ruleGetVolumeMetadata, ruleDeleteVolumeMetadata},
	}
	// ruleExtendAttached is os-extend's rule for an in-use volume (api/contrib/volume_actions.py:283-287).
	ruleExtendAttached = rule("volume:extend_attached_volume", projectMember, adminOrOwner)
)

// volumeActionRules are the rules an action on a volume in status meets, in upstream's order: those
// it checks before the action's rule, the action's rule, those after it.
func volumeActionRules(key, status string) []common.Rule {
	actionRule := volumeActions[key]
	if key == "os-extend" && status == "in-use" {
		actionRule = ruleExtendAttached
	}
	return slices.Concat(volumeActionsBefore[key], []common.Rule{actionRule}, volumeActionsAfter[key])
}

// Snapshots.
var (
	ruleGetAllSnapshots        = rule("volume:get_all_snapshots", projectReader, adminOrOwner)
	ruleCreateSnapshot         = rule("volume:create_snapshot", projectMember, adminOrOwner)
	ruleGetSnapshot            = rule("volume:get_snapshot", projectReader, adminOrOwner)
	ruleUpdateSnapshot         = rule("volume:update_snapshot", projectMember, adminOrOwner)
	ruleDeleteSnapshot         = rule("volume:delete_snapshot", projectMember, adminOrOwner)
	ruleGetSnapshotMetadata    = rule("volume:get_snapshot_metadata", projectReader, adminOrOwner)
	ruleUpdateSnapshotMetadata = rule("volume:update_snapshot_metadata", projectMember, adminOrOwner)
	ruleDeleteSnapshotMetadata = rule("volume:delete_snapshot_metadata", projectMember, adminOrOwner)
	snapshotActions            = map[string]common.Rule{
		"os-reset_status": rule("volume_extension:snapshot_admin_actions:reset_status", adminAPI, nil),
	}
)

// Volume types. type_get_all, type_get and the extra-spec reads have an empty deprecated rule;
// get_all_for_type's deprecated rule is never true (contract *Volume types*).
var (
	ruleTypeGetAll        = rule("volume_extension:type_get_all", projectReader, anyCaller)
	ruleTypeGet           = rule("volume_extension:type_get", projectReader, anyCaller)
	ruleTypeCreate        = rule("volume_extension:type_create", adminAPI, nil)
	ruleTypeUpdate        = rule("volume_extension:type_update", adminAPI, nil)
	ruleTypeDelete        = rule("volume_extension:type_delete", adminAPI, nil)
	ruleTypeAccessForType = rule("volume_extension:volume_type_access:get_all_for_type", adminAPI, nil)
	ruleExtraSpecsIndex   = rule("volume_extension:types_extra_specs:index", projectReader, anyCaller)
	ruleExtraSpecsCreate  = rule("volume_extension:types_extra_specs:create", adminAPI, nil)
	ruleExtraSpecsShow    = rule("volume_extension:types_extra_specs:show", projectReader, anyCaller)
	ruleExtraSpecsUpdate  = rule("volume_extension:types_extra_specs:update", adminAPI, nil)
	ruleExtraSpecsDelete  = rule("volume_extension:types_extra_specs:delete", adminAPI, nil)
	volumeTypeActions     = map[string]common.Rule{
		"addProjectAccess":    rule("volume_extension:volume_type_access:addProjectAccess", adminAPI, nil),
		"removeProjectAccess": rule("volume_extension:volume_type_access:removeProjectAccess", adminAPI, nil),
	}
)

// Transfers, groups, QoS specs.
var (
	ruleGetAllTransfers = rule("volume:get_all_transfers", projectReader, adminOrOwner)
	ruleCreateTransfer  = rule("volume:create_transfer", projectMember, adminOrOwner)
	ruleGetTransfer     = rule("volume:get_transfer", projectReader, adminOrOwner)
	ruleAcceptTransfer  = rule("volume:accept_transfer", projectMember, anyCaller)
	ruleDeleteTransfer  = rule("volume:delete_transfer", projectMember, adminOrOwner)

	ruleGroupGetAll = rule("group:get_all", projectReader, adminOrOwner)
	ruleGroupCreate = rule("group:create", projectMember, anyCaller)
	ruleGroupGet    = rule("group:get", projectReader, adminOrOwner)
	ruleGroupUpdate = rule("group:update", projectMember, adminOrOwner)
	ruleGroupDelete = rule("group:delete", projectMember, adminOrOwner)

	ruleQoSGetAll = rule("volume_extension:qos_specs_manage:get_all", adminAPI, nil)
	ruleQoSCreate = rule("volume_extension:qos_specs_manage:create", adminAPI, nil)
	ruleQoSGet    = rule("volume_extension:qos_specs_manage:get", adminAPI, nil)
	ruleQoSUpdate = rule("volume_extension:qos_specs_manage:update", adminAPI, nil)
	ruleQoSDelete = rule("volume_extension:qos_specs_manage:delete", adminAPI, nil)
)

// Backups, manage, quotas, services.
var (
	ruleBackupGetAll  = rule("backup:get_all", projectReader, adminOrOwner)
	ruleBackupCreate  = rule("backup:create", projectMember, anyCaller)
	ruleBackupGet     = rule("backup:get", projectReader, adminOrOwner)
	ruleBackupDelete  = rule("backup:delete", projectMember, adminOrOwner)
	ruleBackupRestore = rule("backup:restore", projectMember, adminOrOwner)
	backupActions     = map[string]common.Rule{} // restore is a route of its own (FR-013)

	ruleVolumeManage   = rule("volume_extension:volume_manage", adminAPI, nil)
	ruleListManageable = rule("volume_extension:list_manageable", adminAPI, nil)
	ruleSnapshotManage = rule("snapshot_extension:snapshot_manage", adminAPI, nil)

	ruleQuotaShow   = rule("volume_extension:quotas:show", projectReader, adminOrOwner)
	ruleQuotaUpdate = rule("volume_extension:quotas:update", adminAPI, nil)
	ruleQuotaDelete = rule("volume_extension:quotas:delete", adminAPI, nil)

	ruleServicesIndex = rule("volume_extension:services:index", adminAPI, nil)
)

// Response-attribute rules: checked on the caller's own project, never refusing (contract
// *Response-attribute rules*).
var (
	ruleVolumeHostAttribute   = rule("volume_extension:volume_host_attribute", adminAPI, nil)
	ruleVolumeTenantAttribute = rule("volume_extension:volume_tenant_attribute", projectReader, adminOrOwner)
	ruleAccessTypeExtraSpecs  = rule("volume_extension:access_types_extra_specs", projectReader, adminAPI)
	ruleReadSensitiveSpecs    = rule("volume_extension:types_extra_specs:read_sensitive", adminAPI, nil)
	ruleVolumeTypeAccess      = rule("volume_extension:volume_type_access", projectMember, adminOrOwner)
	ruleUsedLimits            = rule("limits_extension:used_limits", projectReader, adminOrOwner)
)

// userVisibleExtraSpecs are the extra specs a caller without read_sensitive sees
// (cinder/policies/type_extra_specs.py USER_VISIBLE_EXTRA_SPECS, both releases).
var userVisibleExtraSpecs = []string{"RESKEY:availability_zones", "multiattach", "replication_enabled"}

// hiddenVolumeKey holds the volume a refused volume:get hides, as the request named it, for the
// not-found answer (volumeNotFound).
const hiddenVolumeKey = "cinder_hidden_volume"

// newEnforcer is Block Storage's enforcer for the entry's policy switch.
func newEnforcer(enforceNewDefaults bool) common.Enforcer {
	return common.Enforcer{
		NewDefaults: enforceNewDefaults,
		// Upstream's PolicyNotAuthorized (cinder/exception.py:155-165) for the first rule refused.
		Forbidden: func(c *gin.Context, rules []common.Rule, failed int) {
			common.SendError(c, common.NewForbiddenError(common.PolicyDoesntAllow(rules[failed].Name)))
		},
		// volume:get's refusal is VolumeNotFound (volume/api.py:599-605).
		NotFound: func(c *gin.Context, _ common.Rule) {
			common.SendError(c, volumeNotFound(c.GetString(hiddenVolumeKey)))
		},
		// Upstream's dispatcher (cinder/api/openstack/wsgi.py:862-865).
		NoSuchAction: func(key string) string {
			return "There is no such action: " + key + ". Verify the request body and Content-Type header and try again."
		},
		ActionsNeedContentType: true,
	}
}

// RouteRecord is every route Block Storage serves and its rule (FR-019a).
func (svc *Service) RouteRecord() []common.RouteEntry { return svc.routes.Record() }

// authorize checks the route's rule after the handler's lookup, preceded by the rules upstream checks
// before it. The target is the caller's own project: every lookup here returns the caller's project's
// resources, or any project's to an administrator, so the resource's project is the caller's wherever
// a project-bound check can pass (SPEC-039 R4).
func (svc *Service) authorize(c *gin.Context, before ...common.Rule) bool {
	return svc.routes.Authorize(c, common.CallerTarget(c), before)
}

// authorizeVolume is authorize for rules that start with volume:get on the volume the request named
// ref, whose refusal answers that volume's 404.
func (svc *Service) authorizeVolume(c *gin.Context, ref string, before ...common.Rule) bool {
	c.Set(hiddenVolumeKey, ref)
	return svc.authorize(c, before...)
}

// check evaluates rules in order on the caller's own project, outside the route's rule — a request's
// rules beyond it, such as an image-metadata action's volume:get and metadata rules.
func (svc *Service) check(c *gin.Context, rules ...common.Rule) bool {
	return svc.enforcer.Authorize(c, common.CallerTarget(c), rules...)
}

// checkVolume is check for rules that start with volume:get on the volume the request named ref,
// whose refusal answers that volume's 404.
func (svc *Service) checkVolume(c *gin.Context, ref string, rules ...common.Rule) bool {
	c.Set(hiddenVolumeKey, ref)
	return svc.check(c, rules...)
}

// allowed is a response-attribute rule on the caller's own project.
func (svc *Service) allowed(c *gin.Context, r common.Rule) bool {
	return svc.enforcer.Allowed(c, r, common.CallerTarget(c))
}

// visibleExtraSpecs is specs as a caller may read them: all with read_sensitive, else the
// user-visible keys only.
func visibleExtraSpecs[V any](readSensitive bool, specs map[string]V) map[string]V {
	if readSensitive {
		return specs
	}
	out := map[string]V{}
	for _, k := range userVisibleExtraSpecs {
		if v, ok := specs[k]; ok {
			out[k] = v
		}
	}
	return out
}

// extraSpecsFor is specs as the caller may read them.
func (svc *Service) extraSpecsFor(c *gin.Context, specs map[string]any) map[string]any {
	return visibleExtraSpecs(svc.allowed(c, ruleReadSensitiveSpecs), specs)
}

// typeView is a type's body as the caller may read it (upstream's api/v3/views/types.py): extra_specs
// under access_types_extra_specs, filtered by read_sensitive; with withAccess,
// os-volume-type-access:is_public under volume_type_access — the access extension extends show, index
// and create only (api/contrib/volume_type_access.py:62-96), not update or the default type.
func (svc *Service) typeView(c *gin.Context, t volumeTypeRow, withAccess bool) gin.H {
	view := gin.H{
		"id":          t.ID,
		"name":        t.Name,
		"description": common.NullString(t.Description),
		"is_public":   t.IsPublic,
	}
	if svc.allowed(c, ruleAccessTypeExtraSpecs) {
		specs := t.ExtraSpecs
		if specs == nil {
			specs = map[string]any{}
		}
		view["extra_specs"] = svc.extraSpecsFor(c, specs)
	}
	if withAccess && svc.allowed(c, ruleVolumeTypeAccess) {
		view["os-volume-type-access:is_public"] = t.IsPublic
	}
	return view
}
