package glance

import (
	"database/sql"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// Image's policy: upstream Glance's rules (glance/policies/, the same check strings in 2026.1 and
// 2026.2), translated by data-model.md's notation table. contracts/image-policy.md lists every
// route's rules, when they are checked, and how a refusal answers. Every rule is "admin or …".

// The personas of the contract (*Personas*), as checks.
var (
	// adminOnly is context_is_admin, and metadef_admin.
	adminOnly = common.AdminOr()
	// readerOnProject is reader@own (the target is the caller's project) and reader@owner|consumer
	// (the target is the image's owner and its consumer).
	readerOnProject = common.AdminOr(common.Check{Persona: common.Reader, On: common.Project})
	// memberOnProject is member@owner (the target is the image's owner) and member@consumer (the
	// target is its consumer).
	memberOnProject = common.AdminOr(common.Check{Persona: common.Member, On: common.Project})
	// readerVisible is reader@visible: `role:reader and (project_id:%(project_id)s or
	// project_id:%(member_id)s or 'community'|'public'|'shared':%(visibility)s)`, on imageRef's
	// target — Shared is any visibility but private, which also stands for member_id, set only on a
	// shared image (consumerOf). Of what the lookup finds, it fails only an ownerless private image.
	readerVisible = common.AdminOr(
		common.Check{Persona: common.Reader, On: common.Project},
		common.Check{Persona: common.Reader, On: common.Shared})
	// memberVisible is member@visible: readerVisible with the member role.
	memberVisible = common.AdminOr(
		common.Check{Persona: common.Member, On: common.Project},
		common.Check{Persona: common.Member, On: common.Shared})
	// readerOnNamespace is reader@ns: `role:reader and (project_id:%(project_id)s or
	// 'public':%(visibility)s)`; Shared is the namespace being public.
	readerOnNamespace = common.AdminOr(
		common.Check{Persona: common.Reader, On: common.Project},
		common.Check{Persona: common.Reader, On: common.Shared})
	// adminOrService is service_api.
	adminOrService = common.AdminOr(common.Check{Persona: common.Service, On: common.None})
)

// ruleGetImage is get_image: refused, it hides the image (ImageAPIPolicy._enforce).
var ruleGetImage = common.Rule{Name: "get_image", Checks: readerVisible, Hide: true}

// imageRule is an image rule of the 403/404† shape: refused, a bare 404 when the caller also fails
// get_image, else 403.
func imageRule(name string, checks []common.Check) common.Rule {
	return common.Rule{Name: name, Checks: checks, Show: &ruleGetImage}
}

// Images, image data, tags and actions.
var (
	ruleGetImages     = common.Rule{Name: "get_images", Checks: readerOnProject}
	ruleAddImage      = common.Rule{Name: "add_image", Checks: memberOnProject} // a create is never 404
	ruleDeleteImage   = imageRule("delete_image", memberOnProject)
	ruleModifyImage   = imageRule("modify_image", memberOnProject)
	ruleUploadImage   = imageRule("upload_image", memberOnProject)
	ruleDownloadImage = imageRule("download_image", memberVisible)
	ruleDeactivate    = imageRule("deactivate", memberOnProject)
	ruleReactivate    = imageRule("reactivate", memberOnProject)
)

// The visibility rules: what a visibility needs of its own, on a create and on a patch
// (api/policy.py's _enforce_image_visibility), on the image's owner. Upstream checks them outside
// ImageAPIPolicy._enforce, so a refusal is a straight 403, never 404.
var (
	rulePublicizeImage   = common.Rule{Name: "publicize_image", Checks: adminOnly}
	ruleCommunitizeImage = common.Rule{Name: "communitize_image", Checks: memberOnProject}
	visibilityRules      = map[string]common.Rule{"public": rulePublicizeImage, "community": ruleCommunitizeImage}
)

// authorizeVisibility checks the rule visibility needs of its own, if any, on owner: the image's
// owner, or the one a create requests.
func (svc *Service) authorizeVisibility(c *gin.Context, owner common.Target, visibility string) bool {
	r, ok := visibilityRules[visibility]
	return !ok || svc.check(c, owner, r)
}

// Image members. MemberAPIPolicy runs get_image first, then its own rule, whose refusal is a
// straight 403; member show turns every refusal into a 404 that keeps the explanation
// (image_members.py:305-312), so its get_member hides.
var (
	ruleAddMember    = common.Rule{Name: "add_member", Checks: memberOnProject}
	ruleGetMembers   = common.Rule{Name: "get_members", Checks: readerOnProject}
	ruleGetMember    = common.Rule{Name: "get_member", Checks: readerOnProject}
	ruleShowMember   = common.Rule{Name: ruleGetMember.Name, Checks: ruleGetMember.Checks, Hide: true}
	ruleModifyMember = common.Rule{Name: "modify_member", Checks: memberOnProject}
	ruleDeleteMember = common.Rule{Name: "delete_member", Checks: memberOnProject}
)

// ruleContextIsAdmin is context_is_admin, the check upstream hard-codes as `context.is_admin` ahead of
// any rule: `/owner` in a patch (images.py:668-669, 689-690), a deactivated image's download
// (image_data.py:483-486). Each refusal carries its own text (requireAdmin).
var ruleContextIsAdmin = common.Rule{Name: "context_is_admin", Checks: adminOnly}

// refusalTextKey holds the explanation of the refusal withRefusalText asks for.
const refusalTextKey = "glance.refusal_text"

// withRefusalText runs authorize, a policy check, refused with text in place of upstream's policy
// message: upstream's own text at that check. text "" keeps the policy message.
func withRefusalText(c *gin.Context, text string, authorize func() bool) bool {
	c.Set(refusalTextKey, text)
	defer c.Set(refusalTextKey, "")
	return authorize()
}

// requireAdmin checks context_is_admin, refused with refusal, upstream's text at that check.
func (svc *Service) requireAdmin(c *gin.Context, refusal string) bool {
	return withRefusalText(c, refusal, func() bool { return svc.check(c, common.Target{}, ruleContextIsAdmin) })
}

// foreignOwnerRefusal is add_image's refusal text for a create whose owner is owner — a string, or
// nil for none, which upstream prints as None — upstream's in place of its policy message when the
// owner is not the caller's project (v2/policy.py:243-258); "" for any other create.
func foreignOwnerRefusal(c *gin.Context, owner any) string {
	project, isString := owner.(string)
	switch {
	case !isString:
		project = "None"
	case common.CallerProjectID(project) == common.CallerProjectID(c.GetString("project_id")):
		return ""
	}
	return "You are not permitted to create images owned by '" + project + "'"
}

// Discovery and tasks: a straight 403. tasks_api_access is the tasks API's only gate (tasks.py).
var (
	ruleStoresDetail   = common.Rule{Name: "stores_info_detail", Checks: adminOrService}
	ruleTasksAPIAccess = common.Rule{Name: "tasks_api_access", Checks: adminOnly}
)

// Metadef namespaces: the 403/404‡ shape, keyed on get_metadef_namespace (MetadefAPIPolicy._enforce).
// The lists bind to the caller's project, as get_metadef_namespace does without a namespace
// (_build_target), so a caller refused a list always fails it too: a bare 404, never 403.
var (
	ruleGetNamespace      = common.Rule{Name: "get_metadef_namespace", Checks: readerOnNamespace, Hide: true}
	ruleGetNamespaces     = common.Rule{Name: "get_metadef_namespaces", Checks: readerOnProject, Show: &ruleGetNamespace}
	ruleAddNamespace      = common.Rule{Name: "add_metadef_namespace", Checks: adminOnly, Show: &ruleGetNamespace}
	ruleModifyNamespace   = common.Rule{Name: "modify_metadef_namespace", Checks: adminOnly, Show: &ruleGetNamespace}
	ruleDeleteNamespace   = common.Rule{Name: "delete_metadef_namespace", Checks: adminOnly, Show: &ruleGetNamespace}
	ruleListResourceTypes = common.Rule{Name: "list_metadef_resource_types", Checks: readerOnProject, Show: &ruleGetNamespace}
)

// The cache: CacheImageAPIPolicy, every refusal a straight 403.
var (
	ruleCacheList       = common.Rule{Name: "cache_list", Checks: adminOnly}
	ruleCacheDelete     = common.Rule{Name: "cache_delete", Checks: adminOnly}
	ruleCacheImage      = common.Rule{Name: "cache_image", Checks: adminOnly}
	ruleCacheClean      = common.Rule{Name: "cache_clean", Checks: adminOnly}
	ruleCachePrune      = common.Rule{Name: "cache_prune", Checks: adminOnly}
	ruleListCachedNodes = common.Rule{Name: "list_cached_nodes", Checks: adminOnly}
)

// policyRefusal is upstream's policy refusal (glance/common/exception.py:108-109).
func policyRefusal(rule string) string {
	return "You are not authorized to complete " + rule + " action."
}

// resourceNotFound is webob's default 404 explanation: what a refused get_image or
// get_metadef_namespace answers (v2/policy.py:173-193, 335-349).
const resourceNotFound = "The resource could not be found."

// forbiddenText is a refused rule's explanation: upstream's policy refusal, or the text of the check
// that asked for its own (withRefusalText).
func forbiddenText(c *gin.Context, r common.Rule) string {
	if text := c.GetString(refusalTextKey); text != "" {
		return text
	}
	return policyRefusal(r.Name)
}

// policyEnforcer is Image's enforcer: upstream's new defaults (oslo.policy's enforce_new_defaults
// is true in both releases).
func policyEnforcer() common.Enforcer {
	return common.Enforcer{
		NewDefaults: true,
		Forbidden: func(c *gin.Context, rules []common.Rule, failed int) {
			common.SendError(c, common.NewForbiddenError(forbiddenText(c, rules[failed])))
		},
		NotFound: func(c *gin.Context, r common.Rule) {
			if r.Name == ruleShowMember.Name {
				// Member show keeps the explanation of the refusal it turns into a 404.
				common.SendError(c, common.NewItemNotFoundError(policyRefusal(r.Name)))
				return
			}
			common.SendError(c, common.NewItemNotFoundError(resourceNotFound))
		},
	}
}

// RouteRecord is every route Image serves and its rule (FR-019a).
func (svc *Service) RouteRecord() []common.RouteEntry { return svc.routes.Record() }

// imageRef is what the visibility lookup reads of an image, and what its rules bind to: the image's
// owner and, for a shared image read by another project, that project as its consumer.
type imageRef struct {
	id, status, visibility string
	owner                  string // "" for an ownerless image
	consumer               string // upstream's member_id: the caller's project on a foreign shared image
	size                   sql.NullInt64
	diskFormat             string // "" when unset
	containerFormat        string // "" when unset
}

// target is the image as its rules bind to it: projects, and Shared for any visibility but private,
// which only get_image and download_image read (readerVisible).
func (img imageRef) target(projects ...string) common.Target {
	return common.Target{Projects: projects, Shared: img.visibility != "private"}
}

// ownerTarget is the image's owner, member@owner's target, and get_image's.
func (img imageRef) ownerTarget() common.Target { return img.target(img.owner) }

// consumerTarget is the image's consumer, member@consumer's target; none for the owner.
func (img imageRef) consumerTarget() common.Target { return img.target(img.consumer) }

// memberTarget is the owner and the consumer, reader@owner|consumer's target.
func (img imageRef) memberTarget() common.Target { return img.target(img.owner, img.consumer) }

// consumerOf is upstream's member_id for an image as the caller reads it: the caller's project when
// the image is shared and the caller is not its owner, else none (glance/db/__init__.py:109-118).
func consumerOf(c *gin.Context, owner, visibility string) string {
	caller := common.CallerProjectID(c.GetString("project_id"))
	if visibility != "shared" || caller == "" || caller == common.CallerProjectID(owner) {
		return ""
	}
	return caller
}

// authorize checks the route's rule on t right after the handler's lookup, preceded by before.
func (svc *Service) authorize(c *gin.Context, t common.Target, before ...common.Rule) bool {
	return svc.routes.Authorize(c, t, before)
}

// check evaluates rules in order on t, outside the route's rule: the rules a member route checks
// before the member row is read.
func (svc *Service) check(c *gin.Context, t common.Target, rules ...common.Rule) bool {
	return svc.routes.Enforcer().Authorize(c, t, rules...)
}

// namespaceTarget is a metadef namespace as its rules bind to it.
func namespaceTarget(owner *string, visibility string) common.Target {
	t := common.Target{Shared: visibility == "public"}
	if owner != nil {
		t.Projects = []string{*owner}
	}
	return t
}
