package glance

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
)

// finally is the last check of a request, which every caller who gets that far fails: the answer to
// a body the route refuses after its rules.
func finally(status int, text string) step {
	return step{func(policytest.Caller) bool { return false }, status, text}
}

// TestImageMemberCreateBodies: a member create's body is checked as upstream's deserializer checks
// it, before the lookup (image_members.py:358-374) — an object holding a non-empty `member` — and a
// member the image already has answers 409 "Member <m> is duplicated for image <i>" (:172-177),
// where the unique key used to answer 500.
func TestImageMemberCreateBodies(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	_, engine := glancePolicyEngine(t, testRelease)
	members := "/v2/images/" + glImage + "/members"
	for _, c := range []struct {
		name, path, body string
		code             int
		text             string
	}{
		{"an empty member", members, `{"member": ""}`, http.StatusBadRequest, "Member can't be empty"},
		{"a null member", members, `{"member": null}`, http.StatusBadRequest, "Member can't be empty"},
		{"no member", members, `{"members": "` + glR + `"}`, http.StatusBadRequest, "Member to be added not specified"},
		{"a list", members, `["` + glR + `"]`, http.StatusBadRequest, `Expected a member in the form: {\"member\": \"image_id\"}`},
		{"a numeric member", members, `{"member": 7}`, http.StatusBadRequest, `Expected a member in the form: {\"member\": \"image_id\"}`},
		{"an empty member of an image the caller cannot see", "/v2/images/" + glQueued + "/members", `{"member": ""}`,
			http.StatusBadRequest, "Member can't be empty"},
		{"a member the image has", members, `{"member": "` + glQ + `"}`, http.StatusConflict,
			"Member " + glQ + " is duplicated for image " + glImage},
	} {
		seedGlanceFixtures(t)
		project := glP
		if c.path != members {
			project = glR // glQueued is glP's and private
		}
		code, body := doReqBody(engine, http.MethodPost, c.path, c.body,
			map[string]string{"X-Test-Project": project, "X-Test-User": glU, "X-Test-Roles": common.RoleMember})
		if code != c.code || !strings.Contains(body, c.text) {
			t.Errorf("create %s: %d %s; want %d containing %q", c.name, code, body, c.code, c.text)
		}
	}
}

// TestImageMemberUpdateBodies: a membership update checks only that `status` is there before the
// lookup (image_members.py:377-387); its value is checked after the lookup, get_image, get_member
// and modify_member (:204-221; ImageMembership.status), so an unknown status answers what the
// caller would get for a valid one — the bare 404, "not found in the member list", 403 — and 400
// "Incorrect request: Status must be …" only to a caller allowed to change the row.
func TestImageMemberUpdateBodies(t *testing.T) {
	requireDB(t)
	seedFieldRuleProject(t)
	members := "/v2/images/" + glImage + "/members/"
	bogus := `{"status": "bogus"}`
	incorrect := `Incorrect request: Status must be \"pending\", \"accepted\" or \"rejected\".`
	runFieldCases(t, []fieldCase{
		{name: "the consumer sets an unknown status", method: http.MethodPut, path: members + glQ, body: bogus, project: glQ,
			steps: []step{hidden(holds(common.RoleReader)), rule("modify_member", holds(common.RoleMember)),
				finally(http.StatusBadRequest, incorrect)}},
		{name: "the owner sets an unknown status", method: http.MethodPut, path: members + glQ, body: bogus, project: glP,
			steps: []step{hidden(holds(common.RoleReader)), rule("modify_member", isAdmin),
				finally(http.StatusBadRequest, incorrect)}},
		{name: "another project sets an unknown status on an image it cannot see", method: http.MethodPut,
			path: "/v2/images/" + glQueued + "/members/" + glQ, body: bogus, project: glQ,
			steps: []step{unlessAdmin(http.StatusNotFound, "Image "+glQueued+" not found."),
				finally(http.StatusForbidden, "Not allowed to update members for image "+glQueued)}},
	})
}

// TestImageMemberIDWithoutDashes: a project id reaches the member routes in either form
// (rgw_compat_tenant_ids puts the dash-free one in tokens), so a membership stored with the dashed id
// is the same row when the member routes name it without dashes: the consumer shows and accepts it,
// the owner deletes it — as the visibility rule and the member list already match it.
func TestImageMemberIDWithoutDashes(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	seedGlanceFixtures(t)
	_, engine := glancePolicyEngine(t, testRelease)
	dashFree := strings.ReplaceAll(glQ, "-", "")
	member := "/v2/images/" + glImage + "/members/" + dashFree
	as := func(project string) map[string]string {
		return map[string]string{"X-Test-Project": project, "X-Test-User": glU, "X-Test-Roles": common.RoleMember}
	}
	if code, body := doReqBody(engine, http.MethodGet, member, "", as(dashFree)); code != http.StatusOK || !strings.Contains(body, glQ) {
		t.Errorf("show the membership as the consumer, dash-free: %d %s; want 200 with its row", code, body)
	}
	if code, body := doReqBody(engine, http.MethodPut, member, `{"status": "rejected"}`, as(dashFree)); code != http.StatusOK || !strings.Contains(body, `"rejected"`) {
		t.Errorf("reject the membership as the consumer, dash-free: %d %s; want 200 rejected", code, body)
	}
	if code, body := doReqBody(engine, http.MethodDelete, member, "", as(glP)); code != http.StatusNoContent {
		t.Errorf("delete the membership as the owner, dash-free: %d %s; want 204", code, body)
	}
	if code, body := doReqBody(engine, http.MethodGet, "/v2/images/"+glImage+"/members", "", as(glP)); code != http.StatusOK || strings.Contains(body, glQ) {
		t.Errorf("list after the delete: %d %s; want the membership gone", code, body)
	}
}
