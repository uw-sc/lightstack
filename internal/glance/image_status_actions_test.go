package glance

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/common"
)

// TestImageStatusActions: deactivate moves an active image to deactivated and reactivate a
// deactivated one back; each is a no-op on an image already in its target status, and any other
// status is refused 403 "Not allowed to <action> image in status '<status>'", the image unchanged
// (glance/domain/__init__.py deactivate/reactivate). Reactivating a queued image used to store
// `active` for an image without data.
func TestImageStatusActions(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	_, engine := glancePolicyEngine(t, testRelease)
	for _, c := range []struct {
		action, image, before, after string
		code                         int
	}{
		{"deactivate", glImage, "active", "deactivated", http.StatusNoContent},
		{"deactivate", glDeactivated, "deactivated", "deactivated", http.StatusNoContent},
		{"deactivate", glQueued, "queued", "queued", http.StatusForbidden},
		{"deactivate", glStaged, "uploading", "uploading", http.StatusForbidden},
		{"reactivate", glDeactivated, "deactivated", "active", http.StatusNoContent},
		{"reactivate", glImage, "active", "active", http.StatusNoContent},
		{"reactivate", glQueued, "queued", "queued", http.StatusForbidden},
		{"reactivate", glStaged, "uploading", "uploading", http.StatusForbidden},
	} {
		seedGlanceFixtures(t)
		code, body := doReqBody(engine, http.MethodPost, "/v2/images/"+c.image+"/actions/"+c.action, "",
			map[string]string{"X-Test-Project": glP, "X-Test-User": glU, "X-Test-Roles": common.RoleMember})
		name := c.action + " a " + c.before + " image"
		if code != c.code {
			t.Errorf("%s: %d %s; want %d", name, code, body, c.code)
		}
		if want := "Not allowed to " + c.action + " image in status '" + c.before + "'"; c.code == http.StatusForbidden && !strings.Contains(body, want) {
			t.Errorf("%s: body %s; want it to contain %q", name, body, want)
		}
		var status string
		if err := testPool.QueryRow(context.Background(), "SELECT status FROM images WHERE id = $1", c.image).Scan(&status); err != nil {
			t.Fatalf("%s: read status: %v", name, err)
		}
		if status != c.after {
			t.Errorf("%s: stored status %q; want %q", name, status, c.after)
		}
	}
}

// TestImageStatusMoveRace: a move whose lookup is stale — the image left the action's source status
// between the lookup and the compare-and-set — answers from the status it has then: 204 when another
// request moved it to the target meanwhile, 403 naming the status that stops the move, 404 when it
// was deleted.
func TestImageStatusMoveRace(t *testing.T) {
	requireDB(t)
	seedGlanceProject(t)
	svc, _ := glancePolicyEngine(t, testRelease)
	ctx := context.Background()
	stale := imageRef{id: glImage, status: deactivateAction.from}
	for _, c := range []struct {
		name, meanwhile string
		want            *common.OpenStackError
	}{
		{"moved to the target meanwhile", "UPDATE images SET status = 'deactivated' WHERE id = $1", nil},
		{"queued meanwhile", "UPDATE images SET status = 'queued' WHERE id = $1",
			common.NewForbiddenError("Not allowed to deactivate image in status 'queued'")},
		{"deleted meanwhile", "DELETE FROM images WHERE id = $1", noImageFound(glImage)},
	} {
		seedGlanceFixtures(t)
		if _, err := testPool.Exec(ctx, c.meanwhile, glImage); err != nil {
			t.Fatal(err)
		}
		status, err := svc.moveImageStatus(ctx, stale, deactivateAction)
		got := statusMoveRefusal(deactivateAction, glImage, status, err)
		switch {
		case c.want == nil && got != nil:
			t.Errorf("%s: %d %s; want the move answered 204", c.name, got.StatusCode, got.Details)
		case c.want != nil && (got == nil || got.StatusCode != c.want.StatusCode || got.Message != c.want.Message):
			t.Errorf("%s: %+v (status %q, err %v); want %d %q", c.name, got, status, err, c.want.StatusCode, c.want.Message)
		}
	}
}
