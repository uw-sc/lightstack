package glance

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestTasksAreAdministratorOnly: the tasks API is the administrator's, who reads every task
// (tasks_api_access, contracts/image-policy.md *Tasks*).
func TestTasksAreAdministratorOnly(t *testing.T) {
	requireDB(t)
	r := newGlanceTestRouter(t)
	ownerID, foreignID := seededUserID, uuid.NewString()
	ownerTaskID, foreignTaskID := uuid.NewString(), uuid.NewString()
	now := time.Now().UTC()

	for _, task := range []struct{ id, owner, secret string }{
		{ownerTaskID, ownerID, "owner-private-input"},
		{foreignTaskID, foreignID, "foreign-private-input"},
	} {
		input, err := json.Marshal(map[string]string{"private": task.secret})
		if err != nil {
			t.Fatal(err)
		}
		result, err := json.Marshal(map[string]string{"private_result": task.secret})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := testPool.Exec(t.Context(), `
			INSERT INTO image_tasks (id, type, status, input, result, message, owner, created_at, updated_at)
			VALUES ($1, 'import', 'success', $2, $3, $4, $5, $6, $6)
		`, task.id, input, result, task.secret+" internal message", task.owner, now); err != nil {
			t.Fatalf("seed task %s: %v", task.id, err)
		}
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(context.Background(), "DELETE FROM image_tasks WHERE id IN ($1, $2)", ownerTaskID, foreignTaskID)
	})

	// tasks_api_access is the tasks API's only gate, and it is the administrator's (SPEC-039): a member
	// is refused before anything is read, its own task included.
	member := userHdr(ownerID, "member")
	for _, path := range []string{"/v2/tasks", "/v2/tasks/" + ownerTaskID, "/v2/tasks/" + foreignTaskID} {
		code, body := doReq(r, http.MethodGet, path, member)
		if code != http.StatusForbidden || !strings.Contains(body, "You are not authorized to complete tasks_api_access action.") ||
			strings.Contains(body, "private-input") {
			t.Errorf("member GET %s: code=%d body=%s; want 403 tasks_api_access", path, code, body)
		}
	}

	admin := userHdr(uuid.NewString(), "admin")
	code, body := doReq(r, http.MethodGet, "/v2/tasks", admin)
	if code != http.StatusOK || !strings.Contains(body, ownerTaskID) || !strings.Contains(body, foreignTaskID) {
		t.Errorf("admin list tasks: code=%d body=%s; want both tasks", code, body)
	}
	code, body = doReq(r, http.MethodGet, "/v2/tasks/"+foreignTaskID, admin)
	if code != http.StatusOK || !strings.Contains(body, "foreign-private-input") {
		t.Errorf("admin get foreign task: code=%d body=%s; want 200", code, body)
	}
}
