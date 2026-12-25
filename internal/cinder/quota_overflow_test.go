package cinder

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/google/uuid"
)

// SPEC-039 US6, FR-015, R9 (contracts/block-storage-api.md *Quota usage overflow*): Gazpacho's
// quota_reserve refuses a reservation that would push a resource's usage above 2147483647, the
// largest value its INTEGER usage columns hold, whatever the limit — unlimited included — and checks
// it before the limit (cinder/db/sqlalchemy/api.py:1712-1735). The refusal is QuotaUsageOverflow, a
// QuotaError: 413 overLimit with Retry-After: 0 (exception.py:614-618, 660-663).

// quotaTrackingMax is upstream's _MAX_INT, the most usage quota tracking holds.
const quotaTrackingMax = 2147483647

// overflowCase is one route that reserves quota. setup brings quotaProject's usage of resource to
// quotaTrackingMax − 1 and returns the request that adds size to it; a route whose amount is fixed
// (manage adds 1 GiB) brings the usage to quotaTrackingMax − 1 − (size − amount) instead. role is
// the caller's role in quotaProject, member unless the route is an administrator's.
type overflowCase struct {
	name, resource, role string
	setup                func(t *testing.T, size int) (method, path, body string)
}

var overflowCases = []overflowCase{
	{"volume create", "gigabytes", "", func(t *testing.T, size int) (string, string, string) {
		seedSizedVolume(t, quotaProject, quotaTrackingMax-1)
		return http.MethodPost, "/v3/volumes", fmt.Sprintf(`{"volume": {"size": %d}}`, size)
	}},
	{"os-extend", "gigabytes", "", func(t *testing.T, size int) (string, string, string) {
		seedSizedVolume(t, quotaProject, quotaTrackingMax-2)
		vol := seedSizedVolume(t, quotaProject, 1)
		return http.MethodPost, "/v3/" + quotaProject + "/volumes/" + vol + "/action",
			fmt.Sprintf(`{"os-extend": {"new_size": %d}}`, 1+size)
	}},
	{"snapshot create", "gigabytes", "", func(t *testing.T, size int) (string, string, string) {
		seedSizedVolume(t, quotaProject, quotaTrackingMax-1-size)
		vol := seedSizedVolume(t, quotaProject, size)
		return http.MethodPost, "/v3/snapshots", fmt.Sprintf(`{"snapshot": {"volume_id": %q}}`, vol)
	}},
	{"backup create", "backup_gigabytes", "", func(t *testing.T, size int) (string, string, string) {
		vol := seedSizedVolume(t, quotaProject, size)
		if _, err := testPool.Exec(context.Background(),
			`INSERT INTO volume_backups (id, project_id, volume_id, name, status, size_gb)
			 VALUES (gen_random_uuid(), $1, $2, 'spec039-overflow', 'available', $3)`,
			quotaProject, vol, quotaTrackingMax-1); err != nil {
			t.Fatalf("seed a backup: %v", err)
		}
		return http.MethodPost, "/v3/backups", fmt.Sprintf(`{"backup": {"volume_id": %q}}`, vol)
	}},
	{"transfer accept", "gigabytes", "", func(t *testing.T, size int) (string, string, string) {
		seedSizedVolume(t, quotaProject, quotaTrackingMax-1)
		xfer := seedTransfer(t, seedSizedVolume(t, quotaOtherProject, size), quotaOtherProject, "spec039-key")
		return http.MethodPost, "/v3/" + quotaProject + "/os-volume-transfer/" + xfer + "/accept", acceptBody("spec039-key")
	}},
	// A managed import adds 1 GiB (ManageVolume's fixed size).
	{"manage volume", "gigabytes", "admin", func(t *testing.T, size int) (string, string, string) {
		seedSizedVolume(t, quotaProject, quotaTrackingMax-2+size)
		return http.MethodPost, "/v3/os-volume-manage", `{"volume": {"host": "h", "ref": {"source-name": "spec039"}}}`
	}},
	{"manage snapshot", "gigabytes", "admin", func(t *testing.T, size int) (string, string, string) {
		vol := seedSizedVolume(t, quotaProject, quotaTrackingMax-2+size)
		return http.MethodPost, "/v3/os-snapshot-manage", fmt.Sprintf(`{"snapshot": {"volume_id": %q, "ref": {"source-name": "spec039"}}}`, vol)
	}},
	// A restore with no volume_id creates a volume of the backup's size.
	{"restore into a new volume", "gigabytes", "", func(t *testing.T, size int) (string, string, string) {
		vol := seedSizedVolume(t, quotaProject, quotaTrackingMax-1)
		backup := uuid.NewString()
		if _, err := testPool.Exec(context.Background(),
			`INSERT INTO volume_backups (id, project_id, volume_id, name, status, size_gb)
			 VALUES ($1, $2, $3, 'spec039-overflow', 'available', $4)`,
			backup, quotaProject, vol, size); err != nil {
			t.Fatalf("seed a backup: %v", err)
		}
		return http.MethodPost, "/v3/backups/" + backup + "/restore", `{"restore": {}}`
	}},
}

// overflowReq sends a case's request to entry's engine as the case's caller in quotaProject.
func overflowReq(t *testing.T, entry string, c overflowCase, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	role := c.role
	if role == "" {
		role = "member"
	}
	return serveReq(context.Background(), servedEngine(t, entry), method, path, body, map[string]string{
		"X-Test-Project": quotaProject, "X-Test-User": seededUserID, "X-Test-Roles": role,
	})
}

// unlimitedOverflowQuotas makes every resource the cases reserve unlimited.
func unlimitedOverflowQuotas(t *testing.T) {
	t.Helper()
	for _, resource := range []string{"volumes", "gigabytes", "snapshots", "backups", "backup_gigabytes", "per_volume_gigabytes"} {
		setQuotaLimit(t, resource, -1)
	}
}

func overflowMessage(resource string) string {
	return "Quota usage would overflow for resources: ['" + resource + "']. " +
		"The requested operation would exceed the maximum allowed value (2147483647) for quota tracking."
}

// assertOverflowRefusal: the case's request answers 413 overLimit naming its resource, with
// Retry-After: 0.
func assertOverflowRefusal(t *testing.T, entry, what string, c overflowCase, method, path, body string) {
	t.Helper()
	w := overflowReq(t, entry, c, method, path, body)
	assertCinderFault(t, what, w.Code, w.Body.String(), http.StatusRequestEntityTooLarge, "overLimit", overflowMessage(c.resource))
	if got := w.Header().Get("Retry-After"); got != "0" {
		t.Errorf("%s: Retry-After %q; want \"0\"", what, got)
	}
}

// With the resource unlimited and its usage at 2147483647 − 1, a request adding 2 is refused and
// one adding 1, reaching 2147483647 exactly, succeeds.
func TestCinderQuotaUsageOverflow(t *testing.T) {
	requireDB(t)
	for _, entry := range apiversion.Names() {
		for _, c := range overflowCases {
			t.Run(entry+"/"+c.name, func(t *testing.T) {
				seedQuotaProject(t)
				unlimitedOverflowQuotas(t)
				method, path, body := c.setup(t, 2)
				assertOverflowRefusal(t, entry, entry+" "+c.name+" past 2147483647", c, method, path, body)
			})
			t.Run(entry+"/"+c.name+" reaching 2147483647", func(t *testing.T) {
				seedQuotaProject(t)
				unlimitedOverflowQuotas(t)
				method, path, body := c.setup(t, 1)
				if w := overflowReq(t, entry, c, method, path, body); w.Code != http.StatusAccepted {
					t.Errorf("%s %s reaching 2147483647: %d %s; want 202", entry, c.name, w.Code, w.Body.String())
				}
			})
		}
	}
}

// The overflow is checked before the limit: a limited quota the request also exceeds reports the
// overflow.
func TestCinderQuotaUsageOverflowBeforeLimit(t *testing.T) {
	requireDB(t)
	for _, entry := range apiversion.Names() {
		seedQuotaProject(t)
		unlimitedOverflowQuotas(t)
		setQuotaLimit(t, "gigabytes", 10)
		method, path, body := overflowCases[0].setup(t, 2)
		assertOverflowRefusal(t, entry, entry+" volume create past 2147483647 and past a limit of 10", overflowCases[0], method, path, body)
	}
}

// os-retype is not among the overflow's routes: upstream's retype reserves
// the per-type resources only (volumes_<type>, gigabytes_<type>; quota_utils.py
// get_volume_type_reservation with reserve_vol_type_only=True, volume/api.py retype), never the
// project's gigabytes, and Lightstack tracks no per-type resource. At gigabytes usage 2147483647 − 1
// a retype is accepted, as upstream accepts it.
func TestCinderRetypeReservesNoGigabytes(t *testing.T) {
	requireDB(t)
	for _, entry := range apiversion.Names() {
		seedQuotaProject(t)
		unlimitedOverflowQuotas(t)
		seedSizedVolume(t, quotaProject, quotaTrackingMax-3)
		vol := seedSizedVolume(t, quotaProject, 2)
		if _, err := testPool.Exec(context.Background(),
			"INSERT INTO volume_types (id, name, is_public) VALUES ($1, 'spec039-overflow-type', true) ON CONFLICT (name) DO NOTHING", uuid.NewString()); err != nil {
			t.Fatalf("seed the type: %v", err)
		}
		t.Cleanup(func() {
			_, _ = testPool.Exec(context.Background(), "DELETE FROM volume_types WHERE name = 'spec039-overflow-type'")
		})
		code, resp := quotaReq(servedEngine(t, entry), http.MethodPost, "/v3/"+quotaProject+"/volumes/"+vol+"/action",
			`{"os-retype": {"new_type": "spec039-overflow-type"}}`, quotaProject)
		if code != http.StatusAccepted {
			t.Errorf("%s os-retype at gigabytes usage 2147483647 − 1: %d %s; want 202 (upstream reserves no gigabytes on retype)",
				entry, code, resp)
		}
	}
}

// The overflow and limit checks compare without adding, so an amount near the largest int cannot
// wrap the sum negative and pass both (FR-015): with any usage, math.MaxInt64 is an overflow.
func TestCinderQuotaCheckDoesNotWrap(t *testing.T) {
	requireDB(t)
	seedQuotaProject(t)
	unlimitedOverflowQuotas(t)
	seedSizedVolume(t, quotaProject, 1)
	err := withCinderQuota(context.Background(), testPool, quotaProject,
		[]quotaWant{{"gigabytes", math.MaxInt64}}, func(database.Tx) error { return nil })
	var overflow *quotaOverflowError
	if !errors.As(err, &overflow) {
		t.Fatalf("gigabytes usage 1 plus math.MaxInt64: %v; want the quota usage overflow", err)
	}
}

// A volume create's size and os-extend's new_size above 2147483647, as an integer or a string of
// digits, answer upstream's schema 400 (parameter_types.volume_size's maximum; validators.py
// _SchemaValidator converts a string before comparing), before any quota is read: with the usage at
// 2147483647 − 1 the answer is still the 400, never the overflow, and nothing changes.
func TestCinderVolumeSizeAboveSchemaMaximum(t *testing.T) {
	requireDB(t)
	tooBig := func(field, value, number string) string {
		return "Invalid input for field/attribute " + field + ". Value: " + value + ". " + number +
			" is greater than the maximum of 2147483647"
	}
	for _, entry := range apiversion.Names() {
		seedQuotaProject(t)
		unlimitedOverflowQuotas(t)
		vol := seedSizedVolume(t, quotaProject, quotaTrackingMax-1)
		action := "/v3/" + quotaProject + "/volumes/" + vol + "/action"
		for _, tt := range []struct{ path, body, message string }{
			{"/v3/volumes", `{"volume": {"size": 2147483648}}`, tooBig("size", "2147483648", "2147483648")},
			{"/v3/volumes", `{"volume": {"size": "9223372036854775807"}}`,
				tooBig("size", "9223372036854775807", "9223372036854775807")},
			{"/v3/volumes", `{"volume": {"size": 99999999999999999999}}`,
				tooBig("size", "99999999999999999999", "99999999999999999999")},
			{action, `{"os-extend": {"new_size": 9223372036854775807}}`,
				tooBig("new_size", "9223372036854775807", "9223372036854775807")},
			{action, `{"os-extend": {"new_size": "02147483648"}}`, tooBig("new_size", "02147483648", "2147483648")},
		} {
			w := overflowReq(t, entry, overflowCase{}, http.MethodPost, tt.path, tt.body)
			assertCinderFault(t, entry+" "+tt.body, w.Code, w.Body.String(), http.StatusBadRequest, "badRequest", tt.message)
		}
		if n := countRows(t, "volumes", quotaProject); n != 1 {
			t.Errorf("%s: %d volumes after the refusals; want the 1 seeded", entry, n)
		}
		if got := sumVolumeGigabytes(t, quotaProject); got != quotaTrackingMax-1 {
			t.Errorf("%s: %d GiB after the refusals; want %d", entry, got, quotaTrackingMax-1)
		}
	}
}

// A boot volume refused for overflow reaches compute as a quota refusal (SPEC-025-followup FR-022):
// the error carries the resource and the numbers through the interface compute asserts, so compute
// answers its quota 403 rather than "could not create the boot volume".
func TestCinderBootVolumeOverflowIsAQuotaRefusal(t *testing.T) {
	requireDB(t)
	seedQuotaProject(t)
	unlimitedOverflowQuotas(t)
	seedSizedVolume(t, quotaProject, quotaTrackingMax-1)
	svc := NewService(testPool, testRelease, "stub", "", "", reservation.NewOwner(testPool, testNodeName))
	_, err := svc.CreateBootVolumeFromImage(context.Background(), "", quotaProject, seededUserID, uuid.NewString(), 5)
	var limited interface {
		QuotaResource() string
		QuotaUsage() (requested, used, limit int)
	}
	if !errors.As(err, &limited) {
		t.Fatalf("boot volume past 2147483647: %v; want an error compute reads as a quota refusal", err)
	}
	requested, used, limit := limited.QuotaUsage()
	if limited.QuotaResource() != "gigabytes" || requested != 5 || used != quotaTrackingMax-1 || limit != quotaTrackingMax {
		t.Errorf("quota refusal %s requested %d used %d limit %d; want gigabytes 5 %d %d",
			limited.QuotaResource(), requested, used, limit, quotaTrackingMax-1, quotaTrackingMax)
	}
}
