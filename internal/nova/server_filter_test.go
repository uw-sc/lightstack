package nova

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// SPEC-023 US1: the server listing's scope and paging, asserted on the rendered
// SQL rather than through a handler.
//
// These need no database, which is the point. The listing paths are otherwise
// covered only end-to-end by DB-backed handler tests, so without a test DB
// configured nothing pins the placeholder arithmetic at all — and that
// arithmetic is where this type earns its keep.
//
// The keystone counterpart is TestEqDomainResolvesTheDefaultAlias.

// filterCtx builds a request context carrying a raw query string, a project and
// a role. The raw form matters: `?all_tenants` with no value is the spelling
// Horizon sends, and it does not survive a map fixture.
func serverFilterCtx(rawQuery, projectID string, admin bool) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/v2.1/servers?"+rawQuery, nil)
	c.Set("project_id", projectID)
	if admin {
		c.Set("roles", common.ImpliedRoles([]string{common.RoleAdmin}))
	} else {
		c.Set("roles", common.ImpliedRoles([]string{common.RoleMember}))
	}
	return c
}

// TestNewServerFilterScope: FR-005. Widening is opt-in AND administrator-only.
// The admin-without-all_tenants case is the compatibility guarantee — an operator's
// ordinary listing must not silently start spanning the deployment. A
// non-administrator's all_tenants is refused 403 before the listing (SPEC-039
// FR-017a, subrules_test.go), where SPEC-023 FR-005b ignored it; should one reach
// the filter anyway, it stays scoped.
func TestNewServerFilterScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const project = "00000000-0000-0000-0000-0000000000a1"

	for _, tc := range []struct {
		name      string
		query     string
		admin     bool
		wantWhere string
	}{
		{"member, no opt-in", "", false, " WHERE project_id = $1"},
		{"member opting in stays scoped", "all_tenants=1", false, " WHERE project_id = $1"},
		{"admin without opt-in stays scoped", "", true, " WHERE project_id = $1"},
		{"admin opting in widens", "all_tenants=1", true, ""},
		{"admin, valueless form widens", "all_tenants", true, ""},
		{"admin, false value stays scoped", "all_tenants=no", true, " WHERE project_id = $1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newServerFilter(serverFilterCtx(tc.query, project, tc.admin), "")
			if got := f.Where(); got != tc.wantWhere {
				t.Errorf("where() = %q, want %q", got, tc.wantWhere)
			}
			if tc.wantWhere == "" {
				if len(f.Args()) != 0 {
					t.Errorf("args = %v, want none — a widened listing binds no project", f.Args())
				}
				return
			}
			if len(f.Args()) != 1 || f.Args()[0] != project {
				t.Errorf("args = %v, want [%q]", f.Args(), project)
			}
		})
	}
}

// TestNewServerFilterUnscopedMatchesNothing: an unscoped token carries no project,
// so it owns no server and the listing matches nothing. Binding "" to the uuid
// column instead made Postgres refuse the cast and the listing answer 500.
func TestNewServerFilterUnscopedMatchesNothing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newServerFilter(serverFilterCtx("", "", false), "")
	if got := f.Where(); got != " WHERE FALSE" {
		t.Errorf("where() = %q, want %q", got, " WHERE FALSE")
	}
	if len(f.Args()) != 0 {
		t.Errorf("args = %v; the empty project must never reach the uuid column", f.Args())
	}
}

// TestNewServerFilterAlias: the alias is applied where the predicate is written,
// so no caller has to rewrite the rendered SQL to insert it. The detail listing
// joins and needs "i.", the summary listing does not.
func TestNewServerFilterAlias(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newServerFilter(serverFilterCtx("", "p1", false), "i.")
	if want := " WHERE i.project_id = $1"; f.Where() != want {
		t.Errorf("where() = %q, want %q", f.Where(), want)
	}
}

// TestBeforeKeysetIsComposite: FR-005, contract L5. created_at alone is not
// unique, so a plain `<` skips or repeats rows sharing a timestamp. The
// comparison must name both columns and bind both values, in order.
func TestBeforeKeysetIsComposite(t *testing.T) {
	gin.SetMode(gin.TestMode)
	at := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	const id = "00000000-0000-0000-0000-0000000000b1"

	f := newServerFilter(serverFilterCtx("", "p1", false), "i.")
	f.beforeKeyset("i.", at, id)

	want := " WHERE i.project_id = $1 AND (i.created_at, i.id) < ($2, $3)"
	if got := f.Where(); got != want {
		t.Errorf("where() = %q, want %q", got, want)
	}
	if len(f.Args()) != 3 || f.Args()[1] != at || f.Args()[2] != id {
		t.Errorf("args = %v, want [p1 %v %q] — the keyset values must follow the scope", f.Args(), at, id)
	}
}

// TestLimitOffsetContinuesTheNumbering: the clause and the arguments it reads
// are produced together so they cannot drift. This is the case a hand-counted
// "$4/$5" would get wrong the moment a predicate is added above it.
func TestLimitOffsetContinuesTheNumbering(t *testing.T) {
	gin.SetMode(gin.TestMode)
	at := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)

	f := newServerFilter(serverFilterCtx("", "p1", false), "i.")
	f.beforeKeyset("i.", at, "b1")
	clause := f.limitOffset(25, 50)

	if want := " LIMIT $4 OFFSET $5"; clause != want {
		t.Errorf("limitOffset() = %q, want %q", clause, want)
	}
	if len(f.Args()) != 5 || f.Args()[3] != 25 || f.Args()[4] != 50 {
		t.Errorf("args = %v, want [p1 %v b1 25 50]", f.Args(), at)
	}
}

// TestLimitOffsetOnAWidenedListing: the numbering has to follow the arguments
// actually bound, not a fixed position. With no project predicate the paging
// values are $1 and $2 — a filter that assumed a scope was always present would
// bind them one slot too high and silently page the wrong window.
func TestLimitOffsetOnAWidenedListing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newServerFilter(serverFilterCtx("all_tenants", "p1", true), "")

	if f.Where() != "" {
		t.Fatalf("where() = %q, want empty — this case exists to test the unscoped path", f.Where())
	}
	if want := " LIMIT $1 OFFSET $2"; f.limitOffset(10, 0) != want {
		t.Errorf("limitOffset() = %q, want %q", f.limitOffset(10, 0), want)
	}
}

// TestServerFilterEmpty: no predicates renders no WHERE at all, rather than a
// dangling keyword or a "WHERE true" that every later predicate has to append to.
func TestServerFilterEmpty(t *testing.T) {
	var f serverFilter
	if f.Where() != "" {
		t.Errorf("where() = %q, want empty", f.Where())
	}
	if len(f.Args()) != 0 {
		t.Errorf("args = %v, want none", f.Args())
	}
}

// TestApplyQueryFiltersUnfilteredAddsNothing pins FR-007 mechanically rather than by
// inference: an unfiltered request must render byte-identically to what the listing
// rendered before query filters existed.
//
// This is the SQL-level counterpart to server_list_filters_test.go's row-level tests. It
// belongs here, beside the scope assertions, because it is a statement about the rendered
// query and needs no database — which also means it still guards FR-007 in an environment
// where the DB-backed tests skip.
func TestApplyQueryFiltersUnfilteredAddsNothing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const project = "00000000-0000-0000-0000-0000000000a1"

	for _, tc := range []struct {
		name  string
		query string
		admin bool
	}{
		{"no parameters at all", "", false},
		{"paging only", "limit=10&marker=abc&offset=5", false},
		{"empty filter values are absent", "name=&status=&image=&flavor=", false},
		{"unrecognised parameters are ignored", "sort_key=created_at&sort_dir=desc&deleted=false", false},
		{"admin, no filters", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := serverFilterCtx(tc.query, project, tc.admin)
			f := newServerFilter(c, "")
			before := f.Where()
			if err := f.applyQueryFilters(c, nil, "", tc.admin); err != nil {
				t.Fatalf("applyQueryFilters(%q) returned %v; an unfiltered request must not be refused", tc.query, err)
			}
			if got := f.Where(); got != before {
				t.Errorf("applyQueryFilters(%q) changed the clause from %q to %q; an absent filter must append nothing", tc.query, before, got)
			}
		})
	}
}

// TestApplyQueryFiltersRefusesUnrecordable is the SQL-level half of FR-004: the refusal is
// returned from the accumulator, so both listings get it from one place and neither can
// forget to check.
func TestApplyQueryFiltersRefusesUnrecordable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const project = "00000000-0000-0000-0000-0000000000a1"

	for _, param := range refusedListFilters {
		t.Run(param, func(t *testing.T) {
			c := serverFilterCtx(param+"=x", project, true)
			f := newServerFilter(c, "")
			err := f.applyQueryFilters(c, nil, "", true)
			if err == nil {
				t.Fatalf("?%s=x was accepted; FR-004 requires it be refused", param)
			}
			if err.StatusCode != 400 {
				t.Errorf("?%s=x refused with %d; want 400", param, err.StatusCode)
			}
			if !strings.Contains(err.Message+err.Details, param) {
				t.Errorf("?%s=x refusal does not name the filter: %s / %s", param, err.Message, err.Details)
			}
		})
	}
}

// TestNonAdminListFiltersFollowTheMicroversion: a caller os_compute_api:servers:allow_all_filters
// refuses may filter on what upstream's allow-list holds at the negotiated microversion
// (servers.py _get_server_search_options): locked from 2.73; user_id, key_name, task_state and
// power_state from 2.83; project_id and tenant_id never. Below, the filter is ignored, as upstream
// drops it — the clause is the unfiltered one.
func TestNonAdminListFiltersFollowTheMicroversion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const project = "00000000-0000-0000-0000-0000000000a1"
	const scoped = " WHERE project_id = $1"
	for _, tc := range []struct {
		query, version, want string
	}{
		{"locked=true", "2.72", scoped},
		{"locked=true", "2.73", scoped + " AND locked = $2"},
		{"key_name=zz", "2.82", scoped},
		{"key_name=zz", "2.83", scoped + " AND key_name = $2"},
		{"user_id=u", "2.83", scoped + " AND user_id::text = $2"},
		{"task_state=x", "2.83", scoped + " AND task_state = $2"},
		{"power_state=1", "2.83", scoped + " AND power_state = $2"},
		{"project_id=p", "2.90", scoped},
		{"tenant_id=p", "2.90", scoped},
	} {
		c := serverFilterCtx(tc.query, project, false)
		v, _ := apiversion.ParseMicroversion(tc.version)
		c.Set(microversionKey, v)
		f := newServerFilter(c, "")
		if err := f.applyQueryFilters(c, nil, "", false); err != nil {
			t.Fatalf("?%s at %s: refused %v", tc.query, tc.version, err)
		}
		if got := f.Where(); got != tc.want {
			t.Errorf("?%s at %s as a member: %q; want %q", tc.query, tc.version, got, tc.want)
		}
	}
}

// TestLockedFilterIsReadStrictly: locked is read as upstream's is_locked reads it, strictly
// (common.py:516-528): a value it cannot read is 400, never ignored.
func TestLockedFilterIsReadStrictly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, query := range []string{"locked=maybe", "locked="} {
		c := serverFilterCtx(query, "00000000-0000-0000-0000-0000000000a1", true)
		f := newServerFilter(c, "")
		if err := f.applyQueryFilters(c, nil, "", true); err == nil || err.StatusCode != 400 {
			t.Errorf("?%s: %v; want 400", query, err)
		}
	}
}
