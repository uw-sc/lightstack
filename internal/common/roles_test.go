package common

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestHasRole: the shared role check reads the "roles" context slice and matches
// exactly, distinguishing present from absent. No DB required.
func TestHasRole(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name  string
		roles []string
		role  string
		want  bool
	}{
		{"admin present among many", []string{"member", "admin"}, "admin", true},
		{"admin absent", []string{"member"}, "admin", false},
		{"no roles set", nil, "admin", false},
		{"exact non-admin match", []string{"reader"}, "reader", true},
		{"substring is not a match", []string{"administrator"}, "admin", false},
	}
	for _, tc := range cases {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		if tc.roles != nil {
			c.Set("roles", tc.roles)
		}
		if got := HasRole(c, tc.role); got != tc.want {
			t.Errorf("%s: HasRole(%v, %q) = %v, want %v", tc.name, tc.roles, tc.role, got, tc.want)
		}
	}
}

// TestHasRole_MalformedClaim: a "roles" value that is not a []string yields no roles
// rather than panicking, so callers deny access (403) instead of returning a server
// error. The auth middleware always sets a []string, so this is a defensive guarantee
// relied on by the callers that previously type-asserted the claim themselves
// (SPEC-020 FR-019).
func TestHasRole_MalformedClaim(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, bad := range []any{"admin", 42, []int{1}, map[string]string{"r": "admin"}} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Set("roles", bad)
		if HasRole(c, RoleAdmin) {
			t.Errorf("HasRole with malformed roles claim %#v = true, want false", bad)
		}
	}
}

// TestImpliedRoles: a token's roles are its assigned roles plus every role the fixed chain
// admin → manager → member → reader implies, each once, assigned first, then implied in chain order
// (SPEC-039 R1, data-model.md *Role chain*). No DB required.
func TestImpliedRoles(t *testing.T) {
	if RoleMember != "member" || RoleReader != "reader" {
		t.Fatalf("RoleMember, RoleReader = %q, %q; want member, reader", RoleMember, RoleReader)
	}
	cases := []struct {
		name     string
		assigned []string
		want     []string
	}{
		{"reader", []string{"reader"}, []string{"reader"}},
		{"member", []string{"member"}, []string{"member", "reader"}},
		{"manager", []string{"manager"}, []string{"manager", "member", "reader"}},
		{"admin", []string{"admin"}, []string{"admin", "manager", "member", "reader"}},
		{"operator role alone", []string{"heat_stack_owner"}, []string{"heat_stack_owner"}},
		{"operator role and member", []string{"heat_stack_owner", "member"}, []string{"heat_stack_owner", "member", "reader"}},
		{"nil", nil, []string{}},
		{"duplicates once", []string{"member", "member", "reader"}, []string{"member", "reader"}},
		{"assigned first, then implied in chain order", []string{"reader", "admin"}, []string{"reader", "admin", "manager", "member"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ImpliedRoles(tc.assigned)
			if len(got) != len(tc.want) {
				t.Fatalf("ImpliedRoles(%v) = %v; want %v", tc.assigned, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("ImpliedRoles(%v) = %v; want %v", tc.assigned, got, tc.want)
				}
			}
		})
	}
}
