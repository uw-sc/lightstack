package policytest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// The shared exhaustive harness (SPEC-039 R11, T018): every service's policy_routes_test.go compares
// its engine's routes with its wrapper's record and expands its action tables into cases.

// recorder is a testing.TB that keeps the failures it is given instead of failing.
type recorder struct {
	testing.TB
	errs []string
}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) { r.Errorf(format, args...) }

var (
	ruleGet    = common.Rule{Name: "thing:get", Checks: common.AdminOr(common.Check{Persona: common.Reader, On: common.Project})}
	ruleUpdate = common.Rule{Name: "thing:update", Checks: common.AdminOr(common.Check{Persona: common.Member, On: common.Project})}
	ruleForce  = common.Rule{Name: "thing:force", Checks: common.AdminOr()}
)

func TestCompareRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := func(c *gin.Context) {}
	engine := gin.New()
	p := common.Routes(engine.Group("/v3"), common.Enforcer{NewDefaults: true})
	p.GET("/things/:id", ruleGet, common.AfterLookup, h)
	engine.DELETE("/v3/things/:id", h) // registered behind the wrapper's back

	record := append(p.Record(), common.RouteEntry{Method: "PUT", Path: "/v3/things/:id", Rule: ruleUpdate, When: common.AfterLookup})

	r := &recorder{TB: t}
	CompareRoutes(r, engine, record)
	joined := strings.Join(r.errs, "\n")
	if len(r.errs) != 2 || !strings.Contains(joined, "DELETE /v3/things/:id") || !strings.Contains(joined, "PUT /v3/things/:id") {
		t.Errorf("CompareRoutes failures = %q; want one naming DELETE /v3/things/:id (no rule) and one naming PUT /v3/things/:id (no route)", r.errs)
	}

	r = &recorder{TB: t}
	CompareRoutes(r, engine, append(p.Record(), common.RouteEntry{Method: "DELETE", Path: "/v3/things/:id", Rule: ruleForce, When: common.AfterLookup}))
	if len(r.errs) != 0 {
		t.Errorf("CompareRoutes on matching routes failed: %q", r.errs)
	}
}

func TestExpand(t *testing.T) {
	record := []common.RouteEntry{
		{Method: "GET", Path: "/v3/things/:id", Rule: ruleGet, When: common.AfterLookup},
		{Method: "POST", Path: "/v3/things/:id/action", When: common.AfterLookup,
			Actions: map[string]common.Rule{"os-update": ruleUpdate, "os-force": ruleForce}},
	}
	cases := Expand(record)
	if len(cases) != 3 {
		t.Fatalf("Expand gave %d cases; want 3 (one route, two action keys): %+v", len(cases), cases)
	}
	got := map[string]string{}
	for _, c := range cases {
		got[c.Method+" "+c.Path+" "+c.Action] = c.Rule.Name
	}
	for key, rule := range map[string]string{
		"GET /v3/things/:id ":                  "thing:get",
		"POST /v3/things/:id/action os-force":  "thing:force",
		"POST /v3/things/:id/action os-update": "thing:update",
	} {
		if got[key] != rule {
			t.Errorf("case %q: rule %q; want %q (cases %v)", key, got[key], rule, got)
		}
	}
	// Deterministic: action keys in sorted order, so a failing case is always the same one.
	if cases[1].Action != "os-force" || cases[2].Action != "os-update" {
		t.Errorf("action cases in order %q, %q; want os-force, os-update", cases[1].Action, cases[2].Action)
	}
}

// TestVerdict: a refused caller must get its refusal exactly; an allowed caller must get no refusal
// at all — neither the one another caller of the case gets nor any other carrying the service's
// RefusalText, such as an admin-only 403 on a route whose contract refuses nobody — and must reach the
// handler's success path: a server error is no answer to an allowed caller, though a 501 — a feature
// the deployment does not implement — is the handler's own.
func TestVerdict(t *testing.T) {
	policyRefusal := func(rule string) string { return "Policy doesn't allow " + rule + " to be performed." }
	s := Suite{
		Refusal: func(c Case, caller Caller, _ string) *Refusal {
			if c.Rule.Name == "thing:update" && caller.Name == "reader" {
				return &Refusal{Status: http.StatusForbidden, Body: policyRefusal("thing:update")}
			}
			return nil
		},
		RefusalText: "Policy doesn't allow",
	}
	answer := func(code int, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		w.WriteHeader(code)
		w.WriteString(body)
		return w
	}
	anyCase := Case{Method: "GET", Path: "/limits", Rule: common.Rule{Name: "limits"}}
	update := Case{Method: "PUT", Path: "/things/:id", Rule: ruleUpdate}
	reader, member := Callers[0], Callers[1]
	for _, tc := range []struct {
		name   string
		c      Case
		caller Caller
		w      *httptest.ResponseRecorder
		fails  bool
	}{
		{"allowed, served", anyCase, member, answer(http.StatusOK, `{}`), false},
		{"allowed, refused by another rule", anyCase, member, answer(http.StatusForbidden, policyRefusal("admin_api")), true},
		{"allowed, another refusal's 403", anyCase, member, answer(http.StatusForbidden, `{"forbidden": "quota"}`), false},
		{"allowed, answered 500", anyCase, member, answer(http.StatusInternalServerError, `{"computeFault": {}}`), true},
		{"allowed, answered 503", anyCase, member, answer(http.StatusServiceUnavailable, ``), true},
		{"allowed, not implemented here", anyCase, member, answer(http.StatusNotImplemented, `{"notImplemented": {}}`), false},
		{"allowed, the case's refusal", update, member, answer(http.StatusForbidden, policyRefusal("thing:update")), true},
		{"refused as the contract says", update, reader, answer(http.StatusForbidden, policyRefusal("thing:update")), false},
		{"refused naming the wrong rule", update, reader, answer(http.StatusForbidden, policyRefusal("thing:get")), true},
		{"refused, served", update, reader, answer(http.StatusOK, `{}`), true},
	} {
		if got := s.verdict(tc.c, tc.caller, "actual", tc.w); (got != "") != tc.fails {
			t.Errorf("%s: verdict %q; want failing %v", tc.name, got, tc.fails)
		}
	}
}
