// Package policytest is the shared exhaustive persona harness (SPEC-039 R11, FR-019a). Each service's
// policy_routes_test.go builds its router as production does, compares the engine's routes with the
// wrapper's record (CompareRoutes), expands the record into one case per route and action key (Expand),
// and sends every case as every caller under both releases (Suite.Run), asserting the contract's
// refusal or its absence. The expected verdicts come from the contracts, written in the service's
// test — never from the rules under test.
package policytest

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// CompareRoutes fails, naming method and path, for every route the engine serves that the record
// lacks (a route without a rule) and every recorded route the engine does not serve.
func CompareRoutes(t testing.TB, engine *gin.Engine, record []common.RouteEntry) {
	t.Helper()
	served := map[string]bool{}
	for _, r := range engine.Routes() {
		served[r.Method+" "+r.Path] = true
	}
	recorded := map[string]bool{}
	for _, e := range record {
		recorded[e.Method+" "+e.Path] = true
	}
	for _, key := range missing(served, recorded) {
		t.Errorf("%s is served without a rule: register it through common.Routes", key)
	}
	for _, key := range missing(recorded, served) {
		t.Errorf("%s has a rule but is not served", key)
	}
}

// missing is the keys of from that in lacks, sorted.
func missing(from, in map[string]bool) []string {
	var out []string
	for _, key := range slices.Sorted(maps.Keys(from)) {
		if !in[key] {
			out = append(out, key)
		}
	}
	return out
}

// Case is one request of the exhaustive test: a route, or one action key of an …/action route.
type Case struct {
	Method, Path string
	Action       string // the action key; "" for a route that is not an action route
	Rule         common.Rule
	When         common.When
}

// Name identifies the case in failures.
func (c Case) Name() string {
	if c.Action != "" {
		return c.Method + " " + c.Path + " " + c.Action
	}
	return c.Method + " " + c.Path
}

// Expand turns a record into cases: one per route, one per action key of an action route, action keys
// in sorted order.
func Expand(record []common.RouteEntry) []Case {
	var out []Case
	for _, e := range record {
		if e.Actions == nil {
			out = append(out, Case{Method: e.Method, Path: e.Path, Rule: e.Rule, When: e.When})
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(e.Actions)) {
			out = append(out, Case{Method: e.Method, Path: e.Path, Action: key, Rule: e.Actions[key], When: e.When})
		}
	}
	return out
}

// Caller is a persona of the exhaustive test, its roles as a token carries them (the chain expanded).
type Caller struct {
	Name  string
	Roles []string
}

// Callers are the five callers every case is sent as (R11).
var Callers = []Caller{
	{"reader", []string{common.RoleReader}},
	{"member", []string{common.RoleMember, common.RoleReader}},
	{"manager", []string{common.RoleManager, common.RoleMember, common.RoleReader}},
	{"admin", []string{common.RoleAdmin, common.RoleManager, common.RoleMember, common.RoleReader}},
	{"operator-role-only", []string{"heat_stack_owner"}},
}

// Refusal is the answer a refused case must give: its status and a text its body contains (the
// contract's message, or the whole body where the contract fixes it).
type Refusal struct {
	Status int
	Body   string
}

// Suite is one service's exhaustive test.
type Suite struct {
	// Engine builds the service's router for an entry, as production does, with a test auth
	// middleware that Authenticate drives.
	Engine func(t *testing.T, rel apiversion.Release) *gin.Engine
	// Authenticate makes req the caller's (the test auth middleware's headers).
	Authenticate func(req *http.Request, c Caller)
	// Params are the seeded ids a case's path parameters stand for, by name without the colon.
	Params func(c Case) map[string]string
	// Seed restores the fixtures before every request, so one caller's write never changes what the
	// next caller meets. nil: nothing to restore.
	Seed func(t *testing.T)
	// Body is a case's request body; nil sends `{"<action>": {}}` for an action and nothing otherwise.
	Body func(c Case) string
	// Headers are a case's own request headers, such as the microversion an action exists at; nil:
	// none.
	Headers func(c Case) map[string]string
	// Refusal is the contract's verdict: the refusal the case must answer for the caller under the
	// entry ("actual", "previous"), or nil when the caller passes.
	Refusal func(c Case, caller Caller, entry string) *Refusal
	// RefusalText is the text every policy refusal of the service carries, whatever rule it names
	// ("Policy doesn't allow"): an allowed caller never gets an answer containing it. Required.
	RefusalText string
}

// Run sends every case as every caller under both releases and asserts the verdict: refused with the
// exact status and text, or allowed — any answer that is no policy refusal.
func (s Suite) Run(t *testing.T, cases []Case) {
	t.Helper()
	if s.RefusalText == "" {
		t.Fatal("policytest: Suite.RefusalText is required")
	}
	for _, entry := range apiversion.Names() {
		s.runEntry(t, entry, cases)
	}
}

// runEntry sends every case as every caller under the release entry names and asserts the verdict.
func (s Suite) runEntry(t *testing.T, entry string, cases []Case) {
	t.Helper()
	engine := s.engine(t, entry)
	for _, c := range cases {
		for _, caller := range Callers {
			if s.Seed != nil {
				s.Seed(t)
			}
			if msg := s.verdict(c, caller, entry, s.send(engine, c, caller)); msg != "" {
				t.Errorf("%s, %s as %s: %s", entry, c.Name(), caller.Name, msg)
			}
		}
	}
}

// engine is the service's router for the release entry names.
func (s Suite) engine(t *testing.T, entry string) *gin.Engine {
	t.Helper()
	rel, err := apiversion.Select(entry)
	if err != nil {
		t.Fatal(err)
	}
	return s.Engine(t, rel)
}

// verdict is what is wrong with w as the answer to c for caller under entry, or "": a refused caller
// must get its refusal exactly, an allowed one no refusal at all and no server error — a 5xx means the
// handler's success path never ran, so the case proves the rule and nothing behind it. 501 is no
// error but the handler's own answer for a feature the deployment does not implement (upstream's
// raise_feature_not_supported; Compute's console in stub mode, which has no guest to display).
func (s Suite) verdict(c Case, caller Caller, entry string, w *httptest.ResponseRecorder) string {
	want := s.Refusal(c, caller, entry)
	switch {
	case want != nil && (w.Code != want.Status || !strings.Contains(w.Body.String(), want.Body)):
		return fmt.Sprintf("%d %s; want refused %d containing %q", w.Code, w.Body.String(), want.Status, want.Body)
	case want == nil && s.refusedAnyway(c, entry, w):
		return fmt.Sprintf("refused %d %s; want allowed", w.Code, w.Body.String())
	case want == nil && w.Code >= http.StatusInternalServerError && w.Code != http.StatusNotImplemented:
		return fmt.Sprintf("answered %d %s; an allowed caller must reach the handler", w.Code, w.Body.String())
	}
	return ""
}

// refusedAnyway reports whether an allowed caller got a policy refusal: any answer carrying the
// service's RefusalText, or the refusal some other caller of the case gets (a hidden resource's 404,
// which only the case's contract tells from a lookup's).
func (s Suite) refusedAnyway(c Case, entry string, w *httptest.ResponseRecorder) bool {
	if strings.Contains(w.Body.String(), s.RefusalText) {
		return true
	}
	for _, other := range Callers {
		if r := s.Refusal(c, other, entry); r != nil && w.Code == r.Status && strings.Contains(w.Body.String(), r.Body) {
			return true
		}
	}
	return false
}

func (s Suite) send(engine *gin.Engine, c Case, caller Caller) *httptest.ResponseRecorder {
	req := s.newRequest(c)
	s.Authenticate(req, caller)
	if s.Headers != nil {
		for k, v := range s.Headers(c) {
			req.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

// newRequest is c's request: its path with the seeded ids, and its body, as JSON, when it has one.
func (s Suite) newRequest(c Case) *http.Request {
	url := URL(c.Path, s.Params(c))
	body := s.body(c)
	if body == "" {
		return httptest.NewRequest(c.Method, url, nil)
	}
	req := httptest.NewRequest(c.Method, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// body is c's request body: Body's, else `{"<action>": {}}` for an action, else none.
func (s Suite) body(c Case) string {
	switch {
	case s.Body != nil:
		return s.Body(c)
	case c.Action != "":
		return `{"` + c.Action + `": {}}`
	}
	return ""
}

// URL substitutes params for a route path's `:name` and `*name` segments; a parameter without a value
// stays as written, so the request still reaches the route.
func URL(path string, params map[string]string) string {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if len(seg) > 1 && (seg[0] == ':' || seg[0] == '*') {
			if v, ok := params[seg[1:]]; ok {
				segs[i] = v
			} else {
				segs[i] = seg[1:]
			}
		}
	}
	return strings.Join(segs, "/")
}

// defaultRoles are the roles an in-process test caller holds when its test names none: the expanded
// member (R10). A test of a reader or of an operator-defined role names its roles.
var defaultRoles = common.ImpliedRoles([]string{common.RoleMember})

// HeaderRoles is the roles a test router's auth stand-in puts on the context, as a token carries
// them: the comma-separated X-Test-Roles header expanded by the role chain (common.ImpliedRoles), or
// defaultRoles without it.
func HeaderRoles(c *gin.Context) []string {
	if roles := c.GetHeader("X-Test-Roles"); roles != "" {
		return common.ImpliedRoles(strings.Split(roles, ","))
	}
	return slices.Clone(defaultRoles)
}
