package common

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// The persona check (SPEC-039 R3, data-model.md *Check*, *Target*, *Rule*, *Enforcer*) and the route
// wrapper (R4). No database.

const (
	polProjA  = "00000000-0000-0000-0000-00000000a001" // the caller's project
	polProjB  = "00000000-0000-0000-0000-00000000b001" // another project
	polUserA  = "00000000-0000-0000-0000-00000000a002" // the caller
	polUserB  = "00000000-0000-0000-0000-00000000b002" // another user
	polDomA   = "00000000-0000-0000-0000-00000000a003" // the caller's project's domain
	polDomB   = "00000000-0000-0000-0000-00000000b003" // another domain
	polPortP  = "00000000-0000-0000-0000-00000000c001" // FR-018: the port's project
	polNetN   = "00000000-0000-0000-0000-00000000c002" // FR-018: the network's project
	polOtherQ = "00000000-0000-0000-0000-00000000c003" // FR-018: a third project
)

// polCallers are the callers of T004, roles as the token carries them (the chain expanded, R1).
var polCallers = []struct {
	name  string
	roles []string
}{
	{"no roles", nil},
	{"reader", []string{"reader"}},
	{"member", []string{"member", "reader"}},
	{"manager", []string{"manager", "member", "reader"}},
	{"admin", []string{"admin", "manager", "member", "reader"}},
	{"service", []string{"service"}},
	{"operator role", []string{"heat_stack_owner"}},
}

// polCtx is a request context carrying what the auth middleware sets for a caller.
func polCtx(roles []string, project, user, domain string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Set("roles", roles)
	c.Set("user_id", user)
	c.Set("project_id", project)
	c.Set(CallerProjectKey, project)
	c.Set(CallerDomainKey, domain)
	return c, w
}

// targetBits selects one target of the matrix: each bit makes one binding hold for the caller.
type targetBits struct{ project, user, domain, managedRole, shared bool }

func (b targetBits) target() Target {
	t := Target{Projects: []string{polProjB}, User: polUserB, Domain: polDomB, Role: "heat_stack_owner", Shared: b.shared}
	if b.project {
		t.Projects = []string{polProjA}
	}
	if b.user {
		t.User = polUserA
	}
	if b.domain {
		t.Domain = polDomA
	}
	if b.managedRole {
		t.Role = "member"
	}
	return t
}

func allTargets() []targetBits {
	var out []targetBits
	for i := range 32 {
		out = append(out, targetBits{i&1 != 0, i&2 != 0, i&4 != 0, i&8 != 0, i&16 != 0})
	}
	return out
}

// TestAllowedNotation: one rule per row of data-model.md's notation table, every caller × target,
// against the verdict of the upstream check string the row stands for, written out as that string
// reads.
func TestAllowedNotation(t *testing.T) {
	e := Enforcer{NewDefaults: true}
	rows := []struct {
		name  string
		rule  Rule
		check string // upstream's check string, for the failure message
		want  func(has func(string) bool, b targetBits) bool
	}{
		{"any", Rule{Name: "any", Checks: []Check{{Any, None}}}, "@",
			func(func(string) bool, targetBits) bool { return true }},
		{"reader on project", Rule{Name: "r", Checks: AdminOr(Check{Reader, Project})},
			"role:admin or (role:reader and project_id:%(project_id)s)",
			func(has func(string) bool, b targetBits) bool { return has("admin") || has("reader") && b.project }},
		{"member on project", Rule{Name: "m", Checks: AdminOr(Check{Member, Project})},
			"role:admin or (role:member and project_id:%(project_id)s)",
			func(has func(string) bool, b targetBits) bool { return has("admin") || has("member") && b.project }},
		{"manager on project", Rule{Name: "g", Checks: AdminOr(Check{Manager, Project})},
			"role:admin or (role:manager and project_id:%(project_id)s)",
			func(has func(string) bool, b targetBits) bool { return has("admin") || has("manager") && b.project }},
		{"owner", Rule{Name: "o", Checks: AdminOr(Check{Any, Project})},
			"role:admin or project_id:%(project_id)s",
			func(has func(string) bool, b targetBits) bool { return has("admin") || b.project }},
		{"admin", Rule{Name: "a", Checks: AdminOr()}, "role:admin",
			func(has func(string) bool, _ targetBits) bool { return has("admin") }},
		{"service", Rule{Name: "s", Checks: AdminOr(Check{Service, None})}, "role:admin or role:service",
			func(has func(string) bool, _ targetBits) bool { return has("admin") || has("service") }},
		{"self", Rule{Name: "self", Checks: AdminOr(Check{Any, User})}, "role:admin or user_id:%(user_id)s",
			func(has func(string) bool, b targetBits) bool { return has("admin") || b.user }},
		{"self+member", Rule{Name: "selfm", Checks: AdminOr(Check{Member, User})},
			"role:admin or (role:member and user_id:%(user_id)s)",
			func(has func(string) bool, b targetBits) bool { return has("admin") || has("member") && b.user }},
		{"the user alone", Rule{Name: "appcred", Checks: []Check{{Any, User}}}, "user_id:%(user_id)s",
			func(_ func(string) bool, b targetBits) bool { return b.user }},
		{"domain-of-project", Rule{Name: "dom", Checks: AdminOr(Check{Any, Domain})},
			"role:admin or domain_id:%(target.domain.id)s",
			func(has func(string) bool, b targetBits) bool { return has("admin") || b.domain }},
		{"manager:role-name", Rule{Name: "role", Checks: AdminOr(Check{Manager, ManagedRole})},
			"role:admin or (role:manager and 'manager':%(target.role.name)s or …)",
			func(has func(string) bool, b targetBits) bool { return has("admin") || has("manager") && b.managedRole }},
		{"validate_token", Rule{Name: "vt", Checks: AdminOr(Check{Service, None}, Check{Any, User})},
			"role:admin or role:service or user_id:%(target.token.user_id)s",
			func(has func(string) bool, b targetBits) bool { return has("admin") || has("service") || b.user }},
		{"reader* (any project)", Rule{Name: "rs", Checks: AdminOr(Check{Reader, None})}, "role:admin or role:reader",
			func(has func(string) bool, _ targetBits) bool { return has("admin") || has("reader") }},
		{"+shared", Rule{Name: "sh", Checks: AdminOr(Check{Reader, Project}, Check{Any, Shared})},
			"role:admin or (role:reader and project_id:%(project_id)s) or field:networks:shared=True",
			func(has func(string) bool, b targetBits) bool {
				return has("admin") || has("reader") && b.project || b.shared
			}},
		{"two bindings", Rule{Name: "two", Checks: []Check{{Member, Project | Shared}}},
			"role:member and project_id:%(project_id)s and field:networks:shared=True",
			func(has func(string) bool, b targetBits) bool { return has("member") && b.project && b.shared }},
		{"nobody", Rule{Name: "nobody"}, "!",
			func(func(string) bool, targetBits) bool { return false }},
	}
	for _, row := range rows {
		for _, caller := range polCallers {
			has := func(r string) bool { return slices.Contains(caller.roles, r) }
			for _, b := range allTargets() {
				c, _ := polCtx(caller.roles, polProjA, polUserA, polDomA)
				if got, want := e.Allowed(c, row.rule, b.target()), row.want(has, b); got != want {
					t.Errorf("%s (%s), caller %s, target %+v: Allowed = %v; want %v",
						row.name, row.check, caller.name, b, got, want)
				}
			}
		}
	}
}

// TestAllowedBindsTheCallersOwnProject: the project binding reads the caller's project, never the
// project a handler rebinds "project_id" to (SPEC-023 FR-007).
func TestAllowedBindsTheCallersOwnProject(t *testing.T) {
	c, _ := polCtx([]string{"member", "reader"}, polProjA, polUserA, polDomA)
	c.Set("project_id", polProjB) // rebound by a dispatcher
	r := Rule{Name: "m", Checks: AdminOr(Check{Member, Project})}
	if (Enforcer{NewDefaults: true}).Allowed(c, r, Target{Projects: []string{polProjB}}) {
		t.Error("a member of A passed a member check on B because project_id was rebound to B")
	}
}

// TestAllowedEmptyBindingsNeverMatch: a caller with no project, user or domain (an unscoped token)
// never matches a binding, even against an empty target.
func TestAllowedEmptyBindingsNeverMatch(t *testing.T) {
	c, _ := polCtx([]string{"member", "reader"}, "", "", "")
	e := Enforcer{NewDefaults: true}
	for _, ch := range []Check{{Member, Project}, {Any, User}, {Any, Domain}} {
		if e.Allowed(c, Rule{Name: "x", Checks: []Check{ch}}, Target{Projects: []string{""}}) {
			t.Errorf("check %+v passed an unscoped caller against an empty target", ch)
		}
	}
	// An unscoped caller's empty CallerProjectKey is its project: a handler rebinding "project_id"
	// to the target's project binds it to nothing.
	c.Set("project_id", polProjB)
	if e.Allowed(c, Rule{Name: "x", Checks: AdminOr(Check{Member, Project})}, Target{Projects: []string{polProjB}}) {
		t.Errorf("an unscoped caller passed a project check on the project \"project_id\" was rebound to")
	}
}

// TestAllowedDeprecated: NewDefaults true evaluates Checks only; false evaluates Checks OR Deprecated
// (contracts/block-storage-policy.md, *previous = NEW or OLD*).
func TestAllowedDeprecated(t *testing.T) {
	create := Rule{Name: "volume:create", Checks: AdminOr(Check{Member, Project}), Deprecated: []Check{{Any, None}}}
	update := Rule{Name: "volume:update", Checks: AdminOr(Check{Member, Project}), Deprecated: AdminOr(Check{Any, Project})}
	reimage := Rule{Name: "volume:reimage", Checks: AdminOr(Check{Member, Project})}
	cases := []struct {
		rule        Rule
		roles       []string
		project     string
		newDefaults bool
		want        bool
	}{
		{create, []string{"reader"}, polProjA, true, false},
		{create, []string{"reader"}, polProjA, false, true},
		{create, []string{"heat_stack_owner"}, polProjB, false, true},
		{update, []string{"reader"}, polProjA, true, false},
		{update, []string{"reader"}, polProjA, false, true},
		{update, []string{"heat_stack_owner"}, polProjA, false, true},
		{update, []string{"heat_stack_owner"}, polProjB, false, false},
		{update, []string{"member", "reader"}, polProjA, true, true},
		{reimage, []string{"reader"}, polProjA, false, false},
	}
	for _, tc := range cases {
		c, _ := polCtx(tc.roles, polProjA, polUserA, polDomA)
		got := Enforcer{NewDefaults: tc.newDefaults}.Allowed(c, tc.rule, Target{Projects: []string{tc.project}})
		if got != tc.want {
			t.Errorf("%s, roles %v, target %s, NewDefaults %v: Allowed = %v; want %v",
				tc.rule.Name, tc.roles, tc.project, tc.newDefaults, got, tc.want)
		}
	}
}

// TestAllowedPortRulesFR018: the rules #676 needs for ports are expressible in the model as they
// stand (FR-018, contracts/network-policy.md §4). The port belongs to P, its network to N.
func TestAllowedPortRulesFR018(t *testing.T) {
	createPort20261 := Rule{Name: "create_port", Checks: AdminOr(Check{Member, Project}, Check{Service, None})}
	createPort20262 := Rule{Name: "create_port", Checks: AdminOr(Check{Service, None}, Check{Member, Project}, Check{Any, Shared})}
	deletePort20261 := Rule{Name: "delete_port", Checks: AdminOr(Check{Service, None}, Check{Member, Project})}
	member, reader, other := []string{"member", "reader"}, []string{"reader"}, []string{"heat_stack_owner"}
	unshared := func(projects ...string) Target { return Target{Projects: projects} }
	shared := func(projects ...string) Target { return Target{Projects: projects, Shared: true} }
	cases := []struct {
		name    string
		rule    Rule
		roles   []string
		project string
		target  Target
		want    bool
	}{
		// 2026.1 create_port: member of the port's project.
		{"2026.1 create, member of the port's project", createPort20261, member, polPortP, unshared(polPortP), true},
		{"2026.1 create, member of the network's project", createPort20261, member, polNetN, unshared(polPortP), false},
		{"2026.1 create, reader of the port's project", createPort20261, reader, polPortP, unshared(polPortP), false},
		{"2026.1 create, any caller, shared network", createPort20261, other, polOtherQ, unshared(polPortP), false},
		// 2026.2 create_port: member of the network's project, or anyone on a shared network.
		{"2026.2 create, member of the port's project", createPort20262, member, polPortP, unshared(polNetN), false},
		{"2026.2 create, member of the network's project", createPort20262, member, polNetN, unshared(polNetN), true},
		{"2026.2 create, reader of the network's project", createPort20262, reader, polNetN, unshared(polNetN), false},
		{"2026.2 create, any caller, shared network", createPort20262, other, polOtherQ, shared(polNetN), true},
		// 2026.1 delete_port: member of the network's or of the port's project.
		{"2026.1 delete, member of the port's project", deletePort20261, member, polPortP, unshared(polNetN, polPortP), true},
		{"2026.1 delete, member of the network's project", deletePort20261, member, polNetN, unshared(polNetN, polPortP), true},
		{"2026.1 delete, reader of the network's project", deletePort20261, reader, polNetN, unshared(polNetN, polPortP), false},
		{"2026.1 delete, any caller, shared network", deletePort20261, other, polOtherQ, shared(polNetN, polPortP), false},
	}
	for _, tc := range cases {
		c, _ := polCtx(tc.roles, tc.project, polUserA, polDomA)
		if got := (Enforcer{NewDefaults: true}).Allowed(c, tc.rule, tc.target); got != tc.want {
			t.Errorf("%s: Allowed = %v; want %v", tc.name, got, tc.want)
		}
	}
}

// recordingEnforcer is an Enforcer whose renderers record what they were called with.
type recordingEnforcer struct {
	forbidden    []Rule
	failed       int
	notFound     *Rule
	forbidCalled bool
	// actionsNeedContentType is the enforcer's ActionsNeedContentType.
	actionsNeedContentType bool
}

func (r *recordingEnforcer) enforcer() Enforcer {
	return Enforcer{
		NewDefaults: true,
		Forbidden: func(c *gin.Context, rules []Rule, failed int) {
			r.forbidCalled, r.forbidden, r.failed = true, rules, failed
			c.JSON(http.StatusForbidden, gin.H{"rule": rules[failed].Name})
		},
		NotFound: func(c *gin.Context, rule Rule) {
			r.notFound = &rule
			c.JSON(http.StatusNotFound, gin.H{"rule": rule.Name})
		},
		NoSuchAction:           func(key string) string { return "no such action: " + key },
		ActionsNeedContentType: r.actionsNeedContentType,
	}
}

// captureLog sends the global logger to a buffer for the test's duration.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = saved })
	return &buf
}

func logLines(buf *bytes.Buffer) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// TestAuthorize: rules evaluated in order; the first refusal decides between the service's not-found
// (Hide, or Show failed) and forbidden (with the failing index); one log line; the context aborted;
// nothing written on success.
func TestAuthorize(t *testing.T) {
	member := Rule{Name: "update_network", Checks: AdminOr(Check{Member, Project})}
	attr := Rule{Name: "update_network:shared", Checks: AdminOr()}
	show := Rule{Name: "get_network", Checks: AdminOr(Check{Reader, Project}), Hide: true}
	updateWithShow := Rule{Name: "update_network", Checks: AdminOr(Check{Member, Project}), Show: &show}
	own := Target{Projects: []string{polProjA}}
	foreign := Target{Projects: []string{polProjB}}

	t.Run("allowed writes nothing", func(t *testing.T) {
		buf := captureLog(t)
		rec := &recordingEnforcer{}
		c, w := polCtx([]string{"member", "reader"}, polProjA, polUserA, polDomA)
		if !rec.enforcer().Authorize(c, own, member) {
			t.Fatal("Authorize refused a member on its own project")
		}
		if c.Writer.Written() || c.IsAborted() || rec.forbidCalled || rec.notFound != nil || w.Body.Len() != 0 {
			t.Errorf("an allowed request was answered: written=%v aborted=%v body=%q", c.Writer.Written(), c.IsAborted(), w.Body.String())
		}
		if n := len(logLines(buf)); n != 0 {
			t.Errorf("an allowed request logged %d lines; want 0", n)
		}
	})

	t.Run("second rule fails: forbidden with its index", func(t *testing.T) {
		buf := captureLog(t)
		rec := &recordingEnforcer{}
		c, w := polCtx([]string{"member", "reader"}, polProjA, polUserA, polDomA)
		if rec.enforcer().Authorize(c, own, member, attr) {
			t.Fatal("Authorize allowed a member an admin-only attribute")
		}
		if !rec.forbidCalled || rec.failed != 1 || len(rec.forbidden) != 2 || rec.forbidden[0].Name != member.Name {
			t.Errorf("Forbidden called=%v failed=%d rules=%v; want called, index 1 of both rules", rec.forbidCalled, rec.failed, rec.forbidden)
		}
		if w.Code != http.StatusForbidden || !c.IsAborted() {
			t.Errorf("code=%d aborted=%v; want 403, aborted", w.Code, c.IsAborted())
		}
		lines := logLines(buf)
		if len(lines) != 1 {
			t.Fatalf("logged %d lines; want 1: %s", len(lines), buf.String())
		}
		l := lines[0]
		if l["rule"] != attr.Name || l["caller_user"] != polUserA || l["caller_project"] != polProjA || l["required"] == nil {
			t.Errorf("log line %v; want rule %q, caller_user, caller_project and the required checks", l, attr.Name)
		}
	})

	t.Run("the log names Required over decided checks", func(t *testing.T) {
		buf := captureLog(t)
		rec := &recordingEnforcer{}
		c, _ := polCtx([]string{"reader"}, polProjA, polUserA, polDomA)
		decided := Rule{Name: "create_port:mac_address", Required: AdminOr(Check{Member, Project})}
		if rec.enforcer().Authorize(c, own, decided) {
			t.Fatal("Authorize allowed a rule nobody passes")
		}
		lines := logLines(buf)
		if len(lines) != 1 || lines[0]["required"] != "admin or member on project" {
			t.Errorf("log %s; want required %q, the checks decided elsewhere", buf.String(), "admin or member on project")
		}
	})

	t.Run("Hide answers not-found", func(t *testing.T) {
		rec := &recordingEnforcer{}
		c, w := polCtx([]string{"reader"}, polProjA, polUserA, polDomA)
		if rec.enforcer().Authorize(c, foreign, show) {
			t.Fatal("Authorize allowed a reader of another project")
		}
		if rec.notFound == nil || rec.notFound.Name != show.Name || rec.forbidCalled || w.Code != http.StatusNotFound {
			t.Errorf("notFound=%v forbidden=%v code=%d; want NotFound(get_network), 404", rec.notFound, rec.forbidCalled, w.Code)
		}
	})

	t.Run("Show failed answers not-found", func(t *testing.T) {
		rec := &recordingEnforcer{}
		c, w := polCtx([]string{"member", "reader"}, polProjA, polUserA, polDomA)
		if rec.enforcer().Authorize(c, foreign, updateWithShow) {
			t.Fatal("Authorize allowed a member of another project")
		}
		if rec.notFound == nil || rec.forbidCalled || w.Code != http.StatusNotFound {
			t.Errorf("notFound=%v forbidden=%v code=%d; want NotFound, 404", rec.notFound, rec.forbidCalled, w.Code)
		}
	})

	t.Run("Show passed answers forbidden", func(t *testing.T) {
		rec := &recordingEnforcer{}
		c, w := polCtx([]string{"reader"}, polProjA, polUserA, polDomA)
		if rec.enforcer().Authorize(c, own, updateWithShow) {
			t.Fatal("Authorize allowed a reader to update")
		}
		if !rec.forbidCalled || rec.notFound != nil || w.Code != http.StatusForbidden {
			t.Errorf("notFound=%v forbidden=%v code=%d; want Forbidden, 403", rec.notFound, rec.forbidCalled, w.Code)
		}
	})
}

// TestAuthorizeShowOn: a target whose ShowOn names another target decides the refused rule's Show there —
// Network's update_port binds the port's project, its get_port also the network's: the network's owner
// who fails the rule on the port's project but reads the port is forbidden; a caller who reads it on
// neither is not found.
func TestAuthorizeShowOn(t *testing.T) {
	show := Rule{Name: "get_port", Checks: AdminOr(Check{Reader, Project}), Hide: true}
	update := Rule{Name: "update_port", Checks: AdminOr(Check{Member, Project}), Show: &show}
	for _, tc := range []struct {
		name   string
		showOn []string
		want   int
	}{
		{"the caller reads it on ShowOn: forbidden", []string{polProjB, polProjA}, http.StatusForbidden},
		{"the caller reads it on neither: not found", []string{polProjB}, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingEnforcer{}
			c, w := polCtx([]string{"member", "reader"}, polProjA, polUserA, polDomA)
			target := Target{Projects: []string{polProjB}, ShowOn: &Target{Projects: tc.showOn}}
			if rec.enforcer().Authorize(c, target, update) {
				t.Fatal("Authorize allowed a member of another project")
			}
			if w.Code != tc.want {
				t.Errorf("code=%d (notFound=%v forbidden=%v); want %d", w.Code, rec.notFound, rec.forbidCalled, tc.want)
			}
		})
	}
}

// TestAuthorizeWithoutRenderers: an enforcer without the service's renderers still refuses, with the
// bare status: 404 for a hidden resource, 403 otherwise.
func TestAuthorizeWithoutRenderers(t *testing.T) {
	foreign := Target{Projects: []string{polProjB}}
	for _, tc := range []struct {
		rule Rule
		want int
	}{
		{Rule{Name: "get_network", Checks: AdminOr(Check{Reader, Project}), Hide: true}, http.StatusNotFound},
		{Rule{Name: "update_network", Checks: AdminOr(Check{Member, Project})}, http.StatusForbidden},
	} {
		c, w := polCtx([]string{"member", "reader"}, polProjA, polUserA, polDomA)
		if (Enforcer{NewDefaults: true}).Authorize(c, foreign, tc.rule) || !c.IsAborted() {
			t.Errorf("%s on another project: allowed or not aborted; want refused", tc.rule.Name)
		}
		if c.Writer.WriteHeaderNow(); w.Code != tc.want {
			t.Errorf("%s on another project: %d; want %d", tc.rule.Name, w.Code, tc.want)
		}
	}
}

func TestPolicyDoesntAllow(t *testing.T) {
	if got, want := PolicyDoesntAllow("volume:create"), "Policy doesn't allow volume:create to be performed."; got != want {
		t.Errorf("PolicyDoesntAllow = %q; want %q", got, want)
	}
}

// --- the route wrapper (R4) ---

var (
	wrapMember = Rule{Name: "thing:update", Checks: AdminOr(Check{Member, Project})}
	wrapReader = Rule{Name: "thing:get", Checks: AdminOr(Check{Reader, Project})}
	wrapAdmin  = Rule{Name: "thing:force", Checks: AdminOr()}
)

// wrapEngine builds an engine whose test middleware sets the caller from headers, as the auth
// middleware does from a token, and registers routes through the wrapper under /v3.
func wrapEngine(t *testing.T, rec *recordingEnforcer, register func(p *Router)) (*gin.Engine, *Router) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(func(c *gin.Context) {
		var roles []string
		if r := c.GetHeader("X-Test-Roles"); r != "" {
			roles = strings.Split(r, ",")
		}
		c.Set("roles", roles)
		c.Set("user_id", polUserA)
		c.Set("project_id", polProjA)
		c.Set(CallerProjectKey, polProjA)
	})
	p := Routes(e.Group("/v3"), rec.enforcer())
	register(p)
	return e, p
}

func wrapDo(e *gin.Engine, method, path, roles, body string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if roles != "" {
		req.Header.Set("X-Test-Roles", roles)
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)
	return w
}

func TestRoutesBefore(t *testing.T) {
	ran := false
	rec := &recordingEnforcer{}
	e, _ := wrapEngine(t, rec, func(p *Router) {
		p.POST("/things", wrapMember, Before, func(c *gin.Context) { ran = true; c.Status(http.StatusCreated) })
	})
	if w := wrapDo(e, http.MethodPost, "/v3/things", "reader", ""); w.Code != http.StatusForbidden || ran {
		t.Errorf("reader on a before route: code=%d handler ran=%v; want 403 before the handler", w.Code, ran)
	}
	if w := wrapDo(e, http.MethodPost, "/v3/things", "member,reader", ""); w.Code != http.StatusCreated || !ran {
		t.Errorf("member on a before route: code=%d handler ran=%v; want 201", w.Code, ran)
	}
}

func TestRoutesAfterLookup(t *testing.T) {
	var p *Router
	rec := &recordingEnforcer{}
	e, p := wrapEngine(t, rec, func(r *Router) {
		r.PUT("/things/:id", wrapMember, AfterLookup, func(c *gin.Context) {
			// the handler's lookup found the thing in its project, then:
			if !p.Authorize(c, Target{Projects: []string{c.Param("id")}}, nil) {
				return
			}
			c.Status(http.StatusOK)
		})
	})
	if w := wrapDo(e, http.MethodPut, "/v3/things/"+polProjA, "reader", ""); w.Code != http.StatusForbidden {
		t.Errorf("reader: code=%d; want 403 from the handler's Authorize", w.Code)
	}
	if w := wrapDo(e, http.MethodPut, "/v3/things/"+polProjA, "member,reader", ""); w.Code != http.StatusOK {
		t.Errorf("member on its own project: code=%d; want 200", w.Code)
	}
	if w := wrapDo(e, http.MethodPut, "/v3/things/"+polProjB, "member,reader", ""); w.Code != http.StatusForbidden {
		t.Errorf("member on another project: code=%d; want 403", w.Code)
	}
}

// TestRoutesAfterLookupNotEvaluated: a handler that answers success without evaluating its rule is a
// missing check: one error log line. A handler that refuses on its own (its lookup's 404) is not, nor
// one that marked the rule evaluated on a path where upstream checks none.
func TestRoutesAfterLookupNotEvaluated(t *testing.T) {
	rec := &recordingEnforcer{}
	e, _ := wrapEngine(t, rec, func(p *Router) {
		p.GET("/things/:id", wrapReader, AfterLookup, func(c *gin.Context) {
			switch c.Param("id") {
			case "missing":
				c.Status(http.StatusNotFound)
				return
			case "no-rule-applies":
				MarkEvaluated(c)
			}
			c.Status(http.StatusOK)
		})
	})
	buf := captureLog(t)
	wrapDo(e, http.MethodGet, "/v3/things/x", "reader", "")
	lines := logLines(buf)
	if len(lines) != 1 || lines[0]["level"] != "error" || !strings.Contains(buf.String(), wrapReader.Name) {
		t.Errorf("unevaluated after-lookup rule: log %q; want one error line naming %s", buf.String(), wrapReader.Name)
	}
	buf.Reset()
	wrapDo(e, http.MethodGet, "/v3/things/missing", "reader", "")
	if n := len(logLines(buf)); n != 0 {
		t.Errorf("a 404 from the handler's own lookup logged %d lines; want 0: %s", n, buf.String())
	}
	buf.Reset()
	wrapDo(e, http.MethodGet, "/v3/things/no-rule-applies", "reader", "")
	if n := len(logLines(buf)); n != 0 {
		t.Errorf("a success the handler marked evaluated (upstream checks no rule there) logged %d lines; want 0: %s", n, buf.String())
	}
}

// TestRoutesFiltered: a Filtered route is never refused; its handler consults the rule through
// Enforcer.Filter, and one that answers success without consulting it is logged, as after-lookup.
func TestRoutesFiltered(t *testing.T) {
	rec := &recordingEnforcer{}
	var p *Router
	e, p := wrapEngine(t, rec, func(r *Router) {
		r.GET("/things", wrapReader, Filtered, func(c *gin.Context) {
			if c.Query("consult") != "" {
				rule, _ := RouteRule(c)
				if !rec.enforcer().Filter(c, rule, CallerTarget(c)) {
					c.JSON(http.StatusOK, []string{})
					return
				}
			}
			c.JSON(http.StatusOK, []string{"thing"})
		})
	})
	buf := captureLog(t)
	if w := wrapDo(e, http.MethodGet, "/v3/things?consult=1", "heat_stack_owner", ""); w.Code != http.StatusOK || w.Body.String() != "[]" {
		t.Errorf("filtered list for a caller failing the rule: %d %s; want 200 []", w.Code, w.Body.String())
	}
	if n := len(logLines(buf)); n != 0 {
		t.Errorf("a consulted filtered rule logged %d lines; want 0: %s", n, buf.String())
	}
	wrapDo(e, http.MethodGet, "/v3/things", "reader", "")
	if lines := logLines(buf); len(lines) != 1 || lines[0]["level"] != "error" {
		t.Errorf("an unconsulted filtered rule: log %q; want one error line", buf.String())
	}
	if r := p.Record(); len(r) != 1 || r[0].When != Filtered || r[0].Rule.Name != wrapReader.Name {
		t.Errorf("Record() = %+v; want the filtered GET with its rule", r)
	}
}

func TestRoutesUnenforced(t *testing.T) {
	rec := &recordingEnforcer{}
	e, p := wrapEngine(t, rec, func(p *Router) {
		p.GET("", Rule{}, Unenforced, func(c *gin.Context) { c.Status(http.StatusOK) })
	})
	buf := captureLog(t)
	if w := wrapDo(e, http.MethodGet, "/v3", "", ""); w.Code != http.StatusOK {
		t.Errorf("unenforced route for a caller with no role: code=%d; want 200", w.Code)
	}
	if n := len(logLines(buf)); n != 0 {
		t.Errorf("unenforced route logged %d lines; want 0", n)
	}
	rec2 := p.Record()
	if len(rec2) != 1 || rec2[0].When != Unenforced || rec2[0].Path != "/v3" || rec2[0].Method != http.MethodGet {
		t.Errorf("Record() = %+v; want the one unenforced GET /v3", rec2)
	}
}

// TestRoutesActions: an action route puts the rule of the body's single key on the context and
// restores the body for the handler. Before the handler runs, the body is read as upstream's
// dispatcher reads it (nova and cinder wsgi.py action_peek, _process_stack): not JSON, or a JSON value
// whose length is not 1, is 400 "Malformed request body"; a length-1 array or string, a number, true,
// false or null has no keys — upstream's AttributeError or TypeError — and is 404; a key the route
// does not serve is 400 with the service's NoSuchAction text. No handler sees a body without its
// action's rule.
func TestRoutesActions(t *testing.T) {
	const notFound = "The resource could not be found."
	// An action body of exactly the size limit reaches the dispatcher whole; one byte more never gets
	// here (middleware.TestRequestSizeLimit).
	const limit = 114688
	fits := `{"os-a": "` + strings.Repeat("x", limit-len(`{"os-a": ""}`)) + `"}`
	for _, tc := range []struct {
		name        string
		body        string
		contentType bool   // the request carries Content-Type: application/json
		nilBody     bool   // the request has no body at all
		chunked     bool   // the request carries no Content-Length
		cinder      bool   // under an enforcer whose actions need a Content-Type (Block Storage)
		want        string // the rule the handler sees; "" when the guard answers
		code        int    // the guard's status
		refusal     string // the guard's message
	}{
		{name: "one key", body: `{"os-a": {"x": 1}}`, want: wrapMember.Name},
		{name: "null argument", body: `{"os-b": null}`, want: wrapAdmin.Name},
		{name: "no key", body: `{}`, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "two keys", body: `{"os-a": {}, "os-b": {}}`, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "not JSON", body: `not json`, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "trailing data", body: `{"os-a": {}} {}`, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "empty", body: ``, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "no body", nilBody: true, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "at the size limit", body: fits, want: wrapMember.Name},
		{name: "chunked", body: `{"os-a": {}}`, chunked: true, want: wrapMember.Name},
		{name: "one-element array", body: `["os-a"]`, code: http.StatusNotFound, refusal: notFound},
		{name: "empty array", body: `[]`, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "two-element array", body: `["os-a", "os-b"]`, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "one-character string", body: ` "é"`, code: http.StatusNotFound, refusal: notFound},
		{name: "longer string", body: `"os-a"`, code: http.StatusBadRequest, refusal: "Malformed request body"},
		{name: "number", body: `1e999`, code: http.StatusNotFound, refusal: notFound},
		{name: "true", body: `true`, code: http.StatusNotFound, refusal: notFound},
		{name: "null", body: `null`, code: http.StatusNotFound, refusal: notFound},
		{name: "unknown key", body: `{"os-z": {}}`, code: http.StatusBadRequest, refusal: "no such action: os-z"},
		// Block Storage reads no action from an empty body or one without a Content-Type: upstream's
		// None, which no route serves (cinder wsgi.py:724-731, 989-992).
		{name: "cinder: one key", body: `{"os-a": {}}`, contentType: true, cinder: true, want: wrapMember.Name},
		{name: "cinder: empty", body: ``, contentType: true, cinder: true, code: http.StatusBadRequest, refusal: "no such action: None"},
		{name: "cinder: no body", nilBody: true, cinder: true, code: http.StatusBadRequest, refusal: "no such action: None"},
		{name: "cinder: no Content-Type", body: `{"os-a": {}}`, cinder: true, code: http.StatusBadRequest, refusal: "no such action: None"},
		{name: "cinder: one-element array", body: `["os-a"]`, contentType: true, cinder: true, code: http.StatusNotFound, refusal: notFound},
		{name: "nova: no Content-Type", body: `{"os-a": {}}`, want: wrapMember.Name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingEnforcer{actionsNeedContentType: tc.cinder}
			var gotRule Rule
			var gotOK, ran bool
			var gotBody string
			e, _ := wrapEngine(t, rec, func(p *Router) {
				p.POSTActions("/things/:id/action", map[string]Rule{"os-a": wrapMember, "os-b": wrapAdmin}, func(c *gin.Context) {
					ran = true
					gotRule, gotOK = RouteRule(c)
					b, _ := io.ReadAll(c.Request.Body)
					gotBody = string(b)
					c.Status(http.StatusBadRequest) // whatever the handler answers; no success, no log
				})
			})
			req := httptest.NewRequest(http.MethodPost, "/v3/things/1/action", strings.NewReader(tc.body))
			req.Header.Set("X-Test-Roles", "member,reader")
			if tc.contentType {
				req.Header.Set("Content-Type", "application/json")
			}
			if tc.nilBody {
				req.Body = nil
			}
			if tc.chunked {
				req.ContentLength = -1
			}
			w := httptest.NewRecorder()
			e.ServeHTTP(w, req)
			if tc.refusal != "" {
				if ran || w.Code != tc.code || !strings.Contains(w.Body.String(), tc.refusal) {
					t.Errorf("handler ran %v, %d %s; want the guard's %d %q", ran, w.Code, w.Body, tc.code, tc.refusal)
				}
				return
			}
			if !gotOK || gotRule.Name != tc.want {
				t.Errorf("RouteRule = %q, %v; want %q", gotRule.Name, gotOK, tc.want)
			}
			if gotBody != tc.body {
				t.Errorf("the handler read %q; want the full body", gotBody)
			}
		})
	}
}

// TestRoutesActionsNeedNoSuchAction: registering an action route under an enforcer without the
// service's NoSuchAction text fails at registration, not on a request.
func TestRoutesActionsNeedNoSuchAction(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("POSTActions without NoSuchAction did not panic")
		}
	}()
	e := gin.New()
	Routes(e.Group("/v3"), Enforcer{NewDefaults: true}).POSTActions("/things/:id/action", map[string]Rule{"os-a": wrapMember})
}

// TestRouterAuthorizeFailsClosed: a handler asking Router.Authorize on a route that put no rule on
// the request is refused 500, never let through.
func TestRouterAuthorizeFailsClosed(t *testing.T) {
	rec := &recordingEnforcer{}
	var allowed bool
	e, p := wrapEngine(t, rec, func(*Router) {})
	e.GET("/v3/unwrapped", func(c *gin.Context) {
		allowed = p.Authorize(c, CallerTarget(c), nil)
		if allowed {
			c.Status(http.StatusOK)
		}
	})
	w := wrapDo(e, http.MethodGet, "/v3/unwrapped", "admin,member,reader", "")
	if allowed || w.Code != http.StatusInternalServerError {
		t.Errorf("Authorize without a route rule: allowed %v, %d; want refused 500", allowed, w.Code)
	}
}

// TestRouterAuthorizeOrder: Router.Authorize checks the rules upstream checks before the route's, the
// route's, then the attribute rules after it, in that order, and names the failed one by its index.
func TestRouterAuthorizeOrder(t *testing.T) {
	var p *Router
	rec := &recordingEnforcer{}
	e, p := wrapEngine(t, rec, func(r *Router) {
		r.PUT("/things/:id", wrapMember, AfterLookup, func(c *gin.Context) {
			if p.Authorize(c, CallerTarget(c), []Rule{wrapReader}, wrapAdmin) {
				c.Status(http.StatusOK)
			}
		})
	})
	w := wrapDo(e, http.MethodPut, "/v3/things/1", "member,reader", "")
	names := make([]string, len(rec.forbidden))
	for i, r := range rec.forbidden {
		names[i] = r.Name
	}
	want := []string{wrapReader.Name, wrapMember.Name, wrapAdmin.Name}
	if w.Code != http.StatusForbidden || !slices.Equal(names, want) || rec.failed != 2 {
		t.Errorf("member: %d, rules %v failed at %d; want 403, rules %v failed at 2 (the after rule)", w.Code, names, rec.failed, want)
	}
}

// TestRoutesRecord: Record lists every registered method and full path with its rule or action table
// and When.
func TestRoutesRecord(t *testing.T) {
	rec := &recordingEnforcer{}
	h := func(c *gin.Context) {}
	actions := map[string]Rule{"os-a": wrapMember}
	_, p := wrapEngine(t, rec, func(p *Router) {
		p.GET("/things", wrapReader, Before, h)
		p.POST("/things", wrapMember, Before, h)
		p.PUT("/things/:id", wrapMember, AfterLookup, h)
		p.PATCH("/things/:id", wrapMember, AfterLookup, h)
		p.DELETE("/things/:id", wrapAdmin, AfterLookup, h)
		p.POSTActions("/things/:id/action", actions, h)
	})
	want := []RouteEntry{
		{Method: "GET", Path: "/v3/things", Rule: wrapReader, When: Before},
		{Method: "POST", Path: "/v3/things", Rule: wrapMember, When: Before},
		{Method: "PUT", Path: "/v3/things/:id", Rule: wrapMember, When: AfterLookup},
		{Method: "PATCH", Path: "/v3/things/:id", Rule: wrapMember, When: AfterLookup},
		{Method: "DELETE", Path: "/v3/things/:id", Rule: wrapAdmin, When: AfterLookup},
		{Method: "POST", Path: "/v3/things/:id/action", Actions: actions, When: AfterLookup},
	}
	got := p.Record()
	if len(got) != len(want) {
		t.Fatalf("Record() has %d entries; want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Method != w.Method || g.Path != w.Path || g.Rule.Name != w.Rule.Name || g.When != w.When || len(g.Actions) != len(w.Actions) {
			t.Errorf("Record()[%d] = %+v; want %+v", i, g, w)
		}
	}
}
