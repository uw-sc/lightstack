package common

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// Upstream's policy, as data (SPEC-039 R3). Every rule of the five services' policies is a
// disjunction of checks — upstream's `… or …` — and each check is a role the caller must hold and what
// of the target it binds to — upstream's `role:X and <attribute>:%(target)s`. One evaluator reads them
// all; each service supplies its rules and its two refusal renderers (R5). The tokens carry the role
// chain (ImpliedRoles), so each persona is one role test.

// Persona is the role a check needs.
type Persona uint8

const (
	Any     Persona = iota // nothing: an authenticated caller
	Reader                 // the reader role
	Member                 // the member role
	Manager                // the manager role
	Admin                  // the admin role
	Service                // the service role
)

var personaNames = [...]string{"any", RoleReader, RoleMember, RoleManager, RoleAdmin, RoleService}

func (p Persona) holds(roles []string) bool {
	return p == Any || slices.Contains(roles, personaNames[p])
}

// Match is what of the target a check binds to: a bit set, so one check carries upstream's
// `role:X and A and B`. None binds to nothing.
type Match uint8

const (
	None        Match = 0
	Project     Match = 1 << (iota - 1) // the caller's project is one of Target.Projects
	User                                // the caller is Target.User
	Domain                              // the caller's project's domain is Target.Domain
	ManagedRole                         // Target.Role is manager, member or reader
	Shared                              // Target.Shared
)

var matchNames = []struct {
	bit  Match
	name string
}{{Project, "project"}, {User, "user"}, {Domain, "domain"}, {ManagedRole, "managed role"}, {Shared, "shared"}}

// Check passes when the caller holds Persona and every binding of On holds.
type Check struct {
	Persona Persona
	On      Match
}

func (ch Check) String() string {
	s := personaNames[ch.Persona]
	for _, m := range matchNames {
		if ch.On&m.bit != 0 {
			s += " on " + m.name
		}
	}
	return s
}

// AdminOr is upstream's "rule:admin_only or …": the administrator, then checks. The administrator
// passes a rule only where a check says so, because upstream writes it into almost every rule but not
// all (Identity's create_application_credential is the user alone).
func AdminOr(checks ...Check) []Check {
	return append([]Check{{Admin, None}}, checks...)
}

// Rule is one upstream rule.
type Rule struct {
	Name       string  // upstream's rule name; refusals name it
	Checks     []Check // upstream's default: passes when any check passes; empty: nobody
	Deprecated []Check // Block Storage: the deprecated default, OR'd in when NewDefaults is false
	Hide       bool    // refused: the service's not-found answer (upstream hides the resource)
	Show       *Rule   // refused: not-found unless the caller passes Show, else forbidden
	// Required are the checks the refusal log names when Checks were decided on another target and
	// hold for everyone or no one (Network's port attributes); nil: Checks.
	Required []Check
}

// Target is what a rule binds to, built by the handler from its lookup (data-model.md *Target*).
type Target struct {
	Projects []string // the projects the rule binds to; one of them matching suffices
	User     string   // the URL user, a credential's owner, a subject token's user
	Domain   string   // the domain in the path
	Role     string   // the target role's name
	Shared   bool     // the resource is shared or external; the namespace is public
	// ShowOn is the target a refused rule's Show is decided on when the resource's read rule binds more
	// than the write's (Network's update_port binds the port's project, get_port also its network's);
	// nil: this target.
	ShowOn *Target
}

// showTarget is the target a refused rule's Show is decided on.
func (t Target) showTarget() Target {
	if t.ShowOn != nil {
		return *t.ShowOn
	}
	return t
}

// Enforcer evaluates rules for one service.
type Enforcer struct {
	// NewDefaults is upstream's enforce_new_defaults: true evaluates a rule's Checks, false its Checks
	// or its Deprecated. Block Storage reads its entry's flag; every other service sets true.
	NewDefaults bool
	// Forbidden writes the service's 403 for rules[failed], from upstream's text.
	Forbidden func(c *gin.Context, rules []Rule, failed int)
	// NotFound writes the service's 404 for a resource the refused rule hides.
	NotFound func(c *gin.Context, r Rule)
	// NoSuchAction is the service's text for an …/action body naming an action its route does not
	// serve (upstream's dispatcher). A router registering an action route needs it.
	NoSuchAction func(key string) string
	// ActionsNeedContentType is Block Storage's dispatcher, which reads an action only from a non-empty
	// body sent with a Content-Type: any other body names upstream's None, which no route serves, so it
	// answers NoSuchAction("None") (cinder wsgi.py:724-731, 989-992). Compute reads every body.
	ActionsNeedContentType bool
}

// caller is who a request comes from, as the auth middleware put it on the context.
type caller struct {
	roles                 []string
	user, project, domain string
}

func callerOf(c *gin.Context) caller {
	return caller{
		roles:   c.GetStringSlice("roles"),
		user:    c.GetString("user_id"),
		project: callerProject(c),
		domain:  c.GetString(CallerDomainKey),
	}
}

// callerProject is the caller's own project: CallerProjectKey, which no handler rebinds. The auth
// middleware always sets it beside "project_id", empty for an unscoped caller, which is bound to no
// project; only a context without it (an in-process test caller) falls back to "project_id", as the
// access log does.
func callerProject(c *gin.Context) string {
	if v, ok := c.Get(CallerProjectKey); ok {
		p, _ := v.(string)
		return p
	}
	return c.GetString("project_id")
}

func (k caller) passes(ch Check, t Target) bool {
	return ch.Persona.holds(k.roles) &&
		(ch.On&Project == 0 || slices.ContainsFunc(t.Projects, func(p string) bool { return boundTo(k.project, p) })) &&
		(ch.On&User == 0 || boundTo(k.user, t.User)) &&
		(ch.On&Domain == 0 || boundTo(k.domain, t.Domain)) &&
		(ch.On&ManagedRole == 0 || slices.Contains([]string{RoleManager, RoleMember, RoleReader}, t.Role)) &&
		(ch.On&Shared == 0 || t.Shared)
}

// boundTo reports whether the caller's own id — its project, user or domain — is the target's: a
// caller without one is bound to nothing.
func boundTo(own, target string) bool {
	return own != "" && SameProjectID(target, own)
}

func (k caller) passesAny(checks []Check, t Target) bool {
	return slices.ContainsFunc(checks, func(ch Check) bool { return k.passes(ch, t) })
}

// Allowed reports whether the caller passes r on t. It answers nothing: lists filter with it and
// response attributes are shaped by it.
func (e Enforcer) Allowed(c *gin.Context, r Rule, t Target) bool {
	k := callerOf(c)
	return k.passesAny(r.Checks, t) || !e.NewDefaults && k.passesAny(r.Deprecated, t)
}

// Authorize evaluates rules in order on t, as upstream's controllers call them (a base rule, then its
// attribute rules). At the first that fails it logs the refusal, aborts the request and answers: the
// service's not-found when the rule hides the resource or the caller fails its Show rule (decided on
// t.ShowOn when set), else the service's forbidden. It reports whether every rule passed; on success
// nothing is written.
func (e Enforcer) Authorize(c *gin.Context, t Target, rules ...Rule) bool {
	MarkEvaluated(c)
	for i, r := range rules {
		if !e.Allowed(c, r, t) {
			e.refuse(c, t, rules, i)
			return false
		}
	}
	return true
}

// refuse logs the refusal of rules[i] on t, aborts the request and answers it: not found when the rule
// hides the resource or the caller fails its Show rule, else forbidden.
func (e Enforcer) refuse(c *gin.Context, t Target, rules []Rule, i int) {
	r, k := rules[i], callerOf(c)
	log.Warn().Str("caller_user", k.user).Str("caller_project", k.project).
		Str("rule", r.Name).Str("required", e.required(r)).Msg("refused by policy")
	c.Abort()
	hidden := r.Hide || r.Show != nil && !e.Allowed(c, *r.Show, t.showTarget())
	switch {
	case hidden && e.NotFound != nil:
		e.NotFound(c, r)
	case hidden:
		c.Status(http.StatusNotFound)
	case e.Forbidden != nil:
		e.Forbidden(c, rules, i)
	default:
		c.Status(http.StatusForbidden)
	}
}

// Filter reports whether the caller passes r on t, as Allowed, for a handler that filters what it
// answers by its route's rule rather than refusing (a Filtered route): consulting it is the route's
// check.
func (e Enforcer) Filter(c *gin.Context, r Rule, t Target) bool {
	MarkEvaluated(c)
	return e.Allowed(c, r, t)
}

// required describes the checks r needs under this enforcer, for the refusal log.
func (e Enforcer) required(r Rule) string {
	checks := r.Checks
	if r.Required != nil {
		checks = r.Required
	}
	if !e.NewDefaults {
		checks = append(slices.Clone(checks), r.Deprecated...)
	}
	if len(checks) == 0 {
		return "nobody"
	}
	parts := make([]string, len(checks))
	for i, ch := range checks {
		parts[i] = ch.String()
	}
	return strings.Join(parts, " or ")
}

// PolicyDoesntAllow is Block Storage's and Compute's refusal text (cinder/exception.py:165,
// nova/exception.py:209).
func PolicyDoesntAllow(rule string) string {
	return "Policy doesn't allow " + rule + " to be performed."
}

// --- the route wrapper (R4) ---

// When is where a route's rule is checked.
type When uint8

const (
	// Before: the wrapper checks the rule before the handler, on the caller's project.
	Before When = iota
	// AfterLookup: the handler checks the rule (Router.Authorize) itself — right after its visibility
	// lookup, so an invisible resource answers 404 before any 403, or after the body or query checks
	// upstream runs before its policy — as upstream.
	AfterLookup
	// Unenforced: recorded, never checked (version documents, token issue).
	Unenforced
	// Filtered: never refused; the handler filters what it answers by the rule (Enforcer.Filter), as
	// Network's lists. A handler that answers without consulting it is logged, as after-lookup.
	Filtered
)

func (w When) String() string {
	return [...]string{"before", "after-lookup", "unenforced", "filtered"}[w]
}

// RouteEntry is one registered route and its rule, or its action table for an …/action route.
type RouteEntry struct {
	Method, Path string
	Rule         Rule
	Actions      map[string]Rule
	When         When
}

// Router registers a service's routes with their rules and records them, so a test can compare the
// record with what the engine serves (R11).
type Router struct {
	routes   gin.IRouter
	base     string
	enforcer Enforcer
	record   *[]RouteEntry
	target   func(c *gin.Context) Target // what a Before rule binds to; nil: the caller's project
}

// Routes wraps r for e. Every route a service serves is registered through it.
func Routes(r gin.IRouter, e Enforcer) *Router {
	return &Router{routes: r, base: basePath(r), enforcer: e, record: &[]RouteEntry{}}
}

// Group is a sub-router sharing the record.
func (p *Router) Group(relativePath string, handlers ...gin.HandlerFunc) *Router {
	g := p.routes.Group(relativePath, handlers...)
	return &Router{routes: g, base: basePath(g), enforcer: p.enforcer, record: p.record, target: p.target}
}

// On is the router whose Before rules bind to target instead of the caller's project — a quota
// route's named project. It shares the record.
func (p *Router) On(target func(c *gin.Context) Target) *Router {
	q := *p
	q.target = target
	return &q
}

// beforeTarget is what a Before rule binds to.
func (p *Router) beforeTarget(c *gin.Context) Target {
	if p.target != nil {
		return p.target(c)
	}
	return CallerTarget(c)
}

func basePath(r gin.IRouter) string {
	if b, ok := r.(interface{ BasePath() string }); ok {
		return b.BasePath()
	}
	return "/"
}

// GET registers a GET route checked by rule at when.
func (p *Router) GET(relativePath string, rule Rule, when When, handlers ...gin.HandlerFunc) {
	p.handle(http.MethodGet, relativePath, rule, when, handlers)
}

// POST registers a POST route checked by rule at when.
func (p *Router) POST(relativePath string, rule Rule, when When, handlers ...gin.HandlerFunc) {
	p.handle(http.MethodPost, relativePath, rule, when, handlers)
}

// PUT registers a PUT route checked by rule at when.
func (p *Router) PUT(relativePath string, rule Rule, when When, handlers ...gin.HandlerFunc) {
	p.handle(http.MethodPut, relativePath, rule, when, handlers)
}

// PATCH registers a PATCH route checked by rule at when.
func (p *Router) PATCH(relativePath string, rule Rule, when When, handlers ...gin.HandlerFunc) {
	p.handle(http.MethodPatch, relativePath, rule, when, handlers)
}

// DELETE registers a DELETE route checked by rule at when.
func (p *Router) DELETE(relativePath string, rule Rule, when When, handlers ...gin.HandlerFunc) {
	p.handle(http.MethodDelete, relativePath, rule, when, handlers)
}

func (p *Router) handle(method, relativePath string, rule Rule, when When, handlers []gin.HandlerFunc) {
	*p.record = append(*p.record, RouteEntry{Method: method, Path: joinPath(p.base, relativePath), Rule: rule, When: when})
	switch when {
	case Before:
		handlers = append([]gin.HandlerFunc{p.checkBefore(rule)}, handlers...)
	case AfterLookup, Filtered:
		handlers = append([]gin.HandlerFunc{func(c *gin.Context) { runChecked(c, rule) }}, handlers...)
	}
	p.routes.Handle(method, relativePath, handlers...)
}

// checkBefore is a Before route's guard: rule checked on what the router binds it to, and put on the
// request once it passes.
func (p *Router) checkBefore(rule Rule) gin.HandlerFunc {
	return func(c *gin.Context) {
		if p.enforcer.Authorize(c, p.beforeTarget(c), rule) {
			setRouteRule(c, rule)
		}
	}
}

// runChecked runs the handlers of a route whose handler checks rule itself (AfterLookup, Filtered):
// rule on the request for Router.Authorize or Enforcer.Filter, and a success answered without
// consulting it logged.
func runChecked(c *gin.Context, rule Rule) {
	setRouteRule(c, rule)
	c.Next()
	reportUnevaluated(c, rule)
}

// POSTActions registers an …/action route: the body's single top-level key names the action, whose
// rule the handler checks after its lookup (Router.Authorize). The body is read first, before any
// lookup or policy, as upstream's dispatcher reads it (actionKey); a key the route does not serve is
// 400 with the service's NoSuchAction text. No handler sees a body without its action's rule.
func (p *Router) POSTActions(relativePath string, actions map[string]Rule, handlers ...gin.HandlerFunc) {
	if p.enforcer.NoSuchAction == nil {
		panic("common: action route " + relativePath + " registered without the service's NoSuchAction text")
	}
	*p.record = append(*p.record, RouteEntry{Method: http.MethodPost, Path: joinPath(p.base, relativePath), Actions: actions, When: AfterLookup})
	guard := func(c *gin.Context) {
		rule, refusal := p.actionRule(c, actions)
		if refusal != nil {
			c.Abort()
			SendError(c, refusal)
			return
		}
		runChecked(c, rule)
	}
	p.routes.Handle(http.MethodPost, relativePath, append([]gin.HandlerFunc{guard}, handlers...)...)
}

// actionRule is the rule of the action the request's body names, or the dispatcher's refusal: the
// body's (actionKey), or the service's NoSuchAction for a key the route does not serve.
func (p *Router) actionRule(c *gin.Context, actions map[string]Rule) (Rule, *OpenStackError) {
	key, refusal := p.actionKey(c)
	if refusal != nil {
		return Rule{}, refusal
	}
	rule, served := actions[key]
	if !served {
		return Rule{}, NewBadRequestError(p.enforcer.NoSuchAction(key))
	}
	return rule, nil
}

// noAction is the key an action body names when the service's dispatcher reads none from it: Python's
// None, as upstream's KeyError prints it.
const noAction = "None"

// actionKey returns the action the request's body names, or the dispatcher's refusal. The body is
// restored whole for the handler.
func (p *Router) actionKey(c *gin.Context) (string, *OpenStackError) {
	peeked, refusal := peekBody(c)
	if refusal != nil {
		return "", refusal
	}
	if p.enforcer.ActionsNeedContentType && (len(peeked) == 0 || c.GetHeader("Content-Type") == "") {
		return noAction, nil
	}
	return peekAction(peeked)
}

// peekBody reads the request's body and restores it for the handler. Its size is bounded before
// it gets here: the Compute and Block Storage engines run oslo's sizelimit ahead of the routes
// (middleware.ContentLengthLimitMiddleware, RequestBodyLimitMiddleware), as upstream's pipelines do.
func peekBody(c *gin.Context) ([]byte, *OpenStackError) {
	if c.Request.Body == nil {
		return nil, nil
	}
	peeked, err := io.ReadAll(c.Request.Body)
	c.Request.Body = io.NopCloser(bytes.NewReader(peeked))
	if err != nil {
		return nil, malformedBody()
	}
	return peeked, nil
}

// malformedBody is the dispatcher's refusal of a body it cannot read an action from.
func malformedBody() *OpenStackError {
	return NewBadRequestError("Malformed request body")
}

// peekAction is upstream's action_peek and the dispatcher's answers around it (nova wsgi.py:347-366,
// 535-544; cinder wsgi.py:565-581, 860-868): the decoded body's length must be 1 and its one key is
// the action. A body that is not JSON, or whose length is not 1, is 400 "Malformed request body"; a
// length-1 array or string has no keys() and a number, boolean or null no len() — AttributeError and
// TypeError, both answered 404.
func peekAction(body []byte) (string, *OpenStackError) {
	decoded, ok := decodeJSON(body)
	if !ok {
		return "", malformedBody()
	}
	if m, isObject := decoded.(map[string]any); isObject && len(m) == 1 {
		return SoleKey(m), nil
	}
	if keyless(decoded) {
		return "", NewItemNotFoundError("The resource could not be found.")
	}
	return "", malformedBody()
}

// decodeJSON decodes body, one JSON value and nothing after it, a number as written.
func decodeJSON(body []byte) (any, bool) {
	if !json.Valid(body) {
		return nil, false
	}
	var decoded any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber() // a number beyond float64 is still a number
	if d.Decode(&decoded) != nil {
		return nil, false
	}
	return decoded, true
}

// keyless reports whether upstream's dispatcher fails on v's keys rather than its length: a length-1
// array or string, and a number, true, false or null, which have no length at all.
func keyless(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		return false
	case []any:
		return len(v) == 1
	case string:
		return utf8.RuneCountInString(v) == 1
	}
	return true
}

// SoleKey is the one key of an action body, or "" for a body naming none or several: an action
// route names one action, and only its key has a rule.
func SoleKey[V any](body map[string]V) string {
	if len(body) != 1 {
		return ""
	}
	for k := range body {
		return k
	}
	return ""
}

// MarkEvaluated records the route's rule as decided, for a handler on a path where upstream checks no
// rule (an empty image PATCH): without it, its success is logged as a missing check. Authorize and
// Filter record it themselves.
func MarkEvaluated(c *gin.Context) { c.Set(policyEvaluatedKey, true) }

// reportUnevaluated logs an error when a handler answered success without checking its route's rule:
// a missing check. A handler that refused on its own (its lookup's 404, a 400) checked nothing to
// refuse.
func reportUnevaluated(c *gin.Context, rule Rule) {
	if c.GetBool(policyEvaluatedKey) || c.Writer.Status() >= http.StatusBadRequest {
		return
	}
	log.Error().
		Str("rule", rule.Name).
		Str("method", c.Request.Method).
		Str("path", c.FullPath()).
		Msg("route rule not evaluated")
}

// setRouteRule puts the rule of the route (or of the body's action) on the context for its handler.
// Every wrapped route does, the before-checked ones after their check passed.
func setRouteRule(c *gin.Context, r Rule) { c.Set(routeRuleKey, r) }

// RouteRule returns the rule the route (or the body's action) put on the context for its handler.
func RouteRule(c *gin.Context) (Rule, bool) {
	v, ok := c.Get(routeRuleKey)
	if !ok {
		return Rule{}, false
	}
	r, ok := v.(Rule)
	return r, ok
}

// Authorize checks, on t, the rules upstream checks before the route's own — a lookup's rule, such as
// Block Storage's volume:get — then the route's rule, then the rules after it — the attribute rules
// the request sets (Network) — right after the handler's visibility lookup. It fails closed: a handler
// asking on a request whose route put no rule on it is a wiring defect, answered 500, never let
// through.
func (p *Router) Authorize(c *gin.Context, t Target, before []Rule, after ...Rule) bool {
	rule, ok := RouteRule(c)
	if !ok {
		log.Error().Str("method", c.Request.Method).Str("path", c.FullPath()).
			Msg("authorization asked on a route without a rule")
		c.Abort()
		SendError(c, NewInternalServerError("authorization is not configured for this route"))
		return false
	}
	return p.enforcer.Authorize(c, t, slices.Concat(before, []Rule{rule}, after)...)
}

// PathProjectTarget is the project a route's `:id` names as a target — the quota and usage routes'
// project — or the caller's own for the bare and `default` forms (`default` is Lightstack's alias
// for the caller's project).
func PathProjectTarget(c *gin.Context) Target {
	switch id := c.Param("id"); id {
	case "", "default":
		return CallerTarget(c)
	default:
		return Target{Projects: []string{id}}
	}
}

// CallerTarget is the caller's own project as a target: what a lookup filtered to the caller's
// project, or open to an administrator, leaves as the resource's project for every caller a
// project-bound check can pass.
func CallerTarget(c *gin.Context) Target {
	return Target{Projects: []string{callerProject(c)}}
}

// Enforcer is the router's enforcer, for handlers that check rules beyond their route's (attribute
// rules, response attributes).
func (p *Router) Enforcer() Enforcer { return p.enforcer }

// Record returns every route registered through the router and its groups.
func (p *Router) Record() []RouteEntry { return slices.Clone(*p.record) }

// joinPath joins a group's base path and a route's relative path as gin does.
func joinPath(base, relative string) string {
	if relative == "" {
		return base
	}
	joined := path.Join(base, relative)
	if strings.HasSuffix(relative, "/") && !strings.HasSuffix(joined, "/") {
		return joined + "/"
	}
	return joined
}

const (
	routeRuleKey       = "policy_route_rule"
	policyEvaluatedKey = "policy_evaluated"
)
