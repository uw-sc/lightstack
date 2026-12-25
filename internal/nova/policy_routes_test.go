package nova

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/cobaltcore-dev/lightstack/internal/console"
	"github.com/cobaltcore-dev/lightstack/internal/database/dbtest"
	"github.com/cobaltcore-dev/lightstack/internal/middleware"
	"github.com/gin-gonic/gin"
)

// SPEC-039 US3, FR-005, FR-019a: every Compute route and action key, as every caller, under both
// releases, against contracts/compute-policy.md. The tables below are that contract written out;
// nothing here reads the rules under test. The contract's personas are identical under `actual` and
// `previous`, so one table serves both entries.

// novaRules is every rule the contract's route and action tables check, with its persona's role
// (contract *Personas*: any, reader, member, manager, admin, self, service). What the persona binds to
// (own, inst, path, grp, the caller's user) is the contract's T; every fixture of the persona test is
// in the callers' project and of the caller, so the binding holds there, and the tests of another
// project's resources below name it where it matters.
var novaRules = map[string]string{
	"os_compute_api:servers:index":                    "reader", // own
	"os_compute_api:servers:detail":                   "reader", // own
	"os_compute_api:servers:create":                   "member", // own
	"os_compute_api:servers:show":                     "reader", // inst
	"os_compute_api:servers:update":                   "member", // inst
	"os_compute_api:servers:delete":                   "member", // inst
	"os_compute_api:os-server-diagnostics":            "admin",
	"os_compute_api:os-instance-actions:list":         "reader", // inst
	"os_compute_api:os-instance-actions:show":         "reader", // inst
	"os_compute_api:server-metadata:index":            "reader", // inst
	"os_compute_api:server-metadata:create":           "member", // inst
	"os_compute_api:server-metadata:update_all":       "member", // inst
	"os_compute_api:os-server-tags:index":             "reader", // inst
	"os_compute_api:os-server-tags:update_all":        "member", // inst
	"os_compute_api:os-server-tags:delete_all":        "member", // inst
	"os_compute_api:os-server-tags:update":            "member", // inst
	"os_compute_api:os-server-tags:delete":            "member", // inst
	"os_compute_api:os-flavor-manage:create":          "admin",
	"os_compute_api:os-flavor-manage:delete":          "admin",
	"os_compute_api:os-flavor-extra-specs:index":      "reader", // own
	"os_compute_api:os-flavor-extra-specs:create":     "admin",
	"os_compute_api:os-flavor-extra-specs:show":       "reader", // own
	"os_compute_api:os-flavor-extra-specs:update":     "admin",
	"os_compute_api:os-flavor-extra-specs:delete":     "admin",
	"os_compute_api:os-flavor-access":                 "admin",
	"os_compute_api:os-keypairs:index":                "self",
	"os_compute_api:os-keypairs:create":               "self",
	"os_compute_api:os-keypairs:show":                 "self",
	"os_compute_api:os-keypairs:delete":               "self",
	"os_compute_api:os-hypervisors:list":              "admin",
	"os_compute_api:os-hypervisors:list-detail":       "admin",
	"os_compute_api:os-hypervisors:statistics":        "admin",
	"os_compute_api:os-availability-zone:list":        "any",
	"os_compute_api:os-availability-zone:detail":      "admin",
	"os_compute_api:limits":                           "any",
	"os_compute_api:os-services:list":                 "admin",
	"os_compute_api:os-simple-tenant-usage:list":      "admin",
	"os_compute_api:os-simple-tenant-usage:show":      "reader", // path
	"os_compute_api:os-server-groups:index":           "reader", // own
	"os_compute_api:os-server-groups:create":          "member", // own
	"os_compute_api:os-server-groups:show":            "reader", // grp
	"os_compute_api:os-server-groups:delete":          "member", // grp
	"os_compute_api:os-migrations:index":              "manager",
	"os_compute_api:os-migrations:index:all_projects": "admin",
	"os_compute_api:servers:migrations:index":         "manager", // inst
	"os_compute_api:servers:migrations:show":          "admin",
	"os_compute_api:servers:migrations:delete":        "manager", // inst
	"os_compute_api:os-volumes-attachments:index":     "reader",  // inst
	"os_compute_api:os-volumes-attachments:show":      "reader",  // inst
	"os_compute_api:os-volumes-attachments:create":    "member",  // inst
	"os_compute_api:os-volumes-attachments:delete":    "member",  // inst
	"os_compute_api:os-attach-interfaces:list":        "reader",  // inst
	"os_compute_api:os-attach-interfaces:create":      "member",  // inst
	"os_compute_api:os-attach-interfaces:delete":      "member",  // inst
	"os_compute_api:os-quota-sets:show":               "reader",  // path
	"os_compute_api:os-quota-sets:update":             "admin",
	"os_compute_api:os-quota-sets:delete":             "admin",
	"os_compute_api:os-quota-sets:defaults":           "any",
	"os_compute_api:os-quota-sets:detail":             "reader", // path
	"os_compute_api:os-remote-consoles":               "member", // inst on the route; own on the actions
	"os_compute_api:os-console-auth-tokens":           "admin",
	"os_compute_api:os-aggregates:index":              "admin",
	"os_compute_api:os-aggregates:create":             "admin",
	"os_compute_api:os-aggregates:show":               "admin",
	"os_compute_api:os-aggregates:update":             "admin",
	"os_compute_api:os-aggregates:delete":             "admin",

	// Server actions.
	"os_compute_api:os-console-output":                     "member", // inst
	"os_compute_api:os-suspend-server:suspend":             "member",
	"os_compute_api:os-suspend-server:resume":              "member",
	"os_compute_api:os-shelve:shelve":                      "member",
	"os_compute_api:os-shelve:shelve_offload":              "admin",
	"os_compute_api:os-shelve:unshelve":                    "member",
	"os_compute_api:servers:confirm_resize":                "member",
	"os_compute_api:servers:revert_resize":                 "member",
	"os_compute_api:os-evacuate":                           "admin",
	"os_compute_api:os-migrate-server:migrate":             "manager",
	"os_compute_api:os-deferred-delete:restore":            "member",
	"os_compute_api:servers:resize":                        "member",
	"os_compute_api:servers:create_image":                  "member",
	"os_compute_api:servers:rebuild":                       "member",
	"os_compute_api:os-rescue":                             "member",
	"os_compute_api:os-pause-server:pause":                 "member",
	"os_compute_api:os-pause-server:unpause":               "member",
	"os_compute_api:os-lock-server:lock":                   "member",
	"os_compute_api:os-lock-server:unlock":                 "member",
	"os_compute_api:os-deferred-delete:force":              "member",
	"os_compute_api:os-migrate-server:migrate_live":        "manager",
	"os_compute_api:os-security-groups:add":                "member",
	"os_compute_api:os-security-groups:remove":             "member",
	"os_compute_api:os-admin-password":                     "member",
	"os_compute_api:os-create-backup":                      "member",
	"os_compute_api:os-admin-actions:reset_state":          "admin",
	"os_compute_api:servers:reboot":                        "member",
	"os_compute_api:servers:stop":                          "member",
	"os_compute_api:servers:start":                         "member",
	"os_compute_api:os-flavor-access:add_tenant_access":    "admin",
	"os_compute_api:os-flavor-access:remove_tenant_access": "admin",
	"os_compute_api:os-aggregates:add_host":                "admin",
	"os_compute_api:os-aggregates:remove_host":             "admin",
	"os_compute_api:os-aggregates:set_metadata":            "admin",
	"os_compute_api:servers:migrations:force_complete":     "manager", // inst
}

// novaRow is one row of the contract's tables: when its rule is checked and the rules a request of the
// persona test meets, in order. A row with no rules is never refused. unscoped marks the contract's
// `after-lookup (unscoped)`: another project's resource answers 403, not 404.
type novaRow struct {
	when     common.When
	rules    []string
	unscoped bool
}

var (
	before      = common.Before
	afterLookup = common.AfterLookup
	unenforced  = common.Unenforced
)

// novaRoutes is the contract's route tables (77 rows), by method and path as registered. Sub-rules a
// request of the persona test does not trigger (`all_tenants`, `?tenant_id`, `fatal=False` rules) are
// not in the chains; os-migrations' `index:all_projects` is, because a request without `project_id`
// meets it.
var novaRoutes = map[string]novaRow{
	"GET /":     {when: unenforced},
	"GET /v2.1": {when: unenforced},

	"GET /v2.1/servers":                                     {when: before, rules: []string{"os_compute_api:servers:index"}},
	"GET /v2.1/servers/detail":                              {when: before, rules: []string{"os_compute_api:servers:detail"}},
	"POST /v2.1/servers":                                    {when: before, rules: []string{"os_compute_api:servers:create"}},
	"GET /v2.1/servers/:id":                                 {when: afterLookup, rules: []string{"os_compute_api:servers:show"}},
	"PATCH /v2.1/servers/:id":                               {when: afterLookup, rules: []string{"os_compute_api:servers:update"}},
	"PUT /v2.1/servers/:id":                                 {when: afterLookup, rules: []string{"os_compute_api:servers:update"}},
	"DELETE /v2.1/servers/:id":                              {when: afterLookup, rules: []string{"os_compute_api:servers:delete"}},
	"POST /v2.1/servers/:id/action":                         {when: afterLookup}, // per action key
	"GET /v2.1/servers/:id/diagnostics":                     {when: afterLookup, rules: []string{"os_compute_api:os-server-diagnostics"}},
	"GET /v2.1/servers/:id/os-instance-actions":             {when: afterLookup, rules: []string{"os_compute_api:os-instance-actions:list"}},
	"GET /v2.1/servers/:id/os-instance-actions/:request_id": {when: afterLookup, rules: []string{"os_compute_api:os-instance-actions:show"}},

	"GET /v2.1/servers/:id/metadata":     {when: afterLookup, rules: []string{"os_compute_api:server-metadata:index"}},
	"POST /v2.1/servers/:id/metadata":    {when: afterLookup, rules: []string{"os_compute_api:server-metadata:create"}},
	"PUT /v2.1/servers/:id/metadata":     {when: afterLookup, rules: []string{"os_compute_api:server-metadata:update_all"}},
	"GET /v2.1/servers/:id/tags":         {when: afterLookup, rules: []string{"os_compute_api:os-server-tags:index"}, unscoped: true},
	"PUT /v2.1/servers/:id/tags":         {when: afterLookup, rules: []string{"os_compute_api:os-server-tags:update_all"}, unscoped: true},
	"DELETE /v2.1/servers/:id/tags":      {when: afterLookup, rules: []string{"os_compute_api:os-server-tags:delete_all"}, unscoped: true},
	"PUT /v2.1/servers/:id/tags/:tag":    {when: afterLookup, rules: []string{"os_compute_api:os-server-tags:update"}, unscoped: true},
	"DELETE /v2.1/servers/:id/tags/:tag": {when: afterLookup, rules: []string{"os_compute_api:os-server-tags:delete"}, unscoped: true},

	"GET /v2.1/flavors":                            {when: unenforced},
	"GET /v2.1/flavors/detail":                     {when: unenforced},
	"POST /v2.1/flavors":                           {when: before, rules: []string{"os_compute_api:os-flavor-manage:create"}},
	"GET /v2.1/flavors/:id":                        {when: unenforced},
	"DELETE /v2.1/flavors/:id":                     {when: before, rules: []string{"os_compute_api:os-flavor-manage:delete"}},
	"GET /v2.1/flavors/:id/os-extra_specs":         {when: before, rules: []string{"os_compute_api:os-flavor-extra-specs:index"}},
	"POST /v2.1/flavors/:id/os-extra_specs":        {when: before, rules: []string{"os_compute_api:os-flavor-extra-specs:create"}},
	"GET /v2.1/flavors/:id/os-extra_specs/:key":    {when: before, rules: []string{"os_compute_api:os-flavor-extra-specs:show"}},
	"PUT /v2.1/flavors/:id/os-extra_specs/:key":    {when: before, rules: []string{"os_compute_api:os-flavor-extra-specs:update"}},
	"DELETE /v2.1/flavors/:id/os-extra_specs/:key": {when: before, rules: []string{"os_compute_api:os-flavor-extra-specs:delete"}},
	"POST /v2.1/flavors/:id/action":                {when: before}, // per action key
	"GET /v2.1/flavors/:id/os-flavor-access":       {when: before, rules: []string{"os_compute_api:os-flavor-access"}},

	"GET /v2.1/images":             {when: unenforced},
	"GET /v2.1/images/detail":      {when: unenforced},
	"GET /v2.1/os-keypairs":        {when: before, rules: []string{"os_compute_api:os-keypairs:index"}},
	"POST /v2.1/os-keypairs":       {when: before, rules: []string{"os_compute_api:os-keypairs:create"}},
	"GET /v2.1/os-keypairs/:id":    {when: before, rules: []string{"os_compute_api:os-keypairs:show"}},
	"DELETE /v2.1/os-keypairs/:id": {when: before, rules: []string{"os_compute_api:os-keypairs:delete"}},

	"GET /v2.1/os-hypervisors":              {when: before, rules: []string{"os_compute_api:os-hypervisors:list"}},
	"GET /v2.1/os-hypervisors/detail":       {when: before, rules: []string{"os_compute_api:os-hypervisors:list-detail"}},
	"GET /v2.1/os-hypervisors/statistics":   {when: before, rules: []string{"os_compute_api:os-hypervisors:statistics"}},
	"GET /v2.1/os-availability-zone":        {when: before, rules: []string{"os_compute_api:os-availability-zone:list"}},
	"GET /v2.1/os-availability-zone/detail": {when: before, rules: []string{"os_compute_api:os-availability-zone:detail"}},
	"GET /v2.1/limits":                      {when: before, rules: []string{"os_compute_api:limits"}},
	"GET /v2.1/os-services":                 {when: before, rules: []string{"os_compute_api:os-services:list"}},
	"GET /v2.1/os-simple-tenant-usage":      {when: before, rules: []string{"os_compute_api:os-simple-tenant-usage:list"}},
	"GET /v2.1/os-simple-tenant-usage/:id":  {when: before, rules: []string{"os_compute_api:os-simple-tenant-usage:show"}},

	"GET /v2.1/os-server-groups":        {when: before, rules: []string{"os_compute_api:os-server-groups:index"}},
	"POST /v2.1/os-server-groups":       {when: before, rules: []string{"os_compute_api:os-server-groups:create"}},
	"GET /v2.1/os-server-groups/:id":    {when: afterLookup, rules: []string{"os_compute_api:os-server-groups:show"}},
	"DELETE /v2.1/os-server-groups/:id": {when: afterLookup, rules: []string{"os_compute_api:os-server-groups:delete"}},

	"GET /v2.1/os-migrations":                                {when: before, rules: []string{"os_compute_api:os-migrations:index", "os_compute_api:os-migrations:index:all_projects"}},
	"GET /v2.1/servers/:id/migrations":                       {when: afterLookup, rules: []string{"os_compute_api:servers:migrations:index"}},
	"GET /v2.1/servers/:id/migrations/:migration_id":         {when: afterLookup, rules: []string{"os_compute_api:servers:migrations:show"}},
	"DELETE /v2.1/servers/:id/migrations/:migration_id":      {when: afterLookup, rules: []string{"os_compute_api:servers:migrations:delete"}},
	"POST /v2.1/servers/:id/migrations/:migration_id/action": {when: afterLookup}, // per action key

	"GET /v2.1/servers/:id/os-volume_attachments":               {when: afterLookup, rules: []string{"os_compute_api:os-volumes-attachments:index"}},
	"GET /v2.1/servers/:id/os-volume_attachments/:volume_id":    {when: afterLookup, rules: []string{"os_compute_api:os-volumes-attachments:show"}},
	"POST /v2.1/servers/:id/os-volume_attachments":              {when: afterLookup, rules: []string{"os_compute_api:os-volumes-attachments:create"}},
	"DELETE /v2.1/servers/:id/os-volume_attachments/:volume_id": {when: afterLookup, rules: []string{"os_compute_api:os-volumes-attachments:delete"}},
	"GET /v2.1/servers/:id/os-interface":                        {when: afterLookup, rules: []string{"os_compute_api:os-attach-interfaces:list"}},
	"POST /v2.1/servers/:id/os-interface":                       {when: afterLookup, rules: []string{"os_compute_api:os-attach-interfaces:create"}},
	"DELETE /v2.1/servers/:id/os-interface/:port_id":            {when: afterLookup, rules: []string{"os_compute_api:os-attach-interfaces:delete"}},

	"GET /v2.1/os-quota-sets/:id":          {when: before, rules: []string{"os_compute_api:os-quota-sets:show"}},
	"PUT /v2.1/os-quota-sets/:id":          {when: before, rules: []string{"os_compute_api:os-quota-sets:update"}},
	"DELETE /v2.1/os-quota-sets/:id":       {when: before, rules: []string{"os_compute_api:os-quota-sets:delete"}},
	"GET /v2.1/os-quota-sets/:id/defaults": {when: before, rules: []string{"os_compute_api:os-quota-sets:defaults"}},
	"GET /v2.1/os-quota-sets/:id/detail":   {when: before, rules: []string{"os_compute_api:os-quota-sets:detail"}},

	"POST /v2.1/servers/:id/remote-consoles":  {when: afterLookup, rules: []string{"os_compute_api:os-remote-consoles"}},
	"GET /v2.1/os-console-auth-tokens/:token": {when: before, rules: []string{"os_compute_api:os-console-auth-tokens"}},

	"GET /v2.1/os-aggregates":             {when: before, rules: []string{"os_compute_api:os-aggregates:index"}},
	"POST /v2.1/os-aggregates":            {when: before, rules: []string{"os_compute_api:os-aggregates:create"}},
	"GET /v2.1/os-aggregates/:id":         {when: before, rules: []string{"os_compute_api:os-aggregates:show"}},
	"PUT /v2.1/os-aggregates/:id":         {when: before, rules: []string{"os_compute_api:os-aggregates:update"}},
	"DELETE /v2.1/os-aggregates/:id":      {when: before, rules: []string{"os_compute_api:os-aggregates:delete"}},
	"POST /v2.1/os-aggregates/:id/action": {when: before}, // per action key
}

// novaActions is the contract's action tables, by action route and key: 34 server actions, 2 flavor
// actions, 3 aggregate actions, 1 migration action. A key with no rules is never refused:
// os-getRDPConsole answers 400 unconditionally, os-resetNetwork is no upstream key (400 "There is no
// such action").
var novaActions = map[string]map[string]novaRow{
	"/v2.1/servers/:id/action": {
		"os-getVNCConsole":    {when: before, rules: []string{"os_compute_api:os-remote-consoles"}},
		"os-getConsoleOutput": {when: afterLookup, rules: []string{"os_compute_api:os-console-output"}},
		"os-getSerialConsole": {when: before, rules: []string{"os_compute_api:os-remote-consoles"}},
		"os-getSPICEConsole":  {when: before, rules: []string{"os_compute_api:os-remote-consoles"}},
		"os-getRDPConsole":    {when: unenforced},
		"suspend":             {when: afterLookup, rules: []string{"os_compute_api:os-suspend-server:suspend"}},
		"resume":              {when: afterLookup, rules: []string{"os_compute_api:os-suspend-server:resume"}},
		"shelve":              {when: afterLookup, rules: []string{"os_compute_api:os-shelve:shelve"}},
		"shelveOffload":       {when: afterLookup, rules: []string{"os_compute_api:os-shelve:shelve_offload"}},
		"unshelve":            {when: afterLookup, rules: []string{"os_compute_api:os-shelve:unshelve"}},
		"confirmResize":       {when: afterLookup, rules: []string{"os_compute_api:servers:confirm_resize"}},
		"revertResize":        {when: afterLookup, rules: []string{"os_compute_api:servers:revert_resize"}},
		"evacuate":            {when: afterLookup, rules: []string{"os_compute_api:os-evacuate"}},
		"migrate":             {when: afterLookup, rules: []string{"os_compute_api:os-migrate-server:migrate"}},
		"restore":             {when: afterLookup, rules: []string{"os_compute_api:os-deferred-delete:restore"}},
		"resize":              {when: afterLookup, rules: []string{"os_compute_api:servers:resize"}},
		"createImage":         {when: afterLookup, rules: []string{"os_compute_api:servers:create_image"}},
		"rebuild":             {when: afterLookup, rules: []string{"os_compute_api:servers:rebuild"}},
		"rescue":              {when: afterLookup, rules: []string{"os_compute_api:os-rescue"}},
		"pause":               {when: afterLookup, rules: []string{"os_compute_api:os-pause-server:pause"}},
		"unpause":             {when: afterLookup, rules: []string{"os_compute_api:os-pause-server:unpause"}},
		"lock":                {when: afterLookup, rules: []string{"os_compute_api:os-lock-server:lock"}},
		"unlock":              {when: afterLookup, rules: []string{"os_compute_api:os-lock-server:unlock"}},
		"forceDelete":         {when: afterLookup, rules: []string{"os_compute_api:os-deferred-delete:force"}},
		"os-migrateLive":      {when: afterLookup, rules: []string{"os_compute_api:os-migrate-server:migrate_live"}},
		"addSecurityGroup":    {when: afterLookup, rules: []string{"os_compute_api:os-security-groups:add"}},
		"removeSecurityGroup": {when: afterLookup, rules: []string{"os_compute_api:os-security-groups:remove"}},
		"changePassword":      {when: afterLookup, rules: []string{"os_compute_api:os-admin-password"}},
		"createBackup":        {when: afterLookup, rules: []string{"os_compute_api:os-create-backup"}},
		"os-resetState":       {when: afterLookup, rules: []string{"os_compute_api:os-admin-actions:reset_state"}},
		"os-resetNetwork":     {when: before},
		"reboot":              {when: afterLookup, rules: []string{"os_compute_api:servers:reboot"}},
		"os-stop":             {when: afterLookup, rules: []string{"os_compute_api:servers:stop"}},
		"os-start":            {when: afterLookup, rules: []string{"os_compute_api:servers:start"}},
	},
	"/v2.1/flavors/:id/action": {
		"addTenantAccess":    {when: before, rules: []string{"os_compute_api:os-flavor-access:add_tenant_access"}},
		"removeTenantAccess": {when: before, rules: []string{"os_compute_api:os-flavor-access:remove_tenant_access"}},
	},
	"/v2.1/os-aggregates/:id/action": {
		"add_host":     {when: before, rules: []string{"os_compute_api:os-aggregates:add_host"}},
		"remove_host":  {when: before, rules: []string{"os_compute_api:os-aggregates:remove_host"}},
		"set_metadata": {when: before, rules: []string{"os_compute_api:os-aggregates:set_metadata"}},
	},
	"/v2.1/servers/:id/migrations/:migration_id/action": {
		"force_complete": {when: afterLookup, rules: []string{"os_compute_api:servers:migrations:force_complete"}},
	},
}

// The fixtures, in project polP, restored before every request; polQ is another project.
const (
	polP       = "03900000-0000-4000-8000-000000000201" // the callers' project
	polQ       = "03900000-0000-4000-8000-000000000202" // another project
	polU       = seededUserID                           // the caller
	polServer  = "03900000-0000-4000-8000-000000000210"
	polFlavor  = "03900000-0000-4000-8000-000000000220"
	polFlavor2 = "03900000-0000-4000-8000-000000000221" // the resize target
	polImage   = "03900000-0000-4000-8000-000000000230"
	polGroup   = "03900000-0000-4000-8000-000000000240"
	polAgg     = "03900000-0000-4000-8000-000000000250"
	polVol     = "03900000-0000-4000-8000-000000000260"
	polMig     = "03900000-0000-4000-8000-000000000270"
	polGone    = "03900000-0000-4000-8000-0000000002ff" // an id nothing has
	polKeypair = "spec039-kp"
	polReqID   = "req-spec039-nova"
	polTag     = "spec039-tag"
)

// novaChain is the row a case meets, from the contract tables; ok is false for a case the contract
// does not list.
func novaChain(c policytest.Case) (row novaRow, ok bool) {
	if c.Action != "" {
		row, ok = novaActions[c.Path][c.Action]
		return row, ok
	}
	row, ok = novaRoutes[c.Method+" "+c.Path]
	return row, ok
}

// passes reports whether a caller of polP passes a persona on a polP resource (or its own key pair).
// self is the administrator or the target user, which every key-pair fixture's owner is.
func passes(caller policytest.Caller, persona string) bool {
	switch persona {
	case "any", "self":
		return true
	case "reader", "member", "manager", "admin":
		return slices.Contains(caller.Roles, persona)
	case "service":
		return slices.Contains(caller.Roles, "service") || slices.Contains(caller.Roles, "admin")
	}
	panic("unknown persona " + persona)
}

// policyMessage is Compute's refusal text for a rule (nova/exception.py PolicyNotAuthorized), quoted as
// its JSON body carries it.
func policyMessage(rule string) string {
	return `"Policy doesn't allow ` + rule + ` to be performed."`
}

// novaRefusal is the contract's answer for a case: 403 naming the first rule the caller fails. Both
// entries read the same personas.
func novaRefusal(c policytest.Case, caller policytest.Caller, _ string) *policytest.Refusal {
	row, _ := novaChain(c)
	for _, rule := range row.rules {
		persona, ok := novaRules[rule]
		if !ok {
			panic("rule without a persona: " + rule)
		}
		if passes(caller, persona) {
			continue
		}
		return &policytest.Refusal{Status: http.StatusForbidden, Body: policyMessage(rule)}
	}
	return nil
}

// novaParams are the fixture ids a case's path names.
func novaParams(c policytest.Case) map[string]string {
	params := map[string]string{
		"request_id": polReqID, "tag": polTag, "key": "k", "migration_id": polMig,
		"volume_id": polVol, "port_id": polGone, "token": "spec039-token",
	}
	switch {
	case strings.HasPrefix(c.Path, "/v2.1/servers/"):
		params["id"] = polServer
	case c.Method == http.MethodDelete && c.Path == "/v2.1/flavors/:id":
		params["id"] = polFlavor2 // the server's flavor cannot go while the server uses it
	case strings.HasPrefix(c.Path, "/v2.1/flavors/"):
		params["id"] = polFlavor
	case strings.HasPrefix(c.Path, "/v2.1/os-keypairs/"):
		params["id"] = polKeypair
	case strings.HasPrefix(c.Path, "/v2.1/os-server-groups/"):
		params["id"] = polGroup
	case strings.HasPrefix(c.Path, "/v2.1/os-aggregates/"):
		params["id"] = polAgg
	case strings.HasPrefix(c.Path, "/v2.1/os-quota-sets/"), strings.HasPrefix(c.Path, "/v2.1/os-simple-tenant-usage/"):
		params["id"] = polP
	}
	return params
}

// novaBodies are valid request bodies, so a refused caller reaches the policy rather than a body check
// upstream runs first.
var novaBodies = map[string]string{
	"POST /v2.1/servers":                           `{"server": {"name": "spec039-created", "flavorRef": "` + polFlavor + `", "imageRef": "` + polImage + `"}}`,
	"PATCH /v2.1/servers/:id":                      `{"server": {"name": "spec039-renamed"}}`,
	"PUT /v2.1/servers/:id":                        `{"server": {"name": "spec039-renamed"}}`,
	"POST /v2.1/servers/:id/metadata":              `{"metadata": {"k2": "v2"}}`,
	"PUT /v2.1/servers/:id/metadata":               `{"metadata": {"k": "v2"}}`,
	"PUT /v2.1/servers/:id/tags":                   `{"tags": ["spec039-tag2"]}`,
	"POST /v2.1/flavors":                           `{"flavor": {"name": "spec039-created", "ram": 512, "vcpus": 1, "disk": 1}}`,
	"POST /v2.1/flavors/:id/os-extra_specs":        `{"extra_specs": {"k2": "v2"}}`,
	"PUT /v2.1/flavors/:id/os-extra_specs/:key":    `{"k": "v2"}`,
	"POST /v2.1/os-keypairs":                       `{"keypair": {"name": "spec039-created"}}`,
	"POST /v2.1/os-server-groups":                  `{"server_group": {"name": "spec039-created", "policy": "affinity"}}`,
	"POST /v2.1/servers/:id/os-volume_attachments": `{"volumeAttachment": {"volumeId": "` + polVol + `"}}`,
	"POST /v2.1/servers/:id/os-interface":          `{"interfaceAttachment": {"net_id": "` + polGone + `"}}`,
	"PUT /v2.1/os-quota-sets/:id":                  `{"quota_set": {"instances": 20}}`,
	"POST /v2.1/servers/:id/remote-consoles":       `{"remote_console": {"protocol": "vnc", "type": "novnc"}}`,
	"POST /v2.1/os-aggregates":                     `{"aggregate": {"name": "spec039-created"}}`,
	"PUT /v2.1/os-aggregates/:id":                  `{"aggregate": {"name": "spec039-renamed"}}`,
}

// novaActionBodies are valid action bodies, by key (upstream's schemas; null where it takes null).
var novaActionBodies = map[string]string{
	"os-getVNCConsole":    `{"os-getVNCConsole": {"type": "novnc"}}`,
	"os-getConsoleOutput": `{"os-getConsoleOutput": {}}`,
	"os-getSerialConsole": `{"os-getSerialConsole": {"type": "serial"}}`,
	"os-getSPICEConsole":  `{"os-getSPICEConsole": {"type": "spice-html5"}}`,
	"os-getRDPConsole":    `{"os-getRDPConsole": {"type": "rdp-html5"}}`,
	"suspend":             `{"suspend": null}`,
	"resume":              `{"resume": null}`,
	"shelve":              `{"shelve": null}`,
	"shelveOffload":       `{"shelveOffload": null}`,
	"unshelve":            `{"unshelve": null}`,
	"confirmResize":       `{"confirmResize": null}`,
	"revertResize":        `{"revertResize": null}`,
	"evacuate":            `{"evacuate": {}}`,
	"migrate":             `{"migrate": null}`,
	"restore":             `{"restore": null}`,
	"resize":              `{"resize": {"flavorRef": "` + polFlavor2 + `"}}`,
	"createImage":         `{"createImage": {"name": "spec039-image"}}`,
	"rebuild":             `{"rebuild": {"imageRef": "` + polImage + `"}}`,
	"rescue":              `{"rescue": null}`,
	"pause":               `{"pause": null}`,
	"unpause":             `{"unpause": null}`,
	"lock":                `{"lock": null}`,
	"unlock":              `{"unlock": null}`,
	"forceDelete":         `{"forceDelete": null}`,
	"os-migrateLive":      `{"os-migrateLive": {"host": null, "block_migration": "auto"}}`,
	"addSecurityGroup":    `{"addSecurityGroup": {"name": "default"}}`,
	"removeSecurityGroup": `{"removeSecurityGroup": {"name": "default"}}`,
	"changePassword":      `{"changePassword": {"adminPass": "spec039-pass"}}`,
	"createBackup":        `{"createBackup": {"name": "spec039-backup", "backup_type": "daily", "rotation": 1}}`,
	"os-resetState":       `{"os-resetState": {"state": "active"}}`,
	"os-resetNetwork":     `{"os-resetNetwork": null}`,
	"reboot":              `{"reboot": {"type": "SOFT"}}`,
	"os-stop":             `{"os-stop": null}`,
	"os-start":            `{"os-start": null}`,
	"addTenantAccess":     `{"addTenantAccess": {"tenant": "` + polQ + `"}}`,
	"removeTenantAccess":  `{"removeTenantAccess": {"tenant": "` + polQ + `"}}`,
	"add_host":            `{"add_host": {"host": "spec039-host"}}`,
	"remove_host":         `{"remove_host": {"host": "spec039-host"}}`,
	"set_metadata":        `{"set_metadata": {"metadata": {"k": "v"}}}`,
	"force_complete":      `{"force_complete": null}`,
}

func novaBody(c policytest.Case) string {
	if c.Action != "" {
		return novaActionBodies[c.Action]
	}
	return novaBodies[c.Method+" "+c.Path]
}

// seedNovaPolicyFixtures restores polP's fixtures: everything of polP removed, then one resource per
// family.
func seedNovaPolicyFixtures(t *testing.T) {
	t.Helper()
	clearNovaPolicyFixtures(t)
	ctx := context.Background()
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO flavors (id, name, vcpus, ram_mb, disk_gb, is_public) VALUES ($1, 'spec039-flavor', 1, 512, 1, true)", []any{polFlavor}},
		{"INSERT INTO flavors (id, name, vcpus, ram_mb, disk_gb, is_public) VALUES ($1, 'spec039-flavor2', 2, 1024, 2, true)", []any{polFlavor2}},
		{"INSERT INTO flavor_extra_specs (flavor_id, key, value) VALUES ($1, 'k', 'v')", []any{polFlavor}},
		{`INSERT INTO images (id, name, project_id, status, visibility, disk_format, container_format, size_bytes)
		  VALUES ($1, 'spec039-image', $2, 'active', 'private', 'qcow2', 'bare', 1024)`, []any{polImage, polP}},
		{`INSERT INTO instances (id, name, project_id, user_id, flavor_id, image_id, status, power_state, launched_at)
		  VALUES ($1, 'spec039-server', $2, $3, $4, $5, 'ACTIVE', 1, $6)`, []any{polServer, polP, polU, polFlavor, polImage, time.Now().UTC()}},
		{"INSERT INTO instance_metadata (instance_id, meta_key, meta_value) VALUES ($1, 'k', 'v')", []any{polServer}},
		{"INSERT INTO server_tags (instance_id, tag) VALUES ($1, $2)", []any{polServer, polTag}},
		{`INSERT INTO instance_actions (instance_id, action, request_id, user_id, project_id, message)
		  VALUES ($1, 'create', $2, $3, $4, 'seeded')`, []any{polServer, polReqID, polU, polP}},
		{`INSERT INTO server_migrations (id, server_uuid, source_node, dest_node, status, migration_type)
		  VALUES ($1, $2, 'spec039-src', 'spec039-dst', 'running', 'live-migration')`, []any{polMig, polServer}},
		{`INSERT INTO volumes (id, name, project_id, user_id, size_gb, status)
		  VALUES ($1, 'spec039-vol', $2, $3, 1, 'available')`, []any{polVol, polP, polU}},
		{"INSERT INTO keypairs (name, user_id, public_key, fingerprint) VALUES ($1, $2, 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABspec039', 'spec039')", []any{polKeypair, polU}},
		{"INSERT INTO server_groups (id, name, policies, members, project_id, rules) VALUES ($1, 'spec039-group', $2, $3, $4, $5)",
			[]any{polGroup, []string{"affinity"}, []string{}, polP, map[string]int{}}},
		{"INSERT INTO host_aggregates (uuid, name, availability_zone) VALUES ($1, 'spec039-agg', 'nova')", []any{polAgg}},
	} {
		if _, err := testPool.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("seed %q: %v", s.sql, err)
		}
	}
}

// clearNovaPolicyFixtures removes what the fixtures and the allowed callers' writes leave: polP's
// resources, the caller's spec039 key pairs, the spec039 flavors and aggregates.
func clearNovaPolicyFixtures(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, s := range []string{
		"DELETE FROM instance_metadata WHERE instance_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM server_tags WHERE instance_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM server_migrations WHERE server_uuid IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM volume_attachments WHERE instance_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM interface_attachments WHERE instance_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM instance_userdata WHERE instance_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM console_auth_tokens WHERE instance_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM instance_snapshots WHERE instance_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM server_security_groups WHERE server_id IN (SELECT id FROM instances WHERE project_id = $1)",
		"DELETE FROM instance_actions WHERE project_id = $1",
		"DELETE FROM deleted_instances WHERE project_id = $1",
		"DELETE FROM volumes WHERE project_id = $1",
		"DELETE FROM instances WHERE project_id = $1",
		"DELETE FROM server_groups WHERE project_id = $1",
		"DELETE FROM images WHERE project_id = $1",
		"DELETE FROM quotas WHERE project_id = $1",
	} {
		if _, err := testPool.Exec(ctx, s, polP); err != nil {
			t.Fatalf("clear %q: %v", s, err)
		}
	}
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{"DELETE FROM keypairs WHERE user_id = $1 AND name LIKE 'spec039-%'", []any{polU}},
		{"DELETE FROM flavor_access WHERE flavor_id IN (SELECT id FROM flavors WHERE name LIKE 'spec039-%')", nil},
		{"DELETE FROM flavor_extra_specs WHERE flavor_id IN (SELECT id FROM flavors WHERE name LIKE 'spec039-%')", nil},
		{"DELETE FROM flavors WHERE name LIKE 'spec039-%'", nil},
		{"DELETE FROM host_aggregates WHERE name LIKE 'spec039-%'", nil},
	} {
		if _, err := testPool.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("clear %q: %v", s.sql, err)
		}
	}
}

// seedNovaPolicyProjects creates polP and polQ for the test and removes them, and everything of them,
// at the end.
func seedNovaPolicyProjects(t *testing.T) {
	t.Helper()
	for id, name := range map[string]string{polP: "spec039-nova", polQ: "spec039-nova-other"} {
		if _, err := testPool.Exec(context.Background(),
			`INSERT INTO projects (id, name, description, enabled, domain_id)
			 VALUES ($1, $2, '', true, (SELECT id FROM domains WHERE name = 'Default'))
			 ON CONFLICT (id) DO NOTHING`, id, name); err != nil {
			t.Fatalf("seed project %s: %v", name, err)
		}
	}
	t.Cleanup(func() {
		clearNovaPolicyFixtures(t)
		dbtest.DeleteProject(t, testPool, polP)
		dbtest.DeleteProject(t, testPool, polQ)
	})
}

// novaPolicyEngine is Compute's router for an entry as production builds it — panic recovery
// included, so a handler's panic is an answer rather than the test's end — behind the test auth
// stand-in. It has a console token store, as production has, so an allowed console request reaches
// the console's own answer: stub mode's 501, there being no guest to display.
func novaPolicyEngine(t *testing.T, rel apiversion.Release) (*Service, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.RecoveryMiddleware())
	r.Use(testAuthMiddleware())
	svc := NewService(testPool, rel, "", "stub", nil)
	svc.SetConsoleStore(console.NewStore(testPool, t.TempDir(), 10*time.Minute))
	svc.RegisterRoutes(&r.RouterGroup)
	return svc, r
}

func authenticateNovaCaller(req *http.Request, c policytest.Caller) {
	req.Header.Set("X-Test-Project", polP)
	req.Header.Set("X-Test-User", polU)
	req.Header.Set("X-Test-Roles", strings.Join(c.Roles, ","))
}

// isActionRoute reports whether a served route is one of the contract's …/action routes.
func isActionRoute(method, path string) bool {
	_, ok := novaActions[path]
	return ok && method == http.MethodPost
}

// novaCases are the routes the engine serves, each action route expanded into the contract's keys,
// with the contract's When. Built from what is served and what the contract says, not from the record
// under test.
func novaCases(t *testing.T, engine *gin.Engine) []policytest.Case {
	t.Helper()
	var cases []policytest.Case
	for _, r := range engine.Routes() {
		if isActionRoute(r.Method, r.Path) {
			keys := novaActions[r.Path]
			for _, key := range slices.Sorted(maps.Keys(keys)) {
				cases = append(cases, policytest.Case{Method: r.Method, Path: r.Path, Action: key, When: keys[key].when})
			}
			continue
		}
		c := policytest.Case{Method: r.Method, Path: r.Path}
		row, ok := novaChain(c)
		if !ok {
			t.Errorf("%s: served, but the contract lists no row for it", c.Name())
			continue
		}
		c.When = row.when
		cases = append(cases, c)
	}
	return cases
}

// TestNovaContractCounts: the tables hold what the contract's *Counts* derive — 77 routes, 34 server
// actions, 2 flavor, 3 aggregate and 1 migration action — and every rule they name has a persona.
func TestNovaContractCounts(t *testing.T) {
	if len(novaRoutes) != 77 {
		t.Errorf("novaRoutes has %d rows; the contract lists 77", len(novaRoutes))
	}
	for path, want := range map[string]int{
		"/v2.1/servers/:id/action": 34, "/v2.1/flavors/:id/action": 2,
		"/v2.1/os-aggregates/:id/action": 3, "/v2.1/servers/:id/migrations/:migration_id/action": 1,
	} {
		if got := len(novaActions[path]); got != want {
			t.Errorf("%s has %d action keys; the contract lists %d", path, got, want)
		}
		if _, ok := novaRoutes["POST "+path]; !ok {
			t.Errorf("action route %s is not a contract route row", path)
		}
	}
	used := map[string]bool{}
	for key, row := range novaRoutes {
		for _, r := range row.rules {
			used[r] = true
			if _, ok := novaRules[r]; !ok {
				t.Errorf("%s: rule %s has no persona", key, r)
			}
		}
	}
	for path, keys := range novaActions {
		for key, row := range keys {
			for _, r := range row.rules {
				used[r] = true
				if _, ok := novaRules[r]; !ok {
					t.Errorf("%s %s: rule %s has no persona", path, key, r)
				}
			}
		}
	}
	for r := range novaRules {
		if !used[r] {
			t.Errorf("rule %s has a persona but no route or action checks it", r)
		}
	}
}

// TestNovaRouteRecord: the engine serves exactly the recorded routes, every case has a contract row
// with the recorded When and rule, and every contract row and action key with a rule is recorded.
func TestNovaRouteRecord(t *testing.T) {
	svc, engine := novaPolicyEngine(t, testRelease)
	record := svc.RouteRecord()
	policytest.CompareRoutes(t, engine, record)

	listed := map[string]bool{}
	for _, c := range policytest.Expand(record) {
		row, ok := novaChain(c)
		if !ok {
			t.Errorf("%s: recorded, but the contract lists no row for it", c.Name())
			continue
		}
		// An action route's record carries one When for every key (the wrapper's); the contract's
		// per-key When is asserted by the persona and unknown-id tests instead.
		if c.Action == "" && c.When != row.when {
			t.Errorf("%s: recorded %s; the contract checks it %s", c.Name(), c.When, row.when)
		}
		switch {
		case len(row.rules) == 0 && c.Rule.Name != "":
			t.Errorf("%s: recorded rule %q; the contract checks none", c.Name(), c.Rule.Name)
		case len(row.rules) > 0 && !slices.Contains(row.rules, c.Rule.Name):
			t.Errorf("%s: recorded rule %q; the contract checks %v", c.Name(), c.Rule.Name, row.rules)
		}
		key := c.Method + " " + c.Path
		if c.Action != "" {
			key = c.Path + " " + c.Action
		}
		listed[key] = true
	}
	for key := range novaRoutes {
		method, path, _ := strings.Cut(key, " ")
		if !listed[key] && !isActionRoute(method, path) {
			t.Errorf("contract row %s is not recorded", key)
		}
	}
	for path, keys := range novaActions {
		for key, row := range keys {
			// A key without a rule (os-getRDPConsole, os-resetNetwork) is answered 400 by the
			// dispatcher; whether the record lists it is not the contract's to say.
			if len(row.rules) > 0 && !listed[path+" "+key] {
				t.Errorf("contract action %s %s is not recorded", path, key)
			}
		}
	}
}

// TestNovaRoutePersonas: every case as every caller under both releases answers the contract's
// verdict: 403 in Compute's envelope naming the first rule the caller fails, or anything but that
// (FR-005, FR-016).
func TestNovaRoutePersonas(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	policytest.Suite{
		Engine: func(t *testing.T, rel apiversion.Release) *gin.Engine {
			_, e := novaPolicyEngine(t, rel)
			return e
		},
		Authenticate: authenticateNovaCaller,
		Params:       novaParams,
		Body:         novaBody,
		Headers:      novaCaseHeaders,
		Seed:         seedNovaPolicyFixtures,
		Refusal:      novaRefusal,
		RefusalText:  "Policy doesn't allow",
	}.Run(t, novaCases(t, engine))
}

// novaHeaders are the test auth headers of a caller of project with roles.
func novaHeaders(project, roles string) map[string]string {
	return map[string]string{"X-Test-Project": project, "X-Test-User": polU, "X-Test-Roles": roles}
}

// versionBoundConsoleActions are the server actions upstream serves at microversions 2.1–2.5 only
// (remote_consoles.py:41, :73, :102, :114; contract *Microversion bounds of the console actions*).
var versionBoundConsoleActions = map[string]bool{
	"os-getVNCConsole": true, "os-getSPICEConsole": true, "os-getRDPConsole": true, "os-getSerialConsole": true,
}

// novaCaseHeaders are a case's own headers: the console actions are sent at 2.5, where they exist.
func novaCaseHeaders(c policytest.Case) map[string]string {
	if versionBoundConsoleActions[c.Action] {
		return map[string]string{"X-OpenStack-Nova-API-Version": "2.5"}
	}
	return nil
}

// novaCaseRequestHeaders are novaHeaders plus the case's own.
func novaCaseRequestHeaders(c policytest.Case, project, roles string) map[string]string {
	h := novaHeaders(project, roles)
	maps.Copy(h, novaCaseHeaders(c))
	return h
}

// TestNovaConsoleActionsBoundedTo25: above 2.5 the four console actions do not exist upstream — 404
// itemNotFound "The resource could not be found." before any lookup or policy, for every caller and
// any server id (wsgi.py:663-667, VersionNotFoundForAPIMethod). A request with no microversion gets
// Lightstack's maximum, above 2.5.
func TestNovaConsoleActionsBoundedTo25(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	seedNovaPolicyFixtures(t)
	_, engine := novaPolicyEngine(t, testRelease)
	const want = `{"itemNotFound":{"code":404,"message":"The resource could not be found."}}`
	for _, key := range slices.Sorted(maps.Keys(versionBoundConsoleActions)) {
		c := policytest.Case{Method: http.MethodPost, Path: "/v2.1/servers/:id/action", Action: key}
		for _, version := range []string{"2.6", ""} {
			for _, id := range []string{polServer, polGone} {
				for _, caller := range []string{"reader", "admin"} {
					h := novaHeaders(polP, caller)
					if version != "" {
						h["X-OpenStack-Nova-API-Version"] = version
					}
					params := novaParams(c)
					params["id"] = id
					code, got := doReq(engine, c.Method, policytest.URL(c.Path, params), novaBody(c), h)
					if code != http.StatusNotFound || got != want {
						t.Errorf("%s at %q, id %s, as %s: %d %s; want 404 %s", key, version, id, caller, code, got, want)
					}
				}
			}
		}
	}
}

// TestNovaBeforeRulesRefuseUnknownIDs: a rule checked before the lookup refuses a caller who fails it
// even for an id that does not exist — the 403, never a 404 — and among them the three os-get*Console
// actions (contract *Server actions*: a reader is refused 403 even for a server that does not exist).
// A rule checked after the lookup answers 404 for that id instead.
func TestNovaBeforeRulesRefuseUnknownIDs(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	seedNovaPolicyFixtures(t)
	_, engine := novaPolicyEngine(t, testRelease)
	reader := policytest.Callers[0]
	for _, c := range novaCases(t, engine) {
		if !strings.Contains(c.Path, "/:id") {
			continue
		}
		want := novaRefusal(c, reader, apiversion.Actual)
		if want == nil {
			continue
		}
		params := novaParams(c)
		params["id"] = polGone
		code, got := doReq(engine, c.Method, policytest.URL(c.Path, params), novaBody(c), novaCaseRequestHeaders(c, polP, "reader"))
		switch c.When {
		case common.Before:
			if code != want.Status || !strings.Contains(got, want.Body) {
				t.Errorf("%s for an unknown id as a reader: %d %s; want %d containing %s", c.Name(), code, got, want.Status, want.Body)
			}
		case common.AfterLookup:
			if code != http.StatusNotFound {
				t.Errorf("%s for an unknown id as a reader: %d %s; want 404 before the policy", c.Name(), code, got)
			}
		}
	}
}

// TestNovaHidesAnotherProjectsServer: after-lookup rules are checked after a project-scoped lookup, so
// a caller of another project gets 404 for polP's server or server group, never the 403; the tag
// routes look the server up unscoped, so the 403 naming the tag rule; and the three os-get*Console
// actions refuse a reader before any lookup and let a member through to the lookup's 404.
func TestNovaHidesAnotherProjectsServer(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	for _, caller := range policytest.Callers[:2] { // reader, member: no administrator override
		for _, c := range novaCases(t, engine) {
			if c.When == common.Before && c.Action == "" || c.When == common.Unenforced ||
				!strings.HasPrefix(c.Path, "/v2.1/servers/:id") && !strings.HasPrefix(c.Path, "/v2.1/os-server-groups/:id") {
				continue
			}
			row, _ := novaChain(c)
			if len(row.rules) == 0 {
				continue
			}
			seedNovaPolicyFixtures(t)
			code, got := doReq(engine, c.Method, policytest.URL(c.Path, novaParams(c)), novaBody(c),
				novaCaseRequestHeaders(c, polQ, strings.Join(caller.Roles, ",")))
			// The caller's own project's personas are what a check bound to the caller's project
			// (own) sees; inst and grp are polP, which no caller of polQ matches.
			var want *policytest.Refusal
			switch {
			case c.When == common.Before: // the console actions: member(own)
				want = novaRefusal(c, caller, apiversion.Actual)
				if want == nil {
					want = &policytest.Refusal{Status: http.StatusNotFound}
				}
			case row.unscoped:
				want = &policytest.Refusal{Status: http.StatusForbidden, Body: policyMessage(row.rules[0])}
			default:
				want = &policytest.Refusal{Status: http.StatusNotFound}
			}
			if code != want.Status || !strings.Contains(got, want.Body) {
				t.Errorf("%s on another project's resource as a %s: %d %s; want %d containing %s",
					c.Name(), caller.Name, code, got, want.Status, want.Body)
			}
		}
	}
}

// instanceActionCount is how many action records polP's server has.
func instanceActionCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := testPool.QueryRow(context.Background(),
		"SELECT count(*) FROM instance_actions WHERE instance_id = $1", polServer).Scan(&n); err != nil {
		t.Fatalf("counting instance actions: %v", err)
	}
	return n
}

// TestNovaRefusedActionIsNotRecorded: a server action refused by its policy writes nothing to the
// server's action history — the check runs before recordInstanceAction (research R4). Today a
// refused evacuate or os-resetState is recorded.
func TestNovaRefusedActionIsNotRecorded(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	_, engine := novaPolicyEngine(t, testRelease)
	for _, caller := range policytest.Callers[:3] { // reader, member, manager
		for _, key := range slices.Sorted(maps.Keys(novaActions["/v2.1/servers/:id/action"])) {
			c := policytest.Case{Method: http.MethodPost, Path: "/v2.1/servers/:id/action", Action: key}
			want := novaRefusal(c, caller, apiversion.Actual)
			if want == nil {
				continue
			}
			seedNovaPolicyFixtures(t)
			before := instanceActionCount(t)
			code, got := doReq(engine, c.Method, policytest.URL(c.Path, novaParams(c)), novaBody(c),
				novaCaseRequestHeaders(c, polP, strings.Join(caller.Roles, ",")))
			if code != want.Status || !strings.Contains(got, want.Body) {
				t.Errorf("%s as a %s: %d %s; want %d containing %s", c.Name(), caller.Name, code, got, want.Status, want.Body)
			}
			if after := instanceActionCount(t); after != before {
				t.Errorf("%s refused as a %s: %d action records, %d before; a refused action must leave none",
					c.Name(), caller.Name, after, before)
			}
		}
	}
}

// novaForbidden is Compute's policy refusal body (nova/exception.py PolicyNotAuthorized, rendered by
// nova/api/openstack/wsgi.py as {"forbidden": {"code": 403, "message": …}}).
type novaForbidden struct {
	Forbidden *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"forbidden"`
}

// assertNovaForbidden fails unless the answer is upstream's 403 naming rule, exactly.
func assertNovaForbidden(t *testing.T, what string, code int, body, rule string) {
	t.Helper()
	var b novaForbidden
	if code != http.StatusForbidden || json.Unmarshal([]byte(body), &b) != nil || b.Forbidden == nil ||
		b.Forbidden.Code != http.StatusForbidden || b.Forbidden.Message != "Policy doesn't allow "+rule+" to be performed." {
		t.Errorf("%s: %d %s; want 403 {\"forbidden\": {\"code\": 403, \"message\": \"Policy doesn't allow %s to be performed.\"}}",
			what, code, body, rule)
	}
}
