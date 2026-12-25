package cinder

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/gin-gonic/gin"
)

// SPEC-039 US1/US2, FR-019a: every Block Storage route and action key, as every caller, under both
// releases, against contracts/block-storage-policy.md. The tables below are that contract written out;
// nothing here reads the rules under test.

// personaOf is one upstream rule's persona per entry (contract *Personas*, *previous = NEW or OLD*).
type personaOf struct{ actual, previous string }

// cinderRules is every rule the contract's route tables check, with its persona.
var cinderRules = map[string]personaOf{
	"volume:create":                                           {"member", "any"},
	"volume:create_from_image":                                {"member", "any"},
	"volume:extend_attached_volume":                           {"member", "owner"},
	"volume:get_all":                                          {"reader", "owner"},
	"volume:get":                                              {"reader", "owner"},
	"volume:update":                                           {"member", "owner"},
	"volume:delete":                                           {"member", "owner"},
	"volume:get_volume_metadata":                              {"reader", "owner"},
	"volume:create_volume_metadata":                           {"member", "owner"},
	"volume:update_volume_metadata":                           {"member", "owner"},
	"volume:delete_volume_metadata":                           {"member", "owner"},
	"volume_extension:volume_actions:attach":                  {"member", "owner"},
	"volume_extension:volume_actions:detach":                  {"member", "owner"},
	"volume:extend":                                           {"member", "owner"},
	"volume:retype":                                           {"member", "owner"},
	"volume_extension:volume_unmanage":                        {"admin", "admin"},
	"volume:update_readonly_flag":                             {"member", "owner"},
	"volume_extension:volume_image_metadata:set":              {"member", "owner"},
	"volume_extension:volume_image_metadata:remove":           {"member", "owner"},
	"volume:reimage":                                          {"member", "member"},
	"volume_extension:volume_admin_actions:force_detach":      {"admin", "admin"},
	"volume_extension:volume_admin_actions:reset_status":      {"admin", "admin"},
	"volume:get_all_snapshots":                                {"reader", "owner"},
	"volume:create_snapshot":                                  {"member", "owner"},
	"volume:get_snapshot":                                     {"reader", "owner"},
	"volume:update_snapshot":                                  {"member", "owner"},
	"volume:delete_snapshot":                                  {"member", "owner"},
	"volume:get_snapshot_metadata":                            {"reader", "owner"},
	"volume:update_snapshot_metadata":                         {"member", "owner"},
	"volume:delete_snapshot_metadata":                         {"member", "owner"},
	"volume_extension:snapshot_admin_actions:reset_status":    {"admin", "admin"},
	"volume_extension:type_get_all":                           {"reader", "any"},
	"volume_extension:type_get":                               {"reader", "any"},
	"volume_extension:type_create":                            {"admin", "admin"},
	"volume_extension:type_update":                            {"admin", "admin"},
	"volume_extension:type_delete":                            {"admin", "admin"},
	"volume_extension:volume_type_access:get_all_for_type":    {"admin", "admin"},
	"volume_extension:volume_type_access:addProjectAccess":    {"admin", "admin"},
	"volume_extension:volume_type_access:removeProjectAccess": {"admin", "admin"},
	"volume_extension:types_extra_specs:index":                {"reader", "any"},
	"volume_extension:types_extra_specs:create":               {"admin", "admin"},
	"volume_extension:types_extra_specs:show":                 {"reader", "any"},
	"volume_extension:types_extra_specs:update":               {"admin", "admin"},
	"volume_extension:types_extra_specs:delete":               {"admin", "admin"},
	"volume:get_all_transfers":                                {"reader", "owner"},
	"volume:create_transfer":                                  {"member", "owner"},
	"volume:get_transfer":                                     {"reader", "owner"},
	"volume:accept_transfer":                                  {"member", "any"},
	"volume:delete_transfer":                                  {"member", "owner"},
	"group:get_all":                                           {"reader", "owner"},
	"group:create":                                            {"member", "any"},
	"group:get":                                               {"reader", "owner"},
	"group:update":                                            {"member", "owner"},
	"group:delete":                                            {"member", "owner"},
	"volume_extension:qos_specs_manage:get_all":               {"admin", "admin"},
	"volume_extension:qos_specs_manage:create":                {"admin", "admin"},
	"volume_extension:qos_specs_manage:get":                   {"admin", "admin"},
	"volume_extension:qos_specs_manage:update":                {"admin", "admin"},
	"volume_extension:qos_specs_manage:delete":                {"admin", "admin"},
	"backup:get_all":                                          {"reader", "owner"},
	"backup:create":                                           {"member", "any"},
	"backup:get":                                              {"reader", "owner"},
	"backup:delete":                                           {"member", "owner"},
	"backup:restore":                                          {"member", "owner"},
	"volume_extension:volume_manage":                          {"admin", "admin"},
	"volume_extension:list_manageable":                        {"admin", "admin"},
	"snapshot_extension:snapshot_manage":                      {"admin", "admin"},
	"volume_extension:quotas:show":                            {"reader", "owner"},
	"volume_extension:quotas:update":                          {"admin", "admin"},
	"volume_extension:quotas:delete":                          {"admin", "admin"},
	"volume_extension:services:index":                         {"admin", "admin"},
}

// cinderRow is one row of the contract's route tables: when its rule is checked and the rules a
// request meets, in order. A row with no rules is never refused.
type cinderRow struct {
	when  common.When
	rules []string
}

var (
	before      = common.Before
	afterLookup = common.AfterLookup
	unenforced  = common.Unenforced
)

// cinderRoutes is the contract's route tables, by method and the path without its optional
// /:project_id segment (`[/{project_id}]` rows stand for both forms).
var cinderRoutes = map[string]cinderRow{
	"GET /":   {unenforced, nil},
	"GET /v3": {unenforced, nil},

	"POST /v3/volumes":                     {afterLookup, []string{"volume:create"}},
	"GET /v3/volumes":                      {before, []string{"volume:get_all"}},
	"GET /v3/volumes/detail":               {before, []string{"volume:get_all"}},
	"GET /v3/volumes/:id":                  {afterLookup, []string{"volume:get"}},
	"PUT /v3/volumes/:id":                  {afterLookup, []string{"volume:get", "volume:update"}},
	"DELETE /v3/volumes/:id":               {afterLookup, []string{"volume:get", "volume:delete"}},
	"GET /v3/volumes/:id/metadata":         {afterLookup, []string{"volume:get", "volume:get_volume_metadata"}},
	"POST /v3/volumes/:id/metadata":        {afterLookup, []string{"volume:get", "volume:create_volume_metadata"}},
	"GET /v3/volumes/:id/metadata/:key":    {afterLookup, []string{"volume:get", "volume:get_volume_metadata"}},
	"PUT /v3/volumes/:id/metadata/:key":    {afterLookup, []string{"volume:get", "volume:update_volume_metadata"}},
	"DELETE /v3/volumes/:id/metadata/:key": {afterLookup, []string{"volume:get", "volume:get_volume_metadata", "volume:delete_volume_metadata"}},

	"GET /v3/snapshots":                      {before, []string{"volume:get_all_snapshots"}},
	"GET /v3/snapshots/detail":               {before, []string{"volume:get_all_snapshots"}},
	"POST /v3/snapshots":                     {afterLookup, []string{"volume:get", "volume:create_snapshot"}},
	"GET /v3/snapshots/:id":                  {afterLookup, []string{"volume:get_snapshot"}},
	"PUT /v3/snapshots/:id":                  {afterLookup, []string{"volume:get_snapshot", "volume:update_snapshot"}},
	"DELETE /v3/snapshots/:id":               {afterLookup, []string{"volume:get_snapshot", "volume:delete_snapshot"}},
	"GET /v3/snapshots/:id/metadata":         {afterLookup, []string{"volume:get_snapshot", "volume:get_snapshot_metadata"}},
	"POST /v3/snapshots/:id/metadata":        {afterLookup, []string{"volume:get_snapshot", "volume:update_snapshot_metadata"}},
	"PUT /v3/snapshots/:id/metadata":         {afterLookup, []string{"volume:get_snapshot", "volume:update_snapshot_metadata"}},
	"GET /v3/snapshots/:id/metadata/:key":    {afterLookup, []string{"volume:get_snapshot", "volume:get_snapshot_metadata"}},
	"PUT /v3/snapshots/:id/metadata/:key":    {afterLookup, []string{"volume:get_snapshot", "volume:update_snapshot_metadata"}},
	"DELETE /v3/snapshots/:id/metadata/:key": {afterLookup, []string{"volume:get_snapshot", "volume:get_snapshot_metadata", "volume:delete_snapshot_metadata"}},

	"GET /v3/types":                           {before, []string{"volume_extension:type_get_all"}},
	"GET /v3/types/default":                   {afterLookup, []string{"volume_extension:type_get"}},
	"POST /v3/types":                          {before, []string{"volume_extension:type_create"}},
	"GET /v3/types/:id":                       {afterLookup, []string{"volume_extension:type_get"}},
	"PUT /v3/types/:id":                       {before, []string{"volume_extension:type_update"}},
	"DELETE /v3/types/:id":                    {before, []string{"volume_extension:type_delete"}},
	"GET /v3/types/:id/os-volume-type-access": {before, []string{"volume_extension:volume_type_access:get_all_for_type"}},
	"GET /v3/types/:id/extra_specs":           {before, []string{"volume_extension:types_extra_specs:index"}},
	"POST /v3/types/:id/extra_specs":          {before, []string{"volume_extension:types_extra_specs:create"}},
	"GET /v3/types/:id/extra_specs/:key":      {before, []string{"volume_extension:types_extra_specs:show"}},
	"PUT /v3/types/:id/extra_specs/:key":      {before, []string{"volume_extension:types_extra_specs:update"}},
	"DELETE /v3/types/:id/extra_specs/:key":   {afterLookup, []string{"volume_extension:types_extra_specs:delete"}},

	"GET /v3/os-volume-transfer":             {before, []string{"volume:get_all_transfers"}},
	"GET /v3/os-volume-transfer/detail":      {before, []string{"volume:get_all_transfers"}},
	"POST /v3/os-volume-transfer":            {afterLookup, []string{"volume:create_transfer"}},
	"GET /v3/os-volume-transfer/:id":         {before, []string{"volume:get_transfer"}},
	"POST /v3/os-volume-transfer/:id/accept": {before, []string{"volume:accept_transfer"}},
	"DELETE /v3/os-volume-transfer/:id":      {afterLookup, []string{"volume:delete_transfer"}},

	"GET /v3/groups":        {before, []string{"group:get_all"}},
	"GET /v3/groups/detail": {before, []string{"group:get_all"}},
	"POST /v3/groups":       {before, []string{"group:create"}},
	"GET /v3/groups/:id":    {afterLookup, []string{"group:get"}},
	"PUT /v3/groups/:id":    {afterLookup, []string{"group:get", "group:update"}},
	"DELETE /v3/groups/:id": {afterLookup, []string{"group:get", "group:delete"}},

	"GET /v3/qos-specs":        {before, []string{"volume_extension:qos_specs_manage:get_all"}},
	"POST /v3/qos-specs":       {before, []string{"volume_extension:qos_specs_manage:create"}},
	"GET /v3/qos-specs/:id":    {before, []string{"volume_extension:qos_specs_manage:get"}},
	"PUT /v3/qos-specs/:id":    {before, []string{"volume_extension:qos_specs_manage:update"}},
	"DELETE /v3/qos-specs/:id": {before, []string{"volume_extension:qos_specs_manage:delete"}},

	"GET /v3/backups":              {before, []string{"backup:get_all"}},
	"GET /v3/backups/detail":       {before, []string{"backup:get_all"}},
	"POST /v3/backups":             {afterLookup, []string{"volume:get", "backup:create"}},
	"GET /v3/backups/:id":          {afterLookup, []string{"backup:get"}},
	"DELETE /v3/backups/:id":       {afterLookup, []string{"backup:get", "backup:delete"}},
	"POST /v3/backups/:id/restore": {afterLookup, []string{"backup:get", "backup:restore"}},

	"POST /v3/os-volume-manage":   {before, []string{"volume_extension:volume_manage"}},
	"GET /v3/manageable_volumes":  {before, []string{"volume_extension:list_manageable"}},
	"POST /v3/os-snapshot-manage": {afterLookup, []string{"volume:get", "snapshot_extension:snapshot_manage"}},

	"GET /v3/os-quota-sets/:id":          {before, []string{"volume_extension:quotas:show"}},
	"GET /v3/os-quota-sets/:id/defaults": {before, []string{"volume_extension:quotas:show"}},
	"PUT /v3/os-quota-sets/:id":          {before, []string{"volume_extension:quotas:update"}},
	"DELETE /v3/os-quota-sets/:id":       {before, []string{"volume_extension:quotas:delete"}},

	"GET /v3/limits":               {unenforced, nil},
	"GET /v3/os-services":          {before, []string{"volume_extension:services:index"}},
	"GET /v3/extensions":           {unenforced, nil},
	"GET /v3/os-availability-zone": {unenforced, nil},
}

// cinderActions is the contract's action tables, by action route (path without /:project_id) and key.
var cinderActions = map[string]map[string][]string{
	"/v3/volumes/:id/action": {
		"os-attach":               {"volume:get", "volume_extension:volume_actions:attach"},
		"os-detach":               {"volume:get", "volume_extension:volume_actions:detach"},
		"os-extend":               {"volume:get", "volume:extend"},
		"os-retype":               {"volume:get", "volume:retype"},
		"os-unmanage":             {"volume:get", "volume_extension:volume_unmanage"},
		"os-update_readonly_flag": {"volume:get", "volume:update_readonly_flag"},
		"os-set_image_metadata":   {"volume_extension:volume_image_metadata:set", "volume:get", "volume:update_volume_metadata"},
		"os-unset_image_metadata": {"volume_extension:volume_image_metadata:remove", "volume:get", "volume:get_volume_metadata", "volume:delete_volume_metadata"},
		"os-reimage":              {"volume:get", "volume:reimage"},
		"os-force_detach":         {"volume:get", "volume_extension:volume_admin_actions:force_detach"},
		"os-reset_status":         {"volume_extension:volume_admin_actions:reset_status"},
		"os-set_bootable":         {"volume:get", "volume:update"},
	},
	"/v3/snapshots/:id/action": {
		"os-reset_status": {"volume_extension:snapshot_admin_actions:reset_status"},
	},
	"/v3/types/:id/action": {
		"addProjectAccess":    {"volume_extension:volume_type_access:addProjectAccess"},
		"removeProjectAccess": {"volume_extension:volume_type_access:removeProjectAccess"},
	},
	// No backup action is served: restore is POST /v3/backups/{id}/restore (FR-013).
	"/v3/backups/:id/action": {},
}

// The fixtures, in project polP, restored before every request.
const (
	polP     = "03900000-0000-4000-8000-000000000001" // the callers' project
	polU     = seededUserID                           // the caller
	polVol   = "03900000-0000-4000-8000-000000000010"
	polXVol  = "03900000-0000-4000-8000-000000000011" // the volume awaiting transfer
	polSnap  = "03900000-0000-4000-8000-000000000020"
	polBack  = "03900000-0000-4000-8000-000000000030"
	polXfer  = "03900000-0000-4000-8000-000000000040"
	polType  = "03900000-0000-4000-8000-000000000050"
	polQoS   = "03900000-0000-4000-8000-000000000060"
	polGroup = "03900000-0000-4000-8000-000000000070"
	polImage = "03900000-0000-4000-8000-000000000080"
	polGone  = "03900000-0000-4000-8000-0000000000ff" // an id nothing has
)

func normalised(path string) string { return strings.Replace(path, "/v3/:project_id", "/v3", 1) }

// cinderChain is the rules a case meets, from the contract tables; ok is false for a case the
// contract does not list.
func cinderChain(c policytest.Case) (row cinderRow, ok bool) {
	p := normalised(c.Path)
	if c.Action != "" {
		rules, ok := cinderActions[p][c.Action]
		return cinderRow{afterLookup, rules}, ok
	}
	row, ok = cinderRoutes[c.Method+" "+p]
	return row, ok
}

// passes reports whether a caller of polP passes a persona on a polP resource. owner is any role on
// the target's project, which every caller of polP holds.
func passes(caller policytest.Caller, persona string) bool {
	switch persona {
	case "any", "owner":
		return true
	case "reader", "member", "admin":
		return slices.Contains(caller.Roles, persona)
	}
	panic("unknown persona " + persona)
}

// cinderRefusal is the contract's answer for a case: the first rule the caller fails, as 404 for
// volume:get (upstream turns it into VolumeNotFound) and 403 naming it otherwise.
func cinderRefusal(c policytest.Case, caller policytest.Caller, entry string) *policytest.Refusal {
	row, _ := cinderChain(c)
	return chainRefusal(row.rules, caller, entry)
}

// chainRefusal is the contract's answer for a caller meeting rules in order.
func chainRefusal(rules []string, caller policytest.Caller, entry string) *policytest.Refusal {
	for _, rule := range rules {
		p := cinderRules[rule]
		persona := p.actual
		if entry == apiversion.Previous {
			persona = p.previous
		}
		if passes(caller, persona) {
			continue
		}
		if rule == "volume:get" {
			return &policytest.Refusal{Status: http.StatusNotFound, Body: "Volume " + polVol + " could not be found."}
		}
		return &policytest.Refusal{Status: http.StatusForbidden, Body: `"Policy doesn't allow ` + rule + ` to be performed."`}
	}
	return nil
}

// cinderParams are the fixture ids a case's path names.
func cinderParams(c policytest.Case) map[string]string {
	p := normalised(c.Path)
	params := map[string]string{"project_id": polP, "key": "k"}
	switch {
	case strings.HasPrefix(p, "/v3/volumes/"):
		params["id"] = polVol
	case strings.HasPrefix(p, "/v3/snapshots/"):
		params["id"] = polSnap
	case strings.HasPrefix(p, "/v3/backups/"):
		params["id"] = polBack
	case strings.HasPrefix(p, "/v3/os-volume-transfer/"):
		params["id"] = polXfer
	case strings.HasPrefix(p, "/v3/types/"):
		params["id"] = polType
	case strings.HasPrefix(p, "/v3/qos-specs/"):
		params["id"] = polQoS
	case strings.HasPrefix(p, "/v3/groups/"):
		params["id"] = polGroup
	case strings.HasPrefix(p, "/v3/os-quota-sets/"):
		params["id"] = polP
	}
	return params
}

// cinderBodies are valid request bodies, so a refused caller reaches the policy rather than a body
// check upstream runs first.
var cinderBodies = map[string]string{
	"POST /v3/volumes":                       `{"volume": {"size": 1}}`,
	"PUT /v3/volumes/:id":                    `{"volume": {"name": "spec039-renamed"}}`,
	"POST /v3/volumes/:id/metadata":          `{"metadata": {"k2": "v2"}}`,
	"PUT /v3/volumes/:id/metadata/:key":      `{"meta": {"k": "v2"}}`,
	"POST /v3/snapshots":                     `{"snapshot": {"volume_id": "` + polVol + `", "force": true}}`,
	"PUT /v3/snapshots/:id":                  `{"snapshot": {"name": "spec039-renamed"}}`,
	"POST /v3/snapshots/:id/metadata":        `{"metadata": {"k2": "v2"}}`,
	"PUT /v3/snapshots/:id/metadata":         `{"metadata": {"k2": "v2"}}`,
	"PUT /v3/snapshots/:id/metadata/:key":    `{"meta": {"k": "v2"}}`,
	"POST /v3/types":                         `{"volume_type": {"name": "spec039-created"}}`,
	"PUT /v3/types/:id":                      `{"volume_type": {"description": "d"}}`,
	"POST /v3/types/:id/extra_specs":         `{"extra_specs": {"k2": "v2"}}`,
	"PUT /v3/types/:id/extra_specs/:key":     `{"k": "v2"}`,
	"POST /v3/os-volume-transfer":            `{"transfer": {"volume_id": "` + polVol + `"}}`,
	"POST /v3/os-volume-transfer/:id/accept": `{"accept": {"auth_key": "spec039-key"}}`,
	"POST /v3/groups":                        `{"group": {"group_type": "default", "volume_types": ["` + polType + `"]}}`,
	"PUT /v3/groups/:id":                     `{"group": {"name": "spec039-renamed"}}`,
	"POST /v3/qos-specs":                     `{"qos_specs": {"name": "spec039-created"}}`,
	"PUT /v3/qos-specs/:id":                  `{"qos_specs": {"k": "v"}}`,
	"POST /v3/backups":                       `{"backup": {"volume_id": "` + polVol + `"}}`,
	"POST /v3/backups/:id/restore":           `{"restore": {"volume_id": "` + polVol + `"}}`,
	"POST /v3/os-volume-manage":              `{"volume": {"host": "h", "ref": {"source-name": "spec039"}}}`,
	"POST /v3/os-snapshot-manage":            `{"snapshot": {"volume_id": "` + polVol + `", "ref": {"source-name": "spec039"}}}`,
	"PUT /v3/os-quota-sets/:id":              `{"quota_set": {"volumes": 20}}`,
}

var cinderActionBodies = map[string]string{
	"os-attach":               `{"os-attach": {"instance_uuid": "03900000-0000-4000-8000-000000000090", "mountpoint": "/dev/vdb"}}`,
	"os-detach":               `{"os-detach": {}}`,
	"os-extend":               `{"os-extend": {"new_size": 2}}`,
	"os-retype":               `{"os-retype": {"new_type": "` + polType + `"}}`,
	"os-unmanage":             `{"os-unmanage": {}}`,
	"os-update_readonly_flag": `{"os-update_readonly_flag": {"readonly": true}}`,
	"os-set_image_metadata":   `{"os-set_image_metadata": {"metadata": {"k": "v"}}}`,
	"os-unset_image_metadata": `{"os-unset_image_metadata": {"key": "k"}}`,
	"os-reimage":              `{"os-reimage": {"image_id": "` + polImage + `"}}`,
	"os-force_detach":         `{"os-force_detach": {}}`,
	"os-reset_status":         `{"os-reset_status": {"status": "available"}}`,
	"os-set_bootable":         `{"os-set_bootable": {"bootable": true}}`,
	"addProjectAccess":        `{"addProjectAccess": {"project": "` + polP + `"}}`,
	"removeProjectAccess":     `{"removeProjectAccess": {"project": "` + polP + `"}}`,
}

func cinderBody(c policytest.Case) string {
	if c.Action != "" {
		return cinderActionBodies[c.Action]
	}
	return cinderBodies[c.Method+" "+normalised(c.Path)]
}

// seedPolicyFixtures restores polP's fixtures: everything of polP removed, then one resource per family.
func seedPolicyFixtures(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{"DELETE FROM volume_metadata WHERE volume_id IN (SELECT id FROM volumes WHERE project_id = $1)", []any{polP}},
		{"DELETE FROM snapshot_metadata WHERE snapshot_id IN (SELECT id FROM snapshots WHERE project_id = $1)", []any{polP}},
		{"DELETE FROM volume_attachments WHERE volume_id IN (SELECT id FROM volumes WHERE project_id = $1)", []any{polP}},
		{"DELETE FROM volume_transfers WHERE source_project_id = $1 OR destination_project_id = $1", []any{polP}},
		{"DELETE FROM volume_backups WHERE project_id = $1", []any{polP}},
		{"DELETE FROM snapshots WHERE project_id = $1", []any{polP}},
		{"DELETE FROM volumes WHERE project_id = $1", []any{polP}},
		{"DELETE FROM volume_groups WHERE project_id = $1", []any{polP}},
		{"DELETE FROM volume_type_access WHERE volume_type_id = $1 OR project_id = $2", []any{polType, polP}},
		{"DELETE FROM volume_types WHERE id = $1 OR name LIKE 'spec039-%'", []any{polType}},
		{"DELETE FROM qos_specs WHERE id = $1 OR name LIKE 'spec039-%'", []any{polQoS}},
		{"DELETE FROM cinder_quotas WHERE project_id = $1", []any{polP}},
		{"DELETE FROM images WHERE id = $1", []any{polImage}},
		{`INSERT INTO images (id, name, project_id, status, visibility, disk_format, container_format, size_bytes)
		  VALUES ($1, 'spec039-image', $2, 'active', 'public', 'raw', 'bare', 1024)`, []any{polImage, polP}},
		{"INSERT INTO volume_types (id, name, is_public, extra_specs) VALUES ($1, 'spec039-type', true, $2)",
			[]any{polType, map[string]string{"k": "v", "multiattach": "<is> True"}}}, // k: sensitive; multiattach: user-visible
		{"INSERT INTO qos_specs (id, name, project_id) VALUES ($1, 'spec039-qos', $2)", []any{polQoS, polP}},
		{`INSERT INTO volumes (id, name, project_id, user_id, size_gb, status, volume_type)
		  VALUES ($1, 'spec039-vol', $2, $3, 1, 'available', 'spec039-type')`, []any{polVol, polP, polU}},
		{`INSERT INTO volumes (id, name, project_id, user_id, size_gb, status, volume_type)
		  VALUES ($1, 'spec039-xvol', $2, $3, 1, 'awaiting-transfer', 'spec039-type')`, []any{polXVol, polP, polU}},
		{"INSERT INTO volume_metadata (volume_id, meta_key, meta_value) VALUES ($1, 'k', 'v')", []any{polVol}},
		{`INSERT INTO snapshots (id, name, volume_id, project_id, size_gb, status)
		  VALUES ($1, 'spec039-snap', $2, $3, 1, 'available')`, []any{polSnap, polVol, polP}},
		{"INSERT INTO snapshot_metadata (snapshot_id, meta_key, meta_value) VALUES ($1, 'k', 'v')", []any{polSnap}},
		{`INSERT INTO volume_backups (id, project_id, volume_id, name, status, size_gb)
		  VALUES ($1, $2, $3, 'spec039-backup', 'available', 1)`, []any{polBack, polP, polVol}},
		{`INSERT INTO volume_transfers (id, volume_id, name, source_project_id, auth_key)
		  VALUES ($1, $2, 'spec039-xfer', $3, 'spec039-key')`, []any{polXfer, polXVol, polP}},
		{`INSERT INTO volume_groups (id, project_id, name, status, group_type)
		  VALUES ($1, $2, 'spec039-group', 'available', 'default')`, []any{polGroup, polP}},
	} {
		if _, err := testPool.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("seed %q: %v", s.sql, err)
		}
	}
}

// seedPolicyProject creates polP for the test and removes it, and everything of it, at the end.
func seedPolicyProject(t *testing.T) {
	t.Helper()
	if _, err := testPool.Exec(context.Background(),
		"INSERT INTO projects (id, name, description, enabled, domain_id) VALUES ($1, 'spec039-cinder', '', true, '00000000-0000-0000-0000-000000000100') ON CONFLICT (id) DO NOTHING",
		polP); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	t.Cleanup(func() {
		seedPolicyFixtures(t)
		for _, s := range []string{
			"DELETE FROM volume_metadata WHERE volume_id IN (SELECT id FROM volumes WHERE project_id = $1)",
			"DELETE FROM snapshot_metadata WHERE snapshot_id IN (SELECT id FROM snapshots WHERE project_id = $1)",
			"DELETE FROM volume_transfers WHERE source_project_id = $1",
			"DELETE FROM volume_backups WHERE project_id = $1",
			"DELETE FROM snapshots WHERE project_id = $1",
			"DELETE FROM volumes WHERE project_id = $1",
			"DELETE FROM volume_groups WHERE project_id = $1",
			"DELETE FROM qos_specs WHERE project_id = $1",
			"DELETE FROM images WHERE project_id = $1",
			"DELETE FROM volume_type_access WHERE project_id = $1",
		} {
			if _, err := testPool.Exec(context.Background(), s, polP); err != nil {
				t.Errorf("cleanup %q: %v", s, err)
			}
		}
		if _, err := testPool.Exec(context.Background(), "DELETE FROM volume_types WHERE id = $1 OR name LIKE 'spec039-%'", polType); err != nil {
			t.Errorf("cleanup types: %v", err)
		}
		if _, err := testPool.Exec(context.Background(), "DELETE FROM projects WHERE id = $1", polP); err != nil {
			t.Errorf("cleanup project: %v", err)
		}
	})
}

// policyEngine is Block Storage's router for an entry, as production builds it, behind the test
// auth stand-in.
func policyEngine(t *testing.T, rel apiversion.Release) (*Service, *gin.Engine) {
	t.Helper()
	svc := NewService(testPool, rel, "stub", "", "", reservation.NewOwner(testPool, testNodeName))
	return svc, cinderRouter(svc)
}

func authenticateCaller(req *http.Request, c policytest.Caller) {
	req.Header.Set("X-Test-Project", polP)
	req.Header.Set("X-Test-User", polU)
	req.Header.Set("X-Test-Roles", strings.Join(c.Roles, ","))
}

// cinderCases are the routes the engine serves, each action route expanded
// into the contract's keys, with the contract's When and last rule. Built from what is served and
// what the contract says, not from the record under test.
func cinderCases(t *testing.T, engine *gin.Engine) []policytest.Case {
	t.Helper()
	var cases []policytest.Case
	for _, r := range engine.Routes() {
		if keys, ok := cinderActions[normalised(r.Path)]; ok && r.Method == http.MethodPost {
			for _, key := range slices.Sorted(maps.Keys(keys)) {
				cases = append(cases, policytest.Case{Method: r.Method, Path: r.Path, Action: key, When: afterLookup})
			}
			continue
		}
		c := policytest.Case{Method: r.Method, Path: r.Path}
		row, ok := cinderChain(c)
		if !ok {
			t.Errorf("%s: served, but the contract lists no row for it", c.Name())
			continue
		}
		c.When = row.when
		cases = append(cases, c)
	}
	return cases
}

// TestCinderRouteRecord: the engine serves exactly the recorded routes, every case has a contract
// row with the recorded When, and every contract row is served.
func TestCinderRouteRecord(t *testing.T) {
	svc, engine := policyEngine(t, testRelease)
	record := svc.RouteRecord()
	policytest.CompareRoutes(t, engine, record)

	listed := map[string]bool{}
	for _, c := range policytest.Expand(record) {
		row, ok := cinderChain(c)
		if !ok {
			t.Errorf("%s: served, but the contract lists no row for it", c.Name())
			continue
		}
		if c.Action == "" && c.When != row.when {
			t.Errorf("%s: recorded %s; the contract checks it %s", c.Name(), c.When, row.when)
		}
		if len(row.rules) > 0 && !slices.Contains(row.rules, c.Rule.Name) {
			t.Errorf("%s: recorded rule %q; the contract checks %v", c.Name(), c.Rule.Name, row.rules)
		}
		key := c.Method + " " + normalised(c.Path)
		if c.Action != "" {
			key = normalised(c.Path) + " " + c.Action
		}
		listed[key] = true
	}
	for key := range cinderRoutes {
		if !listed[key] {
			t.Errorf("contract row %s is not served", key)
		}
	}
	for path, keys := range cinderActions {
		for key := range keys {
			if !listed[path+" "+key] {
				t.Errorf("contract action %s %s is not served", path, key)
			}
		}
	}
}

// TestCinderRoutePersonas: every case as every caller under both releases answers the contract's
// verdict (FR-005, FR-008, FR-009, FR-010, FR-011).
func TestCinderRoutePersonas(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	_, engine := policyEngine(t, testRelease)
	policytest.Suite{
		Engine: func(t *testing.T, rel apiversion.Release) *gin.Engine {
			_, e := policyEngine(t, rel)
			return e
		},
		Authenticate: authenticateCaller,
		Params:       cinderParams,
		Body:         cinderBody,
		Seed:         seedPolicyFixtures,
		Refusal:      cinderRefusal,
		RefusalText:  "Policy doesn't allow",
	}.Run(t, cinderCases(t, engine))
}

// TestCinderBeforeRulesRefuseUnknownIDs: a rule checked before the lookup refuses a caller who fails
// it even for an id that does not exist — the 403, never a 404 (contract *Refusal shape and order*).
func TestCinderBeforeRulesRefuseUnknownIDs(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	seedPolicyFixtures(t)
	_, engine := policyEngine(t, testRelease)
	reader := policytest.Callers[0]
	for _, c := range cinderCases(t, engine) {
		if c.When != common.Before || !strings.Contains(c.Path, ":id") {
			continue
		}
		want := cinderRefusal(c, reader, apiversion.Actual)
		if want == nil {
			continue
		}
		params := cinderParams(c)
		params["id"] = polGone
		body := cinderBody(c)
		code, got := doReq(engine, c.Method, policytest.URL(c.Path, params), body, map[string]string{
			"X-Test-Project": polP, "X-Test-User": polU, "X-Test-Roles": "reader",
		})
		if code != want.Status || !strings.Contains(got, want.Body) {
			t.Errorf("%s for an unknown id as a reader: %d %s; want %d containing %s", c.Name(), code, got, want.Status, want.Body)
		}
	}
}

// TestCinderBodyChosenRulePersonas: where the body or the volume's status picks the rule (contract
// *Volumes*, *Volume actions*), every caller under both releases meets that rule — a create naming an
// image, as imageRef or as its alias image_id, volume:create_from_image (volume/api.py:240-243); an
// extend of an in-use volume volume:extend_attached_volume (api/contrib/volume_actions.py:283-287).
func TestCinderBodyChosenRulePersonas(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	create := policytest.Case{Method: http.MethodPost, Path: "/v3/volumes", When: afterLookup}
	extend := policytest.Case{Method: http.MethodPost, Path: "/v3/volumes/:id/action", Action: "os-extend", When: afterLookup}
	inUse := func(t *testing.T) {
		seedPolicyFixtures(t)
		if _, err := testPool.Exec(context.Background(), "UPDATE volumes SET status = 'in-use' WHERE id = $1", polVol); err != nil {
			t.Fatalf("mark the volume in-use: %v", err)
		}
	}
	for _, v := range []struct {
		name  string
		c     policytest.Case
		body  string
		seed  func(t *testing.T)
		rules []string
	}{
		{"create from imageRef", create, `{"volume": {"size": 1, "imageRef": "` + polImage + `"}}`, seedPolicyFixtures,
			[]string{"volume:create_from_image"}},
		{"create from image_id", create, `{"volume": {"size": 1, "image_id": "` + polImage + `"}}`, seedPolicyFixtures,
			[]string{"volume:create_from_image"}},
		{"extend in-use", extend, cinderActionBodies["os-extend"], inUse,
			[]string{"volume:get", "volume:extend_attached_volume"}},
	} {
		t.Run(v.name, func(t *testing.T) {
			policytest.Suite{
				Engine: func(t *testing.T, rel apiversion.Release) *gin.Engine {
					_, e := policyEngine(t, rel)
					return e
				},
				Authenticate: authenticateCaller,
				Params:       cinderParams,
				Body:         func(policytest.Case) string { return v.body },
				Seed:         v.seed,
				Refusal: func(_ policytest.Case, caller policytest.Caller, entry string) *policytest.Refusal {
					return chainRefusal(v.rules, caller, entry)
				},
				RefusalText: "Policy doesn't allow",
			}.Run(t, []policytest.Case{v.c})
		})
	}
}
