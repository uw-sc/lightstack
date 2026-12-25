package cinder

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/cobaltcore-dev/lightstack/pkg/storage"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// volumeBacking is the block storage volumes and snapshots are created on —
// storage.CephClient, which serves every storage mode. An interface so tests can stand
// in a store that fails or takes its time.
type volumeBacking interface {
	CreateVolume(ctx context.Context, volumeID string, sizeGB int) error
	CreateVolumeFromImage(ctx context.Context, volumeID, imageRawPath string, sizeGB int) error
	DeleteVolume(ctx context.Context, volumeID string) error
	CreateSnapshot(ctx context.Context, volumeID, snapshotID string) error
	DeleteSnapshot(ctx context.Context, volumeID, snapshotID string) error
}

// Service handles Cinder API endpoints
type Service struct {
	pool       database.DB
	release    apiversion.Release // the OpenStack release the API presents (SPEC-036)
	mode       string
	cephPool   string
	cephConf   string
	cephClient volumeBacking
	// owner is this process as the owner of its reservations: volumes and snapshots in
	// creating record its node (reserved_by) and id (reserved_owner), so the sweep reclaims a
	// stopped owner's creates but never a live sibling's that shares the node (FR-033).
	owner *reservation.Owner
	// creates holds the volumes and snapshots a request of this process is creating, from before
	// its reservation until it returns, so the sweep tells a live create from one whose own undo
	// failed (SweepInterruptedReservations, SPEC-039 FR-015a).
	creates reservation.Holds
	// fetchImageBase puts an image's raw base on this node before a local create-from-image
	// reads it; the image store's EnsureLocalBase once SetImageStore has run, nil before.
	fetchImageBase func(ctx context.Context, imageID, expectedChecksum string) (string, error)
	// enforcer evaluates upstream's rules, read through the entry's enforce_new_defaults (SPEC-039
	// R6); routes is the route record RegisterRoutes builds, every route with its rule (policy.go).
	enforcer common.Enforcer
	routes   *common.Router
}

// NewService creates a new Cinder service. release is the OpenStack release the API presents
// (SPEC-036); the version documents read it. owner is the process's reservation owner, shared with
// the other services that reserve (internal/reservation).
func NewService(pool database.DB, release apiversion.Release, mode, cephPool, cephConf string, owner *reservation.Owner) *Service {
	return &Service{
		pool:       pool,
		release:    release,
		mode:       mode,
		cephPool:   cephPool,
		cephConf:   cephConf,
		cephClient: storage.NewCephClient(mode, cephPool, cephConf),
		owner:      owner,
		enforcer:   newEnforcer(release.BlockStorage.EnforceNewDefaults),
	}
}

// RegisterRoutes registers Block Storage's routes, each with the upstream rule its contract names and
// when it is checked (contracts/block-storage-policy.md, SPEC-039 R4): before the handler, or by the
// handler after its lookup, or never.
func (svc *Service) RegisterRoutes(r *gin.RouterGroup) {
	p := common.Routes(r, svc.enforcer)
	svc.routes = p
	const (
		before      = common.Before
		afterLookup = common.AfterLookup
		unenforced  = common.Unenforced
	)
	none := common.Rule{}

	// Version discovery (no auth required)
	p.GET("/", none, unenforced, svc.GetVersions)
	p.GET("/v3", none, unenforced, svc.GetVersionV3)

	// Limits: never refused; limits_extension:used_limits shapes the body (GetLimits).
	p.GET("/v3/limits", none, unenforced, svc.GetLimitsNoProject)

	// Volume transfers without project_id (extracts from token).
	p.GET("/v3/os-volume-transfer", ruleGetAllTransfers, before, svc.ListVolumeTransfersNoProject)
	p.GET("/v3/os-volume-transfer/detail", ruleGetAllTransfers, before, svc.ListVolumeTransfersNoProject)
	p.POST("/v3/os-volume-transfer", ruleCreateTransfer, afterLookup, svc.CreateVolumeTransfer)
	p.GET("/v3/os-volume-transfer/:id", ruleGetTransfer, before, svc.GetVolumeTransfer)
	p.POST("/v3/os-volume-transfer/:id/accept", ruleAcceptTransfer, before, svc.AcceptVolumeTransfer)
	p.DELETE("/v3/os-volume-transfer/:id", ruleDeleteTransfer, afterLookup, svc.DeleteVolumeTransfer)

	// Volumes operations without project_id (extracts from token)
	p.POST("/v3/volumes", ruleVolumeCreate, afterLookup, svc.CreateVolume)
	p.GET("/v3/volumes", ruleVolumeGetAll, before, svc.ListVolumes)
	p.GET("/v3/volumes/detail", ruleVolumeGetAll, before, svc.ListVolumesDetail)
	p.GET("/v3/volumes/:id", ruleVolumeGet, afterLookup, svc.GetVolume)
	p.PUT("/v3/volumes/:id", ruleVolumeUpdate, afterLookup, svc.UpdateVolume)
	p.DELETE("/v3/volumes/:id", ruleVolumeDelete, afterLookup, svc.DeleteVolume)
	p.POSTActions("/v3/volumes/:id/action", volumeActions, svc.VolumeAction)

	// Snapshots list without project_id (extracts from token)
	p.GET("/v3/snapshots", ruleGetAllSnapshots, before, svc.ListSnapshots)
	p.GET("/v3/snapshots/detail", ruleGetAllSnapshots, before, svc.ListSnapshotsDetail)
	p.POST("/v3/snapshots", ruleCreateSnapshot, afterLookup, svc.CreateSnapshot)
	p.GET("/v3/snapshots/:id", ruleGetSnapshot, afterLookup, svc.GetSnapshot)
	p.PUT("/v3/snapshots/:id", ruleUpdateSnapshot, afterLookup, svc.UpdateSnapshot)
	p.DELETE("/v3/snapshots/:id", ruleDeleteSnapshot, afterLookup, svc.DeleteSnapshot)
	p.POSTActions("/v3/snapshots/:id/action", snapshotActions, svc.SnapshotAction)

	// Volume types without project_id (extracts from token)
	p.GET("/v3/types", ruleTypeGetAll, before, svc.ListVolumeTypes)
	p.GET("/v3/types/default", ruleTypeGet, afterLookup, svc.GetDefaultVolumeType)
	p.POST("/v3/types", ruleTypeCreate, before, svc.CreateVolumeType)
	p.GET("/v3/types/:id", ruleTypeGet, afterLookup, svc.GetVolumeType)
	p.PUT("/v3/types/:id", ruleTypeUpdate, before, svc.UpdateVolumeType)
	p.DELETE("/v3/types/:id", ruleTypeDelete, before, svc.DeleteVolumeType)
	p.POSTActions("/v3/types/:id/action", volumeTypeActions, svc.VolumeTypeAction)
	p.GET("/v3/types/:id/os-volume-type-access", ruleTypeAccessForType, before, svc.ListVolumeTypeAccess)
	p.GET("/v3/types/:id/extra_specs", ruleExtraSpecsIndex, before, svc.ListVolumeTypeExtraSpecs)
	p.POST("/v3/types/:id/extra_specs", ruleExtraSpecsCreate, before, svc.CreateVolumeTypeExtraSpecs)
	p.GET("/v3/types/:id/extra_specs/:key", ruleExtraSpecsShow, before, svc.GetVolumeTypeExtraSpecKey)
	p.PUT("/v3/types/:id/extra_specs/:key", ruleExtraSpecsUpdate, before, svc.UpdateVolumeTypeExtraSpecKey)
	p.DELETE("/v3/types/:id/extra_specs/:key", ruleExtraSpecsDelete, afterLookup, svc.DeleteVolumeTypeExtraSpecKey)

	// Volume groups without project_id (extracts from token).
	//
	// `groups/detail` is what python-cinderclient requests for
	// groups.list(detailed=True), and therefore what Horizon reaches through
	// api.cinder.group_list. It MUST be registered — when only `groups/:id` existed, gin
	// matched the request as a group literally named "detail" and GetGroup 500'd, which
	// aborted Horizon's Create Volume modal and made the button look inert.
	//
	// Registration *order* is irrelevant: gin's tree splices a static child ahead of an
	// existing wildcard at the same level, so the static route wins however it is added
	// (verified against the vendored gin v1.12.0 in both orders). Only presence matters.
	// What does panic is reusing a *different* param name at a position already claimed by
	// one — ":tenant_id" beside an existing ":id" — which is why every route here says :id.
	//
	// Both views share ListGroups: Lightstack's group objects already carry every field it
	// models, so the detailed view has nothing extra to add.
	p.GET("/v3/groups", ruleGroupGetAll, before, svc.ListGroups)
	p.GET("/v3/groups/detail", ruleGroupGetAll, before, svc.ListGroups)
	p.POST("/v3/groups", ruleGroupCreate, before, svc.CreateGroup)
	p.GET("/v3/groups/:id", ruleGroupGet, afterLookup, svc.GetGroup)
	p.PUT("/v3/groups/:id", ruleGroupUpdate, afterLookup, svc.UpdateGroup)
	p.DELETE("/v3/groups/:id", ruleGroupDelete, afterLookup, svc.DeleteGroup)

	// QoS Specs without project_id (extracts from token)
	p.GET("/v3/qos-specs", ruleQoSGetAll, before, svc.ListQoSSpecs)
	p.POST("/v3/qos-specs", ruleQoSCreate, before, svc.CreateQoSSpec)
	p.GET("/v3/qos-specs/:id", ruleQoSGet, before, svc.GetQoSSpec)
	p.PUT("/v3/qos-specs/:id", ruleQoSUpdate, before, svc.UpdateQoSSpec)
	p.DELETE("/v3/qos-specs/:id", ruleQoSDelete, before, svc.DeleteQoSSpec)

	// Backups without project_id (extracts from token)
	p.GET("/v3/backups", ruleBackupGetAll, before, svc.ListBackups)
	p.GET("/v3/backups/detail", ruleBackupGetAll, before, svc.ListBackupsDetail)
	p.POST("/v3/backups", ruleBackupCreate, afterLookup, svc.CreateBackup)
	p.GET("/v3/backups/:id", ruleBackupGet, afterLookup, svc.GetBackup)
	p.DELETE("/v3/backups/:id", ruleBackupDelete, afterLookup, svc.DeleteBackup)
	p.POST("/v3/backups/:id/restore", ruleBackupRestore, afterLookup, svc.RestoreBackup)
	// Upstream's backup actions are its administrators' os-reset_status and os-force_delete, which
	// Lightstack does not serve: the route answers every key as one it does not serve.
	p.POSTActions("/v3/backups/:id/action", backupActions)

	// Availability zones without project_id (extracts from token)
	p.GET("/v3/os-availability-zone", none, unenforced, svc.ListAvailabilityZones)

	// Volume/snapshot management without project_id (extracts from token).
	p.POST("/v3/os-volume-manage", ruleVolumeManage, before, svc.ManageVolume)
	p.GET("/v3/manageable_volumes", ruleListManageable, before, svc.ListManageableVolumes)
	p.POST("/v3/os-snapshot-manage", ruleSnapshotManage, afterLookup, svc.ManageSnapshot)

	// Volume metadata without project_id (extracts from token)
	p.GET("/v3/volumes/:id/metadata", ruleGetVolumeMetadata, afterLookup, svc.GetVolumeMetadata)
	p.POST("/v3/volumes/:id/metadata", ruleCreateVolumeMetadata, afterLookup, svc.SetVolumeMetadata)
	p.GET("/v3/volumes/:id/metadata/:key", ruleGetVolumeMetadata, afterLookup, svc.GetVolumeMetadataKey)
	p.PUT("/v3/volumes/:id/metadata/:key", ruleUpdateVolumeMetadata, afterLookup, svc.UpdateVolumeMetadataKey)
	p.DELETE("/v3/volumes/:id/metadata/:key", ruleDeleteVolumeMetadata, afterLookup, svc.DeleteVolumeMetadataKey)

	// Snapshot metadata without project_id (extracts from token)
	p.GET("/v3/snapshots/:id/metadata", ruleGetSnapshotMetadata, afterLookup, svc.GetSnapshotMetadata)
	p.POST("/v3/snapshots/:id/metadata", ruleUpdateSnapshotMetadata, afterLookup, svc.SetSnapshotMetadata)
	p.PUT("/v3/snapshots/:id/metadata", ruleUpdateSnapshotMetadata, afterLookup, svc.ReplaceSnapshotMetadata)
	p.GET("/v3/snapshots/:id/metadata/:key", ruleGetSnapshotMetadata, afterLookup, svc.GetSnapshotMetadataKey)
	p.PUT("/v3/snapshots/:id/metadata/:key", ruleUpdateSnapshotMetadata, afterLookup, svc.UpdateSnapshotMetadataKey)
	p.DELETE("/v3/snapshots/:id/metadata/:key", ruleDeleteSnapshotMetadata, afterLookup, svc.DeleteSnapshotMetadataKey)

	// OS services list without project_id
	p.GET("/v3/os-services", ruleServicesIndex, before, svc.ListServices)

	// API extensions (Horizon's create-volume form probes this)
	p.GET("/v3/extensions", none, unenforced, svc.ListExtensions)

	// Quotas without project_id (extracts target project from URL :id). Their rules bind to that
	// project (common.PathProjectTarget). `os-quota-sets` is upstream Cinder's spelling, and its only
	// one: Lightstack's former `quota-sets` alias is gone (SPEC-039 R7). There is deliberately no
	// `/detail` sub-resource: that is Nova's spelling, and block storage exposes usage through
	// `?usage=true` on the show route instead (see GetQuotaSet).
	q := p.On(common.PathProjectTarget)
	q.GET("/v3/os-quota-sets/:id", ruleQuotaShow, before, svc.GetQuotaSet)
	q.GET("/v3/os-quota-sets/:id/defaults", ruleQuotaShow, before, svc.GetQuotaSetDefaults)
	q.PUT("/v3/os-quota-sets/:id", ruleQuotaUpdate, before, svc.UpdateQuotaSet)
	q.DELETE("/v3/os-quota-sets/:id", ruleQuotaDelete, before, svc.DeleteQuotaSet)

	// Project-scoped forms of everything above. Cinder's canonical upstream path carries
	// the project (`/v3/{admin_project_id}/os-quota-sets/{project_id}`), and while Lightstack's
	// catalog advertises the flat `http://<host>:8776/v3`, clients that build the scoped
	// URL themselves still reach us here.
	//
	// Every resource registered flat above is therefore registered here too, deliberately:
	// leaving a resource out of the group reproduces a bug class this project has already
	// paid for twice, so the duplication is the consistent choice, not scope creep.
	//
	// The `:project_id` segment is decoration: every handler in this group reads the
	// caller's project from the token and none calls c.Param("project_id"). That is what
	// makes these routes behaviourally identical to their flat twins, and why the segment
	// cannot widen what a caller sees.
	//
	// Two distinct failure modes live here; only the second answers *wrongly*:
	//
	//   - **Absent** — no route matches, so the path gets an honest 404. Unhelpful, but
	//     truthful.
	//   - **Shadowed** — a by-identifier sibling is registered at the same level, so a
	//     literal sub-resource name matches *it* and the request is served as a lookup
	//     for a resource of that name. `GET /v3/groups/detail` did this, GetGroup 500'd,
	//     and Horizon's Create Volume modal aborted with nothing in the logs pointing at
	//     routing (cloud-storage#533 F8).
	//
	// SPEC-022 (cloud-storage#545 B2) closed the ticketed `GET /volumes` — registered as
	// POST but not GET, a 405 that surprised a client — plus the four names that were
	// shadowed here: `volumes/detail`, `snapshots/detail`, `types/default` and
	// `os-volume-transfer/detail`, each of which had a `:id` sibling at the same level and
	// so answered as a lookup for a resource literally named "detail"/"default".
	//
	// `os-volume-transfer/detail` was missed on the first pass and found later by probing
	// the whole set: this group registers `GET /os-volume-transfer/:id` below, so the
	// sibling was there all along. It is the reason to distrust a hand-derived list — the
	// probe is in TestProjectScopedSubResourcesNotShadowed.
	//
	// Thirteen routes remain absent from this group, deliberately: they are merely
	// missing, not wrong, and adding them would ship surface whose only coverage is the
	// registration guard itself (FR-016a). A later ticket should close them as a set:
	//
	//	GET/POST /backups, GET/DELETE /backups/:id, POST /backups/:id/action,
	//	POST /backups/:id/restore, GET /backups/detail, GET /os-volume-transfer,
	//	GET/POST /qos-specs, GET/PUT/DELETE /qos-specs/:id
	//
	// `PUT /volumes/:id` was on that list and has since left it: with PATCH gone it was the only
	// update a project-scoped client had no route for (SPEC-039).
	//
	// `GET /os-availability-zone` was on that list and has since left it: it is mirrored
	// into this group, because this group's own /extensions advertises the alias.
	//
	// Two notes on that list. `backups/detail` is in it and is *not* shadowed: this group
	// registers no backup route at all, so nothing swallows it. And `GET
	// /os-volume-transfer` is the same shape as the ticketed B2 defect — POST registered,
	// GET not, so it answered 405 (404 since Block Storage answers none, SPEC-039 R7) — left
	// in scope for that later ticket rather than widened into this one.
	v3 := p.Group("/v3/:project_id")
	vq := v3.On(common.PathProjectTarget)
	{
		// Volumes (create, list, get by ID, update, delete - need project_id in URL)
		v3.POST("/volumes", ruleVolumeCreate, afterLookup, svc.CreateVolume)
		v3.GET("/volumes", ruleVolumeGetAll, before, svc.ListVolumes)
		v3.GET("/volumes/detail", ruleVolumeGetAll, before, svc.ListVolumesDetail)
		v3.GET("/volumes/:id", ruleVolumeGet, afterLookup, svc.GetVolume)
		v3.PUT("/volumes/:id", ruleVolumeUpdate, afterLookup, svc.UpdateVolume)
		v3.DELETE("/volumes/:id", ruleVolumeDelete, afterLookup, svc.DeleteVolume)
		v3.POSTActions("/volumes/:id/action", volumeActions, svc.VolumeAction)

		// Volume metadata
		v3.GET("/volumes/:id/metadata", ruleGetVolumeMetadata, afterLookup, svc.GetVolumeMetadata)
		v3.POST("/volumes/:id/metadata", ruleCreateVolumeMetadata, afterLookup, svc.SetVolumeMetadata)
		v3.GET("/volumes/:id/metadata/:key", ruleGetVolumeMetadata, afterLookup, svc.GetVolumeMetadataKey)
		v3.PUT("/volumes/:id/metadata/:key", ruleUpdateVolumeMetadata, afterLookup, svc.UpdateVolumeMetadataKey)
		v3.DELETE("/volumes/:id/metadata/:key", ruleDeleteVolumeMetadata, afterLookup, svc.DeleteVolumeMetadataKey)

		// Snapshots
		v3.GET("/snapshots", ruleGetAllSnapshots, before, svc.ListSnapshots)
		v3.GET("/snapshots/detail", ruleGetAllSnapshots, before, svc.ListSnapshotsDetail)
		v3.POST("/snapshots", ruleCreateSnapshot, afterLookup, svc.CreateSnapshot)
		v3.GET("/snapshots/:id", ruleGetSnapshot, afterLookup, svc.GetSnapshot)
		v3.PUT("/snapshots/:id", ruleUpdateSnapshot, afterLookup, svc.UpdateSnapshot)
		v3.DELETE("/snapshots/:id", ruleDeleteSnapshot, afterLookup, svc.DeleteSnapshot)
		v3.POSTActions("/snapshots/:id/action", snapshotActions, svc.SnapshotAction)

		// Snapshot metadata
		v3.GET("/snapshots/:id/metadata", ruleGetSnapshotMetadata, afterLookup, svc.GetSnapshotMetadata)
		v3.POST("/snapshots/:id/metadata", ruleUpdateSnapshotMetadata, afterLookup, svc.SetSnapshotMetadata)
		v3.PUT("/snapshots/:id/metadata", ruleUpdateSnapshotMetadata, afterLookup, svc.ReplaceSnapshotMetadata)
		v3.GET("/snapshots/:id/metadata/:key", ruleGetSnapshotMetadata, afterLookup, svc.GetSnapshotMetadataKey)
		v3.PUT("/snapshots/:id/metadata/:key", ruleUpdateSnapshotMetadata, afterLookup, svc.UpdateSnapshotMetadataKey)
		v3.DELETE("/snapshots/:id/metadata/:key", ruleDeleteSnapshotMetadata, afterLookup, svc.DeleteSnapshotMetadataKey)

		// Volume types
		v3.GET("/types", ruleTypeGetAll, before, svc.ListVolumeTypes)
		v3.GET("/types/default", ruleTypeGet, afterLookup, svc.GetDefaultVolumeType)
		v3.POST("/types", ruleTypeCreate, before, svc.CreateVolumeType)
		v3.GET("/types/:id", ruleTypeGet, afterLookup, svc.GetVolumeType)
		v3.PUT("/types/:id", ruleTypeUpdate, before, svc.UpdateVolumeType)
		v3.DELETE("/types/:id", ruleTypeDelete, before, svc.DeleteVolumeType)
		v3.POSTActions("/types/:id/action", volumeTypeActions, svc.VolumeTypeAction)
		v3.GET("/types/:id/os-volume-type-access", ruleTypeAccessForType, before, svc.ListVolumeTypeAccess)
		v3.GET("/types/:id/extra_specs", ruleExtraSpecsIndex, before, svc.ListVolumeTypeExtraSpecs)
		v3.POST("/types/:id/extra_specs", ruleExtraSpecsCreate, before, svc.CreateVolumeTypeExtraSpecs)
		v3.GET("/types/:id/extra_specs/:key", ruleExtraSpecsShow, before, svc.GetVolumeTypeExtraSpecKey)
		v3.PUT("/types/:id/extra_specs/:key", ruleExtraSpecsUpdate, before, svc.UpdateVolumeTypeExtraSpecKey)
		v3.DELETE("/types/:id/extra_specs/:key", ruleExtraSpecsDelete, afterLookup, svc.DeleteVolumeTypeExtraSpecKey)

		// Limits
		v3.GET("/limits", none, unenforced, svc.GetLimits)

		// Services
		v3.GET("/os-services", ruleServicesIndex, before, svc.ListServices)

		// Volume transfers
		v3.POST("/os-volume-transfer", ruleCreateTransfer, afterLookup, svc.CreateVolumeTransfer)
		// Registered *before* the `:id` sibling reads better here, but order is not what
		// makes this work — gin prefers a static segment over a wildcard at the same
		// level. Without this route the literal `detail` bound to `:id` and answered as a
		// lookup for a transfer of that name, which is the shadowing class B2 fixed for
		// volumes/snapshots/types. The flat twin registers the
		// ListVolumeTransfersNoProject alias, which does nothing but call this handler.
		v3.GET("/os-volume-transfer/detail", ruleGetAllTransfers, before, svc.ListVolumeTransfers)
		v3.GET("/os-volume-transfer/:id", ruleGetTransfer, before, svc.GetVolumeTransfer)
		v3.POST("/os-volume-transfer/:id/accept", ruleAcceptTransfer, before, svc.AcceptVolumeTransfer)
		v3.DELETE("/os-volume-transfer/:id", ruleDeleteTransfer, afterLookup, svc.DeleteVolumeTransfer)

		// Volume/Snapshot management
		v3.POST("/os-volume-manage", ruleVolumeManage, before, svc.ManageVolume)
		v3.GET("/manageable_volumes", ruleListManageable, before, svc.ListManageableVolumes)
		v3.POST("/os-snapshot-manage", ruleSnapshotManage, afterLookup, svc.ManageSnapshot)

		// API extensions
		v3.GET("/extensions", none, unenforced, svc.ListExtensions)

		// Availability zones. Mirrored because this group's own /extensions advertises
		// `os-availability-zone`: a client resolving the project-scoped catalog URL
		// (internal/keystone/auth.go builds the volumev3 entry as .../v3/{project_id})
		// discovers the capability here and would then 404 on the path it was handed.
		// Upstream serves both forms for every resource —
		// cinder/api/v3/router.py's ProjectMapper.resource registers each one with the
		// project_id prefix and then again without it.
		v3.GET("/os-availability-zone", none, unenforced, svc.ListAvailabilityZones)

		// Volume groups. Clients that resolve a project-scoped catalog URL
		// (http://host:8776/v3/{project_id}) address these here; `detail` is
		// registered for the same reason as the flat routes above.
		v3.GET("/groups", ruleGroupGetAll, before, svc.ListGroups)
		v3.GET("/groups/detail", ruleGroupGetAll, before, svc.ListGroups)
		v3.POST("/groups", ruleGroupCreate, before, svc.CreateGroup)
		v3.GET("/groups/:id", ruleGroupGet, afterLookup, svc.GetGroup)
		v3.PUT("/groups/:id", ruleGroupUpdate, afterLookup, svc.UpdateGroup)
		v3.DELETE("/groups/:id", ruleGroupDelete, afterLookup, svc.DeleteGroup)

		// Quotas
		vq.GET("/os-quota-sets/:id", ruleQuotaShow, before, svc.GetQuotaSet)
		vq.GET("/os-quota-sets/:id/defaults", ruleQuotaShow, before, svc.GetQuotaSetDefaults)
		vq.PUT("/os-quota-sets/:id", ruleQuotaUpdate, before, svc.UpdateQuotaSet)
		vq.DELETE("/os-quota-sets/:id", ruleQuotaDelete, before, svc.DeleteQuotaSet)
	}
}

// CreateVolumeRequest represents a volume creation request
type CreateVolumeRequest struct {
	Volume struct {
		Name        string          `json:"name"`
		Size        json.RawMessage `json:"size"`
		Description string          `json:"description"`
		VolumeType  string          `json:"volume_type"`
		SnapshotID  string          `json:"snapshot_id"`
		SourceVolID string          `json:"source_volid"`
		ImageRef    string          `json:"imageRef"`
		// ImageID is upstream's alias of imageRef, which it replaces (api/v3/volumes.py:392-393).
		ImageID  string          `json:"image_id"`
		Metadata json.RawMessage `json:"metadata"`
	} `json:"volume"`
}

// createVolumeBody is a create body as readCreateVolume read it: the request, its size (0 when none)
// and its metadata.
type createVolumeBody struct {
	CreateVolumeRequest
	size     int
	metadata map[string]string
}

// volumeSizeMax is parameter_types.volume_size's maximum, upstream's DB_MAX_INT.
const volumeSizeMax = math.MaxInt32

// volumeSizePattern is parameter_types.volume_size's pattern for a size sent as a string.
const volumeSizePattern = `^[0-9]+$`

var (
	// sizeDigits is volumeSizePattern as Python's re.search applies it: $ also matches before a
	// final newline.
	sizeDigits = regexp.MustCompile(`^[0-9]+\n?$`)
	// integerLiteral is a JSON number Python reads as an int.
	integerLiteral = regexp.MustCompile(`^-?[0-9]+$`)
)

// readVolumeSize checks the value raw at field against parameter_types.volume_size, of types, as
// upstream's validator does (validators.py _SchemaValidator), first error first: the type, the
// pattern for a string, then the bounds, a string converted to its number first. Null, or no value,
// where types allow null is size 0. Every refusal is jsonschema's message, the value as sent (FR-014),
// the number as Python writes the converted int.
func readVolumeSize(field string, raw json.RawMessage, types ...string) (int, *common.OpenStackError) {
	var value any
	if len(raw) > 0 {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&value); err != nil {
			return 0, fieldRefusal(field, raw, common.NotOfType(raw, types...))
		}
	}
	switch v := value.(type) {
	case nil:
		if slices.Contains(types, "null") {
			return 0, nil
		}
	case string:
		if !sizeDigits.MatchString(v) {
			return 0, fieldRefusal(field, raw, common.OneLineJSON(raw)+" does not match "+common.PythonRepr(volumeSizePattern))
		}
		return volumeSizeInBounds(field, raw, strings.TrimSuffix(v, "\n"))
	case json.Number:
		if integerLiteral.MatchString(v.String()) {
			return volumeSizeInBounds(field, raw, v.String())
		}
	}
	return 0, fieldRefusal(field, raw, common.NotOfType(raw, types...))
}

// volumeSizeInBounds checks the integer literal against volume_size's minimum and maximum.
func volumeSizeInBounds(field string, raw json.RawMessage, literal string) (int, *common.OpenStackError) {
	negative := strings.HasPrefix(literal, "-")
	digits := strings.TrimLeft(strings.TrimPrefix(literal, "-"), "0")
	if digits == "" || negative {
		number := "0"
		if digits != "" {
			number = "-" + digits
		}
		return 0, fieldRefusal(field, raw, number+" is less than the minimum of 1")
	}
	size, err := strconv.Atoi(digits)
	if err != nil || size > volumeSizeMax {
		return 0, fieldRefusal(field, raw, digits+" is greater than the maximum of "+strconv.Itoa(volumeSizeMax))
	}
	return size, nil
}

// timestampLayout is how every Block Storage body renders a time: upstream's, oslo.serialization's
// PERFECT_TIME_FORMAT (%Y-%m-%dT%H:%M:%S.%f) — microseconds, no offset. An offset is what
// gophercloud's parser (RFC3339MilliNoZ) refuses.
const timestampLayout = "2006-01-02T15:04:05.000000"

// apiTime is t as every Block Storage body renders a time: in UTC, upstream's, since the layout
// carries no offset to say which zone it is in (timestampLayout).
func apiTime(t time.Time) string { return t.UTC().Format(timestampLayout) }

// Volume response constants (F9 — Horizon volume-table compatibility).
const (
	// defaultVolumeType is upstream Cinder's canonical default-type name, reported
	// when a volume has no explicit type (spec Q2). Kept in sync with GetDefaultVolumeType.
	defaultVolumeType = "__DEFAULT__"
	// volumeBackendHost is a stable, non-null value for the admin-only host attribute;
	// Lightstack does not model per-backend hosts, but Horizon's table dereferences it.
	volumeBackendHost = "lightstack"
)

// volumeRow is the persisted state serializeVolume renders. It is a named struct
// rather than a positional argument list because the fields are mostly strings and
// a transposed pair (tenant/user, name/description) would be silently wrong.
type volumeRow struct {
	ID   string
	Name string
	// Description is any so a NULL column renders as JSON null — the value
	// upstream emits for an unset description — instead of the "" that
	// NullString.String would produce (SPEC-031). Request-driven sites pass
	// the string the caller supplied.
	Description any
	TenantID    string
	UserID      string
	VolumeType  string
	Status      string
	Size        int
	Bootable    bool
	Attachments []any
	// Metadata is the volume's user metadata; nil means none, which
	// serializes as the empty object — the key itself is mandatory
	// (SPEC-031: OSC reads volume.properties from it).
	Metadata  map[string]string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// volumeView is serializeVolume as the caller may read it: the host and tenant attributes only where
// their response-attribute rules pass (contract *Response-attribute rules*).
func (svc *Service) volumeView(c *gin.Context, v volumeRow) gin.H {
	view := serializeVolume(v)
	if !svc.allowed(c, ruleVolumeHostAttribute) {
		delete(view, "os-vol-host-attr:host")
	}
	if !svc.allowed(c, ruleVolumeTenantAttribute) {
		delete(view, "os-vol-tenant-attr:tenant_id")
	}
	return view
}

// serializeVolume renders a volume as the full upstream Cinder v3 object, with a
// non-null value for every field Horizon's volume table dereferences (F9,
// FR-001/004/005). It is the single source of truth for the show, list-detail, and
// create responses so they stay consistent. Attributes Lightstack does not model are still
// emitted, with the same values upstream Cinder reports (verified against the v3.65
// api-ref volume response) — present-but-null beats absent, because a template that
// dereferences a missing key raises where null merely renders empty.
func serializeVolume(v volumeRow) gin.H {
	// Defensive default (intentional duplication with CreateVolume): read-back tolerates
	// legacy rows whose volume_type is NULL/empty; create persists the concrete default.
	volumeType := v.VolumeType
	if volumeType == "" {
		volumeType = defaultVolumeType
	}
	attachments := v.Attachments
	if attachments == nil {
		attachments = []any{}
	}
	metadata := v.Metadata
	if metadata == nil {
		metadata = map[string]string{}
	}
	return gin.H{
		"id":                           v.ID,
		"name":                         v.Name,
		"description":                  v.Description,
		"tenant_id":                    v.TenantID,
		"user_id":                      v.UserID,
		"size":                         v.Size,
		"status":                       v.Status,
		"bootable":                     fmt.Sprintf("%t", v.Bootable),
		"created_at":                   apiTime(v.CreatedAt),
		"updated_at":                   apiTime(v.UpdatedAt),
		"attachments":                  attachments,
		"metadata":                     metadata,
		"volume_type":                  volumeType,
		"volume_type_id":               volumeType,
		"availability_zone":            "nova",
		"encrypted":                    false,
		"multiattach":                  false,
		"consumes_quota":               true,
		"shared_targets":               false,
		"os-vol-tenant-attr:tenant_id": v.TenantID,
		"os-vol-host-attr:host":        volumeBackendHost,
		// Modelled by upstream Cinder but not by Lightstack; emitted with upstream's own
		// null values so the key is always present for clients that dereference it.
		"consistencygroup_id": nil,
		"migration_status":    nil,
		"replication_status":  nil,
		"snapshot_id":         nil,
		"source_volid":        nil,
	}
}

// volumeSpec is what provisionVolume needs to create one volume.
type volumeSpec struct {
	ID          string
	Name        string
	Description string
	ProjectID   string
	UserID      string
	SizeGB      int
	ImageRef    string // empty for an empty volume
	VolumeType  string
	Metadata    map[string]string
	CreatedAt   time.Time
}

// volumeBackingError marks a failure to provision the backing store, as distinct from a
// failure to record the volume. The first is an external-dependency problem the API answers
// as unavailable, with msg; the second is internal.
type volumeBackingError struct {
	msg string
	err error
}

func (e *volumeBackingError) Error() string { return e.msg + ": " + e.err.Error() }
func (e *volumeBackingError) Unwrap() error { return e.err }

// SetImageStore wires the Glance image store in, so a local-backed create-from-image can
// fetch an RGW/S3-backed image's base first, as Nova's image boot does (SPEC-014).
func (svc *Service) SetImageStore(s *storage.ImageStore) {
	if s == nil {
		svc.fetchImageBase = nil
		return
	}
	svc.fetchImageBase = s.EnsureLocalBase
}

// provisionVolume creates a volume — its row and its backing store — reporting whether
// the result is bootable.
//
// CreateVolume and the compute service's boot-from-new-volume path (SPEC-020 FR-025) both
// use it, so there is one place that decides what makes a volume bootable. Synchronous
// (Constitution II): the volume is usable as soon as this returns, which boot-from-volume
// requires. With an ImageRef the volume is a bootable copy of the image's raw base;
// otherwise it is empty (SPEC-009 WS-5 / T040).
//
// Three steps, so that no transaction is open while the backing store works (FR-032,
// research R13): an image copy can take minutes, and on SQLite an open write transaction
// holds the whole database, not one project.
//
//  1. Reserve: the quota checks and the INSERT of the row — creating, under this node's
//     name — in one transaction under the project's lock (FR-023). Checking in a
//     transaction of its own would not do: the check would commit, release the lock, and
//     two creates against one remaining allowance would both pass before either
//     inserted. From here on the reservation counts towards the quota.
//  2. Create the backing store, outside any transaction.
//  3. Finalise the row to available; when the backing failed, or the row is gone, remove
//     the row and whatever backing there is.
//
// The volume is held in svc.creates from before the reservation until this returns, so the sweep
// never takes the live create for one whose undo failed.
//
// The image base is fetched before the reservation, so a fetch that fails leaves nothing.
func (svc *Service) provisionVolume(ctx context.Context, spec volumeSpec) (bootable bool, err error) {
	defer svc.creates.Hold(spec.ID)()
	if spec.ImageRef != "" {
		if berr := svc.ensureLocalImageBase(ctx, spec.ImageRef); berr != nil {
			log.Error().Err(berr).Str("operation", "fetch_image_base").Str("image", spec.ImageRef).Msg("failed to fetch the image base for a volume")
			return false, &volumeBackingError{"failed to create volume from image", berr}
		}
	}
	if err := withVolumeQuota(ctx, svc.pool, spec.ProjectID, spec.SizeGB, func(tx database.Tx) error {
		return svc.reserveVolume(ctx, tx, spec)
	}); err != nil {
		return false, err
	}

	// From here the row and the backing are this function's to finalise or remove, even
	// when the request has gone away.
	done := context.WithoutCancel(ctx)
	bootable, err = svc.createVolumeBacking(ctx, spec)
	if err != nil {
		svc.abandonVolume(done, spec.ID)
		return false, err
	}
	if err := svc.finaliseVolume(done, spec, bootable); err != nil {
		return false, err
	}
	return bootable, nil
}

// finaliseVolume marks a reserved volume available now its backing is built, or abandons it if the
// row vanished meanwhile. ctx must be uncancellable: the row is this call's to finish.
func (svc *Service) finaliseVolume(ctx context.Context, spec volumeSpec, bootable bool) error {
	var sourceImageID any
	if spec.ImageRef != "" {
		sourceImageID = spec.ImageRef
	}
	tag, err := svc.pool.Exec(ctx, `
		UPDATE volumes SET status = 'available', bootable = $2, source_image_id = $3, updated_at = $4,
		                   reserved_by = NULL, reserved_owner = NULL
		WHERE id = $1 AND status = 'creating'`, spec.ID, bootable, sourceImageID, time.Now())
	if err == nil && tag.RowsAffected() == 0 {
		err = fmt.Errorf("volume %s was removed while it was being created", spec.ID)
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "finalise_volume").Str("volume_id", spec.ID).Msg("failed to finalise a created volume")
		svc.abandonVolume(ctx, spec.ID)
		return fmt.Errorf("finalising volume %s: %w", spec.ID, err)
	}
	return nil
}

// reserveVolume records the volume as creating, under this node's name, in the caller's
// transaction: the one whose quota check authorised it. volume_type and description are
// persisted so they read back verbatim (F9, FR-003).
func (svc *Service) reserveVolume(ctx context.Context, tx database.Tx, spec volumeSpec) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO volumes (id, name, description, project_id, user_id, size_gb, status, bootable, rbd_pool, rbd_image, volume_type, reserved_by, reserved_owner, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'creating', false, $7, $8, $9, $10, $11, $12, $12)
	`, spec.ID, spec.Name, spec.Description, spec.ProjectID, spec.UserID, spec.SizeGB,
		svc.cephPool, "volume-"+spec.ID, spec.VolumeType, svc.owner.Node, svc.owner.ID, spec.CreatedAt); err != nil {
		log.Error().Err(err).Str("operation", "create_volume_db").Msg("failed to insert volume into database")
		return fmt.Errorf("recording volume %s: %w", spec.ID, err)
	}
	for key, value := range spec.Metadata {
		if err := upsertVolumeMetadata(ctx, tx, spec.ID, key, value); err != nil {
			return fmt.Errorf("recording volume %s: %w", spec.ID, err)
		}
	}
	return nil
}

// createVolumeBacking creates a reserved volume's backing store, reporting whether the
// volume is bootable.
func (svc *Service) createVolumeBacking(ctx context.Context, spec volumeSpec) (bootable bool, err error) {
	if spec.ImageRef != "" {
		if berr := svc.cephClient.CreateVolumeFromImage(ctx, spec.ID, storage.LocalImagePath(spec.ImageRef), spec.SizeGB); berr != nil {
			log.Error().Err(berr).Str("operation", "create_volume_from_image").Str("image", spec.ImageRef).Msg("failed to create volume from image")
			return false, &volumeBackingError{"failed to create volume from image", berr}
		}
		return true, nil
	}
	if berr := svc.cephClient.CreateVolume(ctx, spec.ID, spec.SizeGB); berr != nil {
		log.Error().Err(berr).Str("operation", "create_volume_backing").Msg("failed to create volume backing")
		return false, &volumeBackingError{"failed to create volume backing", berr}
	}
	return false, nil
}

// abandonSnapshot is abandonVolume for a snapshot: if the DELETE removes nothing but a row
// with this id survives in another status, the create lost a race to an out-of-band change
// (an admin os-reset_status, say), so the row is not ours to remove and its backing must be
// kept, because that row now owns it.
func (svc *Service) abandonSnapshot(ctx context.Context, volumeID, snapshotID string) {
	tag, err := svc.pool.Exec(ctx, `DELETE FROM snapshots WHERE id = $1 AND status = 'creating'`, snapshotID)
	if err != nil {
		log.Warn().Err(err).Str("snapshot_id", snapshotID).Msg("failed to remove the row of a snapshot whose create did not complete")
	} else if tag.RowsAffected() == 0 && svc.rowSurvives(ctx, "snapshots", snapshotID) {
		log.Warn().Str("snapshot_id", snapshotID).
			Msg("snapshot left creating while its create was abandoned; keeping its backing for the surviving row")
		return
	}
	if err := svc.cephClient.DeleteSnapshot(ctx, volumeID, snapshotID); err != nil {
		log.Warn().Err(err).Str("snapshot_id", snapshotID).
			Msg("failed to remove the backing of a snapshot whose create did not complete (it may never have been created)")
	}
}

// abandonVolume removes a volume whose create did not complete: its row, while it is
// still creating, and whatever backing the create left. What cannot be removed is
// logged; a row left behind stays creating until this process's next sweep, once the create
// has returned, removes it the same way (SweepInterruptedReservations).
//
// If the DELETE removes nothing but a row with this id survives in another status, the
// create lost a race to an out-of-band change (an admin os-reset_status, say): the row is
// not ours to remove, and its backing must be kept, because that row now owns it.
func (svc *Service) abandonVolume(ctx context.Context, volumeID string) {
	tag, err := svc.pool.Exec(ctx, `DELETE FROM volumes WHERE id = $1 AND status = 'creating'`, volumeID)
	if err != nil {
		log.Warn().Err(err).Str("volume_id", volumeID).Msg("failed to remove the row of a volume whose create did not complete")
	} else if tag.RowsAffected() == 0 && svc.rowSurvives(ctx, "volumes", volumeID) {
		log.Warn().Str("volume_id", volumeID).
			Msg("volume left creating while its create was abandoned; keeping its backing for the surviving row")
		return
	}
	if err := svc.cephClient.DeleteVolume(ctx, volumeID); err != nil {
		log.Warn().Err(err).Str("volume_id", volumeID).
			Msg("failed to remove the backing of a volume whose create did not complete (it may never have been created)")
	}
}

// rowSurvives reports whether a row with this id still exists in the given table after an
// abandon's DELETE matched nothing — i.e. the row left `creating` by another request
// rather than being gone. A query error is treated as "survives", so a backing in doubt
// is kept rather than deleted.
func (svc *Service) rowSurvives(ctx context.Context, table, id string) bool {
	var exists bool
	if err := svc.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM `+table+` WHERE id = $1 AND status <> 'creating')`, id).Scan(&exists); err != nil {
		log.Warn().Err(err).Str("id", id).Str("table", table).Msg("could not check whether an abandoned row survives; keeping its backing")
		return true
	}
	return exists
}

// ensureLocalImageBase makes sure the raw base of imageID is on this node before a
// local-backed create-from-image reads it. An RGW/S3-backed image may never have been
// fetched here: Nova's image boot fetches it lazily (SPEC-014), and a volume made from the
// same image needs the same fetch. The other storage modes read no local base.
func (svc *Service) ensureLocalImageBase(ctx context.Context, imageID string) error {
	if svc.fetchImageBase == nil || (svc.mode != "local" && svc.mode != "local,rbd") {
		return nil
	}
	var checksum string
	_ = svc.pool.QueryRow(ctx, "SELECT COALESCE(checksum, '') FROM images WHERE id = $1", imageID).Scan(&checksum)
	_, err := svc.fetchImageBase(ctx, imageID, checksum)
	return err
}

// CreateBootVolumeFromImage provisions a bootable volume from an image for the compute
// service's boot-from-new-volume path (SPEC-020 FR-025). Compute names an image and a size
// and gets a volume id back, with no knowledge of backing stores or volume types.
func (svc *Service) CreateBootVolumeFromImage(ctx context.Context, name, projectID, userID, imageID string, sizeGB int) (string, error) {
	volumeID := uuid.New().String()
	if _, err := svc.provisionVolume(ctx, volumeSpec{
		ID: volumeID, Name: name, ProjectID: projectID, UserID: userID,
		SizeGB: sizeGB, ImageRef: imageID, VolumeType: defaultVolumeType, CreatedAt: time.Now(),
	}); err != nil {
		return "", err
	}
	return volumeID, nil
}

// CreateVolume creates a volume, checked in upstream's order (api/v3/volumes.py create, volume/api.py
// create): the body, then admitCreate's checks.
func (svc *Service) CreateVolume(c *gin.Context) {
	body, ok := readCreateVolume(c)
	if !ok {
		return
	}
	volumeType, ok := svc.admitCreate(c, body)
	if !ok {
		return
	}
	v := volumeRow{
		ID: uuid.New().String(), Name: body.Volume.Name, Description: body.Volume.Description,
		TenantID: c.GetString("project_id"), UserID: c.GetString("user_id"), VolumeType: volumeType.Name,
		Status: "available", Size: body.size, CreatedAt: time.Now(), Metadata: body.metadata,
	}
	v.UpdatedAt = v.CreatedAt
	bootable, err := svc.provisionVolume(c.Request.Context(), volumeSpec{
		ID: v.ID, Name: v.Name, Description: body.Volume.Description, ProjectID: v.TenantID, UserID: v.UserID,
		SizeGB: v.Size, ImageRef: body.Volume.ImageRef, VolumeType: v.VolumeType, Metadata: v.Metadata,
		CreatedAt: v.CreatedAt,
	})
	if err != nil {
		sendProvisionError(c, err, "failed to create volume")
		return
	}
	v.Bootable = bootable
	c.JSON(http.StatusAccepted, gin.H{"volume": svc.volumeView(c, v)})
}

// admitCreate checks a create whose body was read, in upstream's order: the type it names, its image,
// the rule, then a size to create. It returns the type; a refused create is answered.
func (svc *Service) admitCreate(c *gin.Context, body createVolumeBody) (volumeTypeRow, bool) {
	// Resolved under the caller's own view, so a private type its project was not granted is one it
	// cannot find. No type is the default, persisted by name so it reads back verbatim;
	// serializeVolume repeats the default defensively for legacy NULL rows.
	volumeType := defaultTypeRow()
	if body.Volume.VolumeType != "" {
		var ok bool
		if volumeType, ok = svc.resolveVolumeType(c, body.Volume.VolumeType, false); !ok {
			return volumeType, false
		}
	}
	// Upstream's volume API checks the rule after the image (volume/api.py:240-243).
	createRule := ruleVolumeCreate
	if body.Volume.ImageRef != "" {
		createRule = ruleVolumeCreateFromImage
	}
	if !svc.checkCreateImage(c, body.Volume.ImageRef) || !svc.check(c, createRule) {
		return volumeType, false
	}
	// No size and no source to take one from (create_volume.py _extract_size, validate_int).
	if body.size == 0 {
		common.SendError(c, common.NewBadRequestError("Invalid input received: Volume size 'None' must be an integer and greater than 0"))
		return volumeType, false
	}
	return volumeType, true
}

// sendProvisionError answers a create whose provisioning failed with err: a quota refusal as one, a
// backing-store failure 503 — an external dependency down, which clients act on differently from a
// failure of ours — and anything else a logged 500 saying failure.
func sendProvisionError(c *gin.Context, err error, failure string) {
	if sendQuotaError(c, err) {
		return
	}
	var backing *volumeBackingError
	if errors.As(err, &backing) {
		common.SendError(c, common.NewServiceUnavailableError(backing.msg))
		return
	}
	log.Error().Err(err).Str("operation", "provision").Msg(failure)
	common.SendError(c, common.NewInternalServerError(failure))
}

// readCreateVolume reads a create body: its metadata, then its size, checked as upstream's schema
// checks them — metadata comes first among the schema's properties (api/schemas/volumes.py create) —
// image_id taken as upstream's alias of imageRef. A refused body is answered.
func readCreateVolume(c *gin.Context) (createVolumeBody, bool) {
	var body createVolumeBody
	if err := c.ShouldBindJSON(&body.CreateVolumeRequest); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return body, false
	}
	var refusal *common.OpenStackError
	if len(body.Volume.Metadata) > 0 {
		body.metadata, refusal = readMetadataMembers("metadata", body.Volume.Metadata, volumeCreateMetadata)
	}
	if refusal == nil {
		body.size, refusal = readVolumeSize("size", body.Volume.Size, "integer", "string", "null")
	}
	if refusal != nil {
		common.SendError(c, refusal)
		return body, false
	}
	if body.Volume.ImageID != "" {
		body.Volume.ImageRef = body.Volume.ImageID
	}
	return body, true
}

// checkCreateImage reports whether a create may use imageRef — none, or an image the caller can read
// that is active (SPEC-020 FR-026) — answering the request otherwise. Upstream asks Glance with the
// caller's token, so another project's private image and an id that names no image get the same
// answer.
func (svc *Service) checkCreateImage(c *gin.Context, imageRef string) bool {
	if imageRef == "" {
		return true
	}
	status, found, err := common.VisibleImage(c.Request.Context(), svc.pool, imageRef, c.GetString("project_id"), common.HasRole(c, common.RoleAdmin))
	switch {
	case err != nil:
		log.Error().Err(err).Str("operation", "create_volume_check_image").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to create volume"))
	case !found:
		common.SendError(c, common.NewBadRequestError("Invalid image identifier or unable to access requested image."))
	case status != "active":
		common.SendError(c, common.NewBadRequestError(imageNotActive(imageRef)))
	default:
		return true
	}
	return false
}

// listScope adds a Cinder listing's project predicate on column to f, and reports whether the
// listing crosses projects. Cinder's cross-project semantics are all_tenants (every project,
// `--all-projects`) and project_id (that one project, `--project`), for administrators only; both are
// IGNORED for everyone else, whose listing stays their own project, as upstream ignores
// administrator-only query parameters the way nova's all_tenants does (FR-005b, SPEC-031). OSC sends
// all_tenants together with project_id for --project, and the explicit project wins: all_tenants
// enables cross-project access, it does not discard the requested scope. A deleted project's volumes,
// snapshots and groups are found this way (SPEC-035 FR-027).
func listScope(c *gin.Context, f *common.SQLFilter, column string) (crossProject bool) {
	tenant, all := "", false
	if common.HasRole(c, common.RoleAdmin) {
		tenant, all = c.Query("project_id"), common.QueryFlag(c, "all_tenants")
	}
	switch {
	case tenant != "":
		f.Eq(column+"::text", tenant)
	case !all:
		f.Eq(column, c.GetString("project_id"))
	}
	return all || tenant != ""
}

// ListVolumes lists all volumes (brief)
func (svc *Service) ListVolumes(c *gin.Context) {
	projectID := c.GetString("project_id")

	// Parse pagination parameters
	limit := 1000
	offset := 0
	if limitParam := c.Query("limit"); limitParam != "" {
		if parsedLimit, err := strconv.Atoi(limitParam); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}
	if offsetParam := c.Query("offset"); offsetParam != "" {
		if parsedOffset, err := strconv.Atoi(offsetParam); err == nil && parsedOffset >= 0 {
			offset = parsedOffset
		}
	}

	f := &common.SQLFilter{}
	volCrossProject := listScope(c, f, "project_id")

	// Marker-based pagination over the SAME total order the ORDER BY uses. Resolving the marker to
	// `created_at < $n` excluded every volume sharing its timestamp rather than only those before it,
	// so a page walk silently dropped the marker's siblings — volumes created by one script or
	// Terraform apply share created_at. Same defect and same fix as the compute listings in #549.
	// The marker resolves under the listing's own scope, or a cross-project walk would stall on
	// the first page forever.
	if marker := c.Query("marker"); marker != "" {
		var markerCreatedAt time.Time
		var markerID string
		markerQuery := "SELECT created_at, id FROM volumes WHERE id = $1"
		markerArgs := []any{marker}
		if !volCrossProject {
			markerQuery += " AND project_id = $2"
			markerArgs = append(markerArgs, projectID)
		}
		err := svc.pool.QueryRow(c.Request.Context(), markerQuery, markerArgs...).
			Scan(&markerCreatedAt, &markerID)
		if err == nil {
			f.Cond(fmt.Sprintf("(created_at, id) < (%s, %s)", f.Arg(markerCreatedAt), f.Arg(markerID)))
		}
	}

	where := f.Where()
	limitOffset := fmt.Sprintf(" LIMIT %s OFFSET %s", f.Arg(limit), f.Arg(offset))
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT id, name, size_gb
		FROM volumes`+where+`
		ORDER BY created_at DESC, id DESC`+limitOffset, f.Args()...)

	if err != nil {
		log.Error().Err(err).Str("operation", "list_volumes").Msg("failed to query volumes")
		common.SendError(c, common.NewInternalServerError("failed to list volumes"))
		return
	}
	defer rows.Close()

	var volumes []gin.H
	for rows.Next() {
		var id, name string
		var size int

		if err := rows.Scan(&id, &name, &size); err != nil {
			log.Warn().Err(err).Msg("failed to scan volume row")
			continue
		}

		volumes = append(volumes, gin.H{
			"id":   id,
			"name": name,
			"size": size,
		})
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	if volumes == nil {
		volumes = []gin.H{}
	}

	c.JSON(http.StatusOK, gin.H{"volumes": volumes})
}

// ListVolumesDetail lists all volumes (detailed)
func (svc *Service) ListVolumesDetail(c *gin.Context) {
	projectID := c.GetString("project_id")

	// Parse pagination parameters
	limit := 1000
	offset := 0
	if limitParam := c.Query("limit"); limitParam != "" {
		if parsedLimit, err := strconv.Atoi(limitParam); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}
	if offsetParam := c.Query("offset"); offsetParam != "" {
		if parsedOffset, err := strconv.Atoi(offsetParam); err == nil && parsedOffset >= 0 {
			offset = parsedOffset
		}
	}

	f := &common.SQLFilter{}
	volCrossProject := listScope(c, f, "v.project_id")

	// Marker paging over a TOTAL order. This ordered by v.created_at alone, which is not unique, so
	// ties had no defined relative order and two identical requests could return them differently —
	// and `v.created_at < $n` then excluded the marker's tied siblings entirely. Adding v.id to both
	// the ORDER BY and the comparison makes the boundary exact (as #549 did for compute).
	// The marker resolves under the listing's own scope, or a cross-project walk would stall on
	// the first page forever.
	if marker := c.Query("marker"); marker != "" {
		var markerCreatedAt time.Time
		var markerID string
		markerQuery := "SELECT created_at, id FROM volumes WHERE id = $1"
		markerArgs := []any{marker}
		if !volCrossProject {
			markerQuery += " AND project_id = $2"
			markerArgs = append(markerArgs, projectID)
		}
		err := svc.pool.QueryRow(c.Request.Context(), markerQuery, markerArgs...).
			Scan(&markerCreatedAt, &markerID)
		if err == nil {
			f.Cond(fmt.Sprintf("(v.created_at, v.id) < (%s, %s)", f.Arg(markerCreatedAt), f.Arg(markerID)))
		}
	}

	where := f.Where()
	limitOffset := fmt.Sprintf(" LIMIT %s OFFSET %s", f.Arg(limit), f.Arg(offset))
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT v.id, v.name, v.description, v.size_gb, v.status, v.bootable, v.user_id, v.volume_type, v.project_id, v.created_at, v.updated_at
		FROM volumes v`+where+`
		ORDER BY v.created_at DESC, v.id DESC`+limitOffset, f.Args()...)

	if err != nil {
		log.Error().Err(err).Str("operation", "list_volumes_detail").Msg("failed to query volumes")
		common.SendError(c, common.NewInternalServerError("failed to list volumes"))
		return
	}
	defer rows.Close()

	var volumes []gin.H
	var ids []string
	for rows.Next() {
		var id, name, status string
		var size int
		var bootable bool
		var userID, volumeType, description sql.NullString
		var createdAt, updatedAt time.Time
		// The row's OWN project, not the caller's: the admin cross-project
		// listing (all_tenants / project_id) serves other projects' rows,
		// and stamping them with the admin's project would tell tooling a
		// resource is theirs when it is not (os-vol-tenant-attr:tenant_id
		// is consumed by `volume list --long --all-projects`).
		var ownerID string

		if err := rows.Scan(&id, &name, &description, &size, &status, &bootable, &userID, &volumeType, &ownerID, &createdAt, &updatedAt); err != nil {
			log.Warn().Err(err).Msg("failed to scan volume detail row")
			continue
		}

		volumes = append(volumes, svc.volumeView(c, volumeRow{
			ID: id, Name: name, Description: common.NullString(description),
			TenantID: ownerID, UserID: userID.String, VolumeType: volumeType.String,
			Status: status, Size: size, Bootable: bootable,
			CreatedAt: createdAt, UpdatedAt: updatedAt,
		}))
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	// Attachments for every listed volume in one query (FR-027).
	attachments, err := volumeAttachments(c.Request.Context(), svc.pool, ids)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_volumes_detail_attachments").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to list volumes"))
		return
	}
	for i, id := range ids {
		if a, ok := attachments[id]; ok {
			volumes[i]["attachments"] = a
		}
	}

	// User metadata for every listed volume in one query (SPEC-031).
	metadata, err := volumeMetadataRows(c.Request.Context(), svc.pool, ids)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_volumes_detail_metadata").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to list volumes"))
		return
	}
	for i, id := range ids {
		if m, ok := metadata[id]; ok {
			volumes[i]["metadata"] = m
		}
	}

	if volumes == nil {
		volumes = []gin.H{}
	}

	c.JSON(http.StatusOK, gin.H{"volumes": volumes})
}

// volumeByRef selects columns of the one volume a show or delete names, by id or by name: by id a
// volume of the caller's project, or of any project for an administrator (SPEC-035 FR-027); by name
// one of the caller's project only, so another project's duplicate name never selects its volume. An
// id match wins over a name match, so a volume named after another's id cannot stand in for it. The
// placeholders are $1 the reference, $2 the caller's project, $3 HasRole(c, RoleAdmin).
func volumeByRef(columns string) string {
	return "SELECT " + columns + " FROM volumes WHERE (id::text = $1 AND " + common.OwnerOrAdmin("project_id", "$2", "$3") +
		") OR (name = $1 AND project_id = $2) ORDER BY (id::text = $1) DESC LIMIT 1"
}

// GetVolume returns a single volume
func (svc *Service) GetVolume(c *gin.Context) {
	volumeID := c.Param("id")

	var id, name, status string
	var size int
	var bootable bool
	var userID, volumeType, description sql.NullString
	var createdAt, updatedAt time.Time
	// The row's OWN project, not the caller's — see the detail listing.
	var ownerID string

	err := svc.pool.QueryRow(c.Request.Context(),
		volumeByRef("id, name, description, size_gb, status, bootable, user_id, volume_type, project_id, created_at, updated_at"),
		reachArgs(c, volumeID)...,
	).Scan(&id, &name, &description, &size, &status, &bootable, &userID, &volumeType, &ownerID, &createdAt, &updatedAt)

	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, volumeNotFound(volumeID))
		return
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "get_volume").Str("volume_id", volumeID).Msg("failed to query volume")
		common.SendError(c, common.NewInternalServerError("failed to get volume"))
		return
	}
	if !svc.authorizeVolume(c, volumeID) {
		return
	}

	attachments, err := volumeAttachments(c.Request.Context(), svc.pool, []string{id})
	if err != nil {
		log.Error().Err(err).Str("operation", "get_volume_attachments").Str("volume_id", volumeID).Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to get volume"))
		return
	}

	// User metadata on the object, not only via the metadata endpoint
	// (SPEC-031: 'volume show' read its properties column from {}).
	metadata, err := volumeMetadataRows(c.Request.Context(), svc.pool, []string{id})
	if err != nil {
		log.Error().Err(err).Str("operation", "get_volume_metadata").Str("volume_id", volumeID).Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to get volume"))
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"volume": svc.volumeView(c, volumeRow{
			ID: id, Name: name, Description: common.NullString(description),
			TenantID: ownerID, UserID: userID.String, VolumeType: volumeType.String,
			Status: status, Size: size, Bootable: bootable, Attachments: attachments[id],
			Metadata: metadata[id], CreatedAt: createdAt, UpdatedAt: updatedAt,
		}),
	})
}

// imageNotActive is upstream's refusal of an image that is not active yet
// (cinder/volume/volume_utils.py check_image_metadata, raised as InvalidInput).
func imageNotActive(imageID string) string {
	return fmt.Sprintf("Invalid input received: Image %s is not active.", imageID)
}

// errVolumeNotFound: the volume an action names is not in the volume's project any more — the project
// the action's lookup found it in, which an administrator's may not be.
var errVolumeNotFound = errors.New("volume not found")

// errVolumeCreating: the volume an action names is still being created (FR-036a). A
// reservation is visible while its backing is built, and an action that moved it out of
// `creating` would make the create finalise against a changed row and lose its backing.
var errVolumeCreating = errors.New("volume is creating")

// attachRefusal is an os-attach the API answers with status and msg rather than a 500.
type attachRefusal struct {
	status int
	msg    string
}

func (e *attachRefusal) Error() string { return e.msg }

// attachVolume records an os-attach: a row in volume_attachments holding the mountpoint, in
// the table the compute service's attach also writes, so the attachment reads back like
// any other (SPEC-020 FR-027). The volume must be available, and the server one of the
// caller's, or any server for an administrator: the row is what the compute service lists
// for that server.
func (svc *Service) attachVolume(c *gin.Context, volumeID, projectID, instanceID, mountpoint string) {
	ctx := c.Request.Context()
	admin := common.HasRole(c, common.RoleAdmin)
	err := database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		var id, status string
		if err := tx.QueryRow(ctx,
			`SELECT id::text, status FROM volumes WHERE id::text = $1 AND project_id = $2 FOR UPDATE`,
			volumeID, projectID).Scan(&id, &status); err != nil {
			if errors.Is(err, database.ErrNoRows) {
				return errVolumeNotFound
			}
			return err
		}
		if status != "available" {
			return &attachRefusal{http.StatusBadRequest,
				fmt.Sprintf("Invalid volume: volume status must be available to attach, but the status is %s.", status)}
		}
		var serverOK bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM instances WHERE id = $1 AND (project_id = $2 OR $3))`,
			instanceID, projectID, admin).Scan(&serverOK); err != nil {
			return err
		}
		if !serverOK {
			return &attachRefusal{http.StatusBadRequest, "os-attach.instance_uuid does not name a server in this project"}
		}
		now := time.Now()
		if _, err := tx.Exec(ctx,
			`INSERT INTO volume_attachments (volume_id, instance_id, device, attached_at) VALUES ($1, $2, $3, $4)`,
			id, instanceID, mountpoint, now); err != nil {
			if database.IsUniqueViolation(err) {
				return &attachRefusal{http.StatusConflict,
					fmt.Sprintf("mountpoint %s is already in use on server %s", mountpoint, instanceID)}
			}
			return err
		}
		_, err := tx.Exec(ctx,
			`UPDATE volumes SET attached_to_instance_id = $1, status = 'in-use', updated_at = $2 WHERE id = $3`,
			instanceID, now, id)
		return err
	})

	var refusal *attachRefusal
	switch {
	case err == nil:
		c.Status(http.StatusAccepted)
	case errors.Is(err, errVolumeNotFound):
		common.SendError(c, volumeNotFound(volumeID))
	case errors.As(err, &refusal) && refusal.status == http.StatusConflict:
		common.SendError(c, common.NewConflictError(refusal.msg))
	case errors.As(err, &refusal):
		common.SendError(c, common.NewBadRequestError(refusal.msg))
	default:
		log.Error().Err(err).Str("operation", "attach_volume").Str("volume_id", volumeID).Msg("failed to attach volume")
		common.SendError(c, common.NewInternalServerError("failed to attach volume"))
	}
}

// detachVolume clears a volume's attachment for os-detach and os-force_detach: its row in
// volume_attachments and the volume's in-use status together, so the volume and the
// compute service's attachment list agree (SPEC-020 FR-027).
func (svc *Service) detachVolume(c *gin.Context, volumeID, projectID, operation, failure string) {
	ctx := c.Request.Context()
	err := database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		var id, status string
		if err := tx.QueryRow(ctx,
			`SELECT id::text, status FROM volumes WHERE id::text = $1 AND project_id = $2 FOR UPDATE`,
			volumeID, projectID).Scan(&id, &status); err != nil {
			if errors.Is(err, database.ErrNoRows) {
				return errVolumeNotFound
			}
			return err
		}
		if status == "creating" {
			return errVolumeCreating
		}
		if _, err := tx.Exec(ctx, `DELETE FROM volume_attachments WHERE volume_id = $1`, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`UPDATE volumes SET attached_to_instance_id = NULL, status = 'available', updated_at = $1 WHERE id = $2`,
			time.Now(), id)
		return err
	})
	switch {
	case err == nil:
		c.Status(http.StatusAccepted)
	case errors.Is(err, errVolumeNotFound):
		common.SendError(c, volumeNotFound(volumeID))
	case errors.Is(err, errVolumeCreating):
		common.SendError(c, common.NewBadRequestError(
			"Invalid volume: Volume status must be in-use to detach, currently creating."))
	default:
		log.Error().Err(err).Str("operation", operation).Str("volume_id", volumeID).Msg(failure)
		common.SendError(c, common.NewInternalServerError(failure))
	}
}

// volumeAttachments reads the attachments of the given volumes, keyed by volume id, in the
// shape upstream Cinder reports them (cinder/api/v2/views/volumes.py _get_attachments,
// SPEC-020 FR-027). Every attachment is a row in volume_attachments, whichever API made it,
// and the row holds the device: the boot volume's /dev/vda, a data volume's first free
// device, or the mountpoint os-attach was given.
//
// Upstream's "id" is the volume's id; the attachment's own id is "attachment_id".
// host_name stays null: upstream shows it to administrators and services only, and
// Lightstack does not record the host.
func volumeAttachments(ctx context.Context, pool database.DB, volumeIDs []string) (map[string][]any, error) {
	result := make(map[string][]any, len(volumeIDs))
	if len(volumeIDs) == 0 {
		return result, nil
	}
	rows, err := pool.Query(ctx, `
		SELECT id::text, volume_id::text, instance_id::text, device, attached_at
		FROM volume_attachments
		WHERE volume_id = ANY($1::uuid[])
		ORDER BY attached_at, device
	`, volumeIDs)
	if err != nil {
		return nil, fmt.Errorf("query volume attachments: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, volumeID, serverID, device string
		var attachedAt time.Time
		if err := rows.Scan(&id, &volumeID, &serverID, &device, &attachedAt); err != nil {
			return nil, fmt.Errorf("scan volume attachment: %w", err)
		}
		result[volumeID] = append(result[volumeID], gin.H{
			"id":            volumeID,
			"attachment_id": id,
			"volume_id":     volumeID,
			"server_id":     serverID,
			"host_name":     nil,
			"device":        device,
			"attached_at":   apiTime(attachedAt),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate volume attachments: %w", err)
	}
	return result, nil
}

// volumeMetadataRows loads the user metadata of many volumes in one query.
// Volume show and list-detail serialize it into the volume object — the
// metadata endpoint returns it, but the object itself answered {} however
// much was set, so 'volume show' always reported empty properties
// (SPEC-031).
func volumeMetadataRows(ctx context.Context, q database.Querier, volumeIDs []string) (map[string]map[string]string, error) {
	return metadataRows(ctx, q, `
		SELECT volume_id::text, meta_key, meta_value
		FROM volume_metadata
		WHERE volume_id = ANY($1::uuid[])
	`, volumeIDs)
}

// snapshotMetadataRows loads the user metadata of many snapshots in one
// query. Snapshot show and list-detail serialize it into the snapshot object
// (SPEC-031): the metadata endpoint returned it, but the object itself
// omitted the key entirely, and the pinned OSC 7 formatter crashes with
// KeyError 'metadata' on a snapshot without one.
func snapshotMetadataRows(ctx context.Context, q database.Querier, snapshotIDs []string) (map[string]map[string]string, error) {
	return metadataRows(ctx, q, `
		SELECT snapshot_id::text, meta_key, meta_value
		FROM snapshot_metadata
		WHERE snapshot_id = ANY($1::uuid[])
	`, snapshotIDs)
}

// metadataRows groups an owner's metadata rows by owner id.
func metadataRows(ctx context.Context, q database.Querier, query string, ids []string) (map[string]map[string]string, error) {
	result := make(map[string]map[string]string, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	rows, err := q.Query(ctx, query, ids)
	if err != nil {
		return nil, fmt.Errorf("query metadata: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ownerID, key, value string
		if err := rows.Scan(&ownerID, &key, &value); err != nil {
			return nil, fmt.Errorf("scan metadata: %w", err)
		}
		if result[ownerID] == nil {
			result[ownerID] = map[string]string{}
		}
		result[ownerID][key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate metadata: %w", err)
	}
	return result, nil
}

type snapshotRow struct {
	ID, Name, Description, VolumeID, Status string
	Size                                    int
	CreatedAt                               time.Time
	Metadata                                map[string]string
}

// serializeSnapshot renders a snapshot as the upstream Cinder v3 object. The
// metadata key is mandatory — OSC's formatter dereferences it unconditionally.
func serializeSnapshot(s snapshotRow) gin.H {
	if s.Metadata == nil {
		s.Metadata = map[string]string{}
	}
	return gin.H{
		"id":          s.ID,
		"name":        s.Name,
		"description": s.Description,
		"volume_id":   s.VolumeID,
		"size":        s.Size,
		"status":      s.Status,
		"created_at":  apiTime(s.CreatedAt),
		"metadata":    s.Metadata,
	}
}

// DeleteVolume deletes a volume: the caller's own, or any project's by id for an administrator, a
// deleted project's included (SPEC-035 FR-027). A name resolves in the caller's project only, as on
// show.
func (svc *Service) DeleteVolume(c *gin.Context) {
	ref := c.Param("id")

	// Check if volume is attached
	var volumeID string
	var attachedTo sql.NullString
	var status string
	err := svc.pool.QueryRow(c.Request.Context(),
		volumeByRef("id::text, attached_to_instance_id, status"),
		reachArgs(c, ref)...,
	).Scan(&volumeID, &attachedTo, &status)

	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, volumeNotFound(ref))
		return
	}
	// Any other lookup failure must abort here: falling through would leave attachedTo
	// zero-valued, skip both the attach and snapshot guards, and destroy the backing
	// store below on nothing worse than a transient DB error.
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_volume_lookup").Str("volume_id", ref).Msg("failed to look up volume")
		common.SendError(c, common.NewInternalServerError("failed to delete volume"))
		return
	}
	if !svc.authorizeVolume(c, ref, ruleVolumeGet) {
		return
	}

	if attachedTo.Valid {
		common.SendError(c, common.NewBadRequestError("volume is attached to an instance"))
		return
	}
	if refuseAwaitingTransfer(c, volumeID, status) {
		return
	}
	// Its create is still under way (FR-036a); upstream's refusal (cinder/volume/api.py).
	if status == "creating" {
		common.SendError(c, common.NewBadRequestError("Invalid volume: Volume status must be available or error or error_restoring or error_extending or error_managing and must not be migrating, attached, belong to a group, have snapshots, awaiting a transfer, or be disassociated from snapshots after volume transfer."))
		return
	}

	// Check for existing snapshots. The count error is checked separately: a combined
	// `err == nil && snapshotCount > 0` silently skipped this guard whenever the query
	// failed, deleting a volume that still had snapshots and orphaning their backing
	// objects.
	var snapshotCount int
	if err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT COUNT(*) FROM snapshots WHERE volume_id = $1", volumeID,
	).Scan(&snapshotCount); err != nil {
		log.Error().Err(err).Str("operation", "delete_volume_snapshot_count").Str("volume_id", volumeID).Msg("failed to count volume snapshots")
		common.SendError(c, common.NewInternalServerError("failed to delete volume"))
		return
	}
	if snapshotCount > 0 {
		common.SendError(c, common.NewOperationConflictError("delete volume", "volume has snapshots; delete snapshots first"))
		return
	}

	// Delete from Ceph
	if err := svc.cephClient.DeleteVolume(c.Request.Context(), volumeID); err != nil {
		log.Error().Err(err).Str("operation", "delete_volume_ceph").Str("volume_id", volumeID).Msg("failed to delete volume from Ceph")
		common.SendError(c, common.NewServiceUnavailableError("failed to delete volume from Ceph"))
		return
	}

	// Delete from database; the lookup above has already decided the caller may.
	_, err = svc.pool.Exec(c.Request.Context(), "DELETE FROM volumes WHERE id = $1", volumeID)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_volume_db").Str("volume_id", volumeID).Msg("failed to delete volume from database")
		common.SendError(c, common.NewInternalServerError("failed to delete volume"))
		return
	}

	c.Status(http.StatusAccepted)
}

// VolumeAction performs an action on a volume: the body names one of volumeActions' keys, each
// handled below (common.Router.POSTActions refused any other body).
func (svc *Service) VolumeAction(c *gin.Context) {
	volumeID := c.Param("id")

	var req map[string]any
	if err := c.ShouldBindBodyWith(&req, binding.JSON); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}
	// The bodies upstream's schemas check are checked before the lookup, as its schema decorator runs
	// before the controller method.
	var newSize int
	var resetStatus string
	var refusal *common.OpenStackError
	switch common.SoleKey(req) {
	case "os-extend":
		newSize, refusal = readExtendSize(rawAction(c, "os-extend"))
	case "os-reset_status":
		resetStatus, refusal = readVolumeReset(rawAction(c, "os-reset_status"))
	}
	if refusal != nil {
		common.SendError(c, refusal)
		return
	}
	// From here on projectID is the volume's project, which an administrator's may not be.
	projectID, status, ok := svc.authorizeVolumeAction(c, volumeID, req)
	if !ok {
		return
	}

	// These actions change the volume, so they wait while it is awaiting transfer (see
	// statusAwaitingTransfer). Attach needs no entry: it already requires available.
	if slices.Contains([]string{"os-extend", "os-retype", "os-unmanage", "os-update_readonly_flag", "os-reimage"}, common.SoleKey(req)) &&
		refuseAwaitingTransfer(c, volumeID, status) {
		return
	}

	// Handle attach action. Upstream requires a mountpoint and a server or a host;
	// Lightstack attaches to servers only.
	if attachData, ok := req["os-attach"]; ok {
		attachMap, ok := attachData.(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-attach must be an object"))
			return
		}
		instanceID, ok := attachMap["instance_uuid"].(string)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-attach.instance_uuid must be a string"))
			return
		}
		parsed, err := uuid.Parse(instanceID)
		if err != nil {
			common.SendError(c, common.NewBadRequestError("os-attach.instance_uuid must be a UUID"))
			return
		}
		instanceID = parsed.String() // the form the instances table holds
		mountpoint, _ := attachMap["mountpoint"].(string)
		if mountpoint == "" {
			common.SendError(c, common.NewBadRequestError("os-attach.mountpoint is required"))
			return
		}
		// volume_attachments.device holds 50 characters; upstream allows 255.
		if len(mountpoint) > 50 {
			common.SendError(c, common.NewBadRequestError("os-attach.mountpoint must be at most 50 characters"))
			return
		}
		svc.attachVolume(c, volumeID, projectID, instanceID, mountpoint)
		return
	}

	// Handle detach action
	if _, ok := req["os-detach"]; ok {
		svc.detachVolume(c, volumeID, projectID, "detach_volume", "failed to detach volume")
		return
	}

	// Handle extend action
	if _, ok := req["os-extend"]; ok {
		var currentSize int
		err := svc.pool.QueryRow(c.Request.Context(),
			"SELECT size_gb FROM volumes WHERE id = $1 AND project_id = $2", volumeID, projectID,
		).Scan(&currentSize)
		if err != nil {
			log.Error().Err(err).Str("operation", "extend_volume").Str("volume_id", volumeID).Msg("failed to fetch volume")
			common.SendError(c, common.NewInternalServerError("failed to fetch volume"))
			return
		}
		// Upstream's volume API refuses the size before it looks at the status (volume/api.py _extend).
		if newSize <= currentSize {
			common.SendError(c, common.NewBadRequestError(fmt.Sprintf(
				"Invalid input received: New size for extend must be greater than current size. (current: %d, extended: %d).",
				currentSize, newSize)))
			return
		}
		// Its create is still under way (FR-036a); upstream's refusal (cinder/volume/api.py).
		if status == "creating" {
			common.SendError(c, common.NewBadRequestError(fmt.Sprintf(
				"Invalid volume: Volume %s status must be 'available' to extend, currently creating.", volumeID)))
			return
		}

		// The new size against the per-volume ceiling first, then the gigabytes it adds
		// (volume/api.py _extend). Upstream checks the ceiling of the caller's project and
		// charges the volume's.
		//
		// Extension consumes the gigabytes it ADDS, not the size it results in
		// (SPEC-025-followup FR-028). Charging the resulting size would double-count the
		// gigabytes the volume already holds and refuse extensions that fit.
		//
		// The UPDATE runs under the same lock as the check. An extend writes an ABSOLUTE
		// size, which hides the race in the obvious test — two concurrent extends of one
		// volume to the same target agree — so the window only shows with several volumes
		// sharing one allowance, where each request reads the same pre-extension usage.
		err = checkPerVolumeCeiling(c.Request.Context(), svc.pool, c.GetString("project_id"), newSize)
		if err == nil {
			err = withCinderQuota(c.Request.Context(), svc.pool, projectID,
				[]quotaWant{{"gigabytes", newSize - currentSize}},
				func(tx database.Tx) error {
					_, uerr := tx.Exec(c.Request.Context(),
						"UPDATE volumes SET size_gb = $1, updated_at = $2 WHERE id = $3", newSize, time.Now(), volumeID)
					return uerr
				})
		}
		if err != nil {
			if sendQuotaError(c, err) {
				return
			}
			log.Error().Err(err).Str("operation", "extend_volume").Str("volume_id", volumeID).Msg("failed to extend volume")
			common.SendError(c, common.NewInternalServerError("failed to extend volume"))
			return
		}

		c.Status(http.StatusAccepted)
		return
	}

	// Handle retype action
	if retypeData, ok := req["os-retype"]; ok {
		retypeMap, ok := retypeData.(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-retype must be an object"))
			return
		}
		newType, ok := retypeMap["new_type"].(string)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-retype.new_type must be a string"))
			return
		}

		// Resolved elevated, so any type is found, and never created: creating one is
		// volume_extension:type_create's, an administrator's (volume/api.py retype).
		volumeType, ok := svc.resolveVolumeType(c, newType, true)
		if !ok {
			return
		}

		_, err := svc.pool.Exec(c.Request.Context(),
			"UPDATE volumes SET volume_type = $1, updated_at = $2 WHERE id = $3",
			volumeType.Name, time.Now(), volumeID)

		if err != nil {
			log.Error().Err(err).Str("operation", "retype_volume").Str("volume_id", volumeID).Msg("failed to retype volume")
			common.SendError(c, common.NewInternalServerError("failed to retype volume"))
			return
		}

		c.Status(http.StatusAccepted)
		return
	}

	// Handle unmanage action
	if _, ok := req["os-unmanage"]; ok {
		svc.UnmanageVolume(c, volumeID, status)
		return
	}

	// Handle update readonly flag action
	if readonlyData, ok := req["os-update_readonly_flag"]; ok {
		readonlyMap, ok := readonlyData.(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-update_readonly_flag must be an object"))
			return
		}
		readonly, ok := readonlyMap["readonly"].(bool)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-update_readonly_flag.readonly must be a boolean"))
			return
		}

		// Update volume readonly flag (stored in metadata or separate field)
		// For now, update in volume_metadata table
		_, err := svc.pool.Exec(c.Request.Context(), `
			INSERT INTO volume_metadata (volume_id, meta_key, meta_value)
			VALUES ($1, 'readonly', $2)
			ON CONFLICT (volume_id, meta_key) DO UPDATE SET meta_value = EXCLUDED.meta_value
		`, volumeID, fmt.Sprintf("%t", readonly))

		if err != nil {
			log.Error().Err(err).Str("operation", "update_readonly_flag").Str("volume_id", volumeID).Msg("failed to update readonly flag")
			common.SendError(c, common.NewInternalServerError("failed to update readonly flag"))
			return
		}

		c.Status(http.StatusAccepted)
		return
	}

	// Handle set image metadata action (make volume bootable)
	if imageMetadataData, ok := req["os-set_image_metadata"]; ok {
		imageMetadataMap, ok := imageMetadataData.(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-set_image_metadata must be an object"))
			return
		}
		metadata, ok := imageMetadataMap["metadata"].(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-set_image_metadata.metadata must be an object"))
			return
		}

		// Store image metadata to make volume bootable
		for key, value := range metadata {
			valueStr := fmt.Sprintf("%v", value)
			_, err := svc.pool.Exec(c.Request.Context(), `
				INSERT INTO volume_metadata (volume_id, meta_key, meta_value)
				VALUES ($1, $2, $3)
				ON CONFLICT (volume_id, meta_key) DO UPDATE SET meta_value = EXCLUDED.meta_value
			`, volumeID, "volume_image_"+key, valueStr)

			if err != nil {
				log.Error().Err(err).Str("operation", "set_image_metadata").Str("volume_id", volumeID).Msg("failed to set image metadata")
				common.SendError(c, common.NewInternalServerError("failed to set image metadata"))
				return
			}
		}

		c.JSON(http.StatusOK, gin.H{})
		return
	}

	// Handle unset image metadata action
	if unsetImageMetadata, ok := req["os-unset_image_metadata"]; ok {
		unsetMap, ok := unsetImageMetadata.(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-unset_image_metadata must be an object"))
			return
		}
		key, ok := unsetMap["key"].(string)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-unset_image_metadata.key must be a string"))
			return
		}

		// Delete metadata entry with prefixed key
		metadataKey := "volume_image_" + key
		_, err := svc.pool.Exec(c.Request.Context(), `
			DELETE FROM volume_metadata
			WHERE volume_id = $1 AND meta_key = $2
		`, volumeID, metadataKey)

		if err != nil {
			log.Error().Err(err).Str("operation", "unset_image_metadata").Str("volume_id", volumeID).Msg("failed to unset image metadata")
			common.SendError(c, common.NewInternalServerError("failed to unset image metadata"))
			return
		}

		c.Status(http.StatusOK)
		return
	}

	// Handle reimage volume action
	if reimageData, ok := req["os-reimage"]; ok {
		reimageMap, ok := reimageData.(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-reimage must be an object"))
			return
		}
		imageID, ok := reimageMap["image_id"].(string)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-reimage.image_id must be a string"))
			return
		}
		// The image must be one the caller can read, and active (SPEC-020 FR-026); upstream's
		// answer otherwise is Glance's not-found.
		imageStatus, found, err := common.VisibleImage(c.Request.Context(), svc.pool, imageID, c.GetString("project_id"), common.HasRole(c, common.RoleAdmin))
		if err != nil {
			log.Error().Err(err).Str("operation", "reimage_check_image").Msg("database error")
			common.SendError(c, common.NewInternalServerError("failed to reimage volume"))
			return
		}
		if !found {
			common.SendError(c, common.NewNotFoundError("Image "+imageID))
			return
		}
		if imageStatus != "active" {
			common.SendError(c, common.NewBadRequestError(imageNotActive(imageID)))
			return
		}

		// Update volume to bootable and store image ID
		_, err = svc.pool.Exec(c.Request.Context(), `
			UPDATE volumes
			SET bootable = true, updated_at = $1
			WHERE id = $2 AND project_id = $3
		`, time.Now(), volumeID, projectID)

		if err != nil {
			log.Error().Err(err).Str("operation", "reimage_volume").Str("volume_id", volumeID).Msg("failed to reimage volume")
			common.SendError(c, common.NewInternalServerError("failed to reimage volume"))
			return
		}

		// Store image_id as metadata
		_, err = svc.pool.Exec(c.Request.Context(), `
			INSERT INTO volume_metadata (volume_id, meta_key, meta_value, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (volume_id, meta_key)
			DO UPDATE SET meta_value = EXCLUDED.meta_value, updated_at = EXCLUDED.updated_at
		`, volumeID, "volume_image_id", imageID, time.Now(), time.Now())

		if err != nil {
			log.Error().Err(err).Str("operation", "reimage_volume_metadata").Str("volume_id", volumeID).Msg("failed to store image metadata")
			common.SendError(c, common.NewInternalServerError("failed to store image metadata"))
			return
		}

		c.Status(http.StatusAccepted)
		return
	}

	// Handle force detach action. Like os-detach it only clears the record; it does not
	// detach anything from the hypervisor.
	if _, ok := req["os-force_detach"]; ok {
		svc.detachVolume(c, volumeID, projectID, "force_detach_volume", "failed to force detach volume")
		return
	}

	// Handle reset status action (admin operation)
	if _, ok := req["os-reset_status"]; ok {
		svc.resetVolumeStatus(c, volumeID, projectID, resetStatus)
		return
	}

	// Handle set/unset bootable. python-cinderclient's 'volume set
	// --bootable/--non-bootable' PUTs {"os-set_bootable": {"bootable": true}}
	// (SPEC-031). Bootable is attach metadata rather than a state
	// transition, so it is accepted in any status — matching upstream.
	if setBootableData, ok := req["os-set_bootable"]; ok {
		bootableMap, ok := setBootableData.(map[string]any)
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-set_bootable must be an object"))
			return
		}
		bootable, ok := bootableMap["bootable"].(bool)
		if value, isString := bootableMap["bootable"].(string); isString {
			bootable, ok = common.ParseQueryBool(value)
		}
		if !ok {
			common.SendError(c, common.NewBadRequestError("os-set_bootable.bootable must be a boolean"))
			return
		}

		result, err := svc.pool.Exec(c.Request.Context(), `
			UPDATE volumes SET bootable = $1, updated_at = $2 WHERE id::text = $3 AND project_id = $4
		`, bootable, time.Now(), volumeID, projectID)
		if err != nil {
			log.Error().Err(err).Str("operation", "set_volume_bootable").Str("volume_id", volumeID).Msg("failed to set volume bootable")
			common.SendError(c, common.NewInternalServerError("failed to set volume bootable"))
			return
		}
		if result.RowsAffected() == 0 {
			common.SendError(c, volumeNotFound(volumeID))
			return
		}

		c.Status(http.StatusOK)
	}
}

// rawAction is the value of the body's action key as the client sent it, from the body
// ShouldBindBodyWith kept.
func rawAction(c *gin.Context, key string) json.RawMessage {
	var body map[string]json.RawMessage
	if raw, ok := c.Get(gin.BodyBytesKey); ok {
		if bytesBody, ok := raw.([]byte); ok {
			_ = json.Unmarshal(bytesBody, &body) // the body was decoded once already
		}
	}
	return body[key]
}

// readExtendSize checks os-extend's value raw against upstream's schema (api/schemas/volume_actions.py
// extend), first error first: an object; its new_size a volume_size; new_size required; no other key.
func readExtendSize(raw json.RawMessage) (int, *common.OpenStackError) {
	var extend map[string]json.RawMessage
	if json.Unmarshal(raw, &extend) != nil || extend == nil {
		return 0, fieldRefusal("os-extend", raw, common.NotOfType(raw, "object"))
	}
	newSize, given := extend["new_size"]
	if !given {
		return 0, fieldRefusal("os-extend", raw, "'new_size' is a required property")
	}
	size, refusal := readVolumeSize("new_size", newSize, "integer", "string")
	if refusal != nil {
		return 0, refusal
	}
	if extra := common.UnexpectedKeys(extend, "new_size"); len(extra) > 0 {
		return 0, fieldRefusal("os-extend", raw, common.AdditionalProperties(extra))
	}
	return size, nil
}

// authorizeVolumeAction checks an action's rules in upstream's order (contract *Volume actions*): the
// volume looked up — the caller's, or any project's for an administrator — volume:get where the action
// starts with it, the action's rule for the volume's status, then the rules it checks after. The route
// has already refused a body naming no action it serves, or several (common.Router.POSTActions). It
// returns the volume's project and status, so the action writes the row it authorized.
func (svc *Service) authorizeVolumeAction(c *gin.Context, volumeID string, req map[string]any) (project, status string, ok bool) {
	if !svc.scanReachable(c, "SELECT project_id::text, status FROM volumes WHERE id = $1 AND "+ownerOrAdmin,
		volumeID, volumeNotFound(volumeID), &project, &status) {
		return "", "", false
	}
	return project, status, svc.checkVolume(c, volumeID, volumeActionRules(common.SoleKey(req), status)...)
}

// Snapshot operations

// CreateSnapshotRequest represents a snapshot creation request
type CreateSnapshotRequest struct {
	Snapshot struct {
		Name        string `json:"name"`
		VolumeID    string `json:"volume_id" binding:"required"`
		Description string `json:"description"`
		Force       bool   `json:"force"`
	} `json:"snapshot"`
}

// CreateSnapshot creates a new snapshot
func (svc *Service) CreateSnapshot(c *gin.Context) {
	var req CreateSnapshotRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	projectID := c.GetString("project_id")
	snapshotID := uuid.New().String()

	// The volume the caller reaches, any project's for an administrator; the snapshot is the
	// caller's project's, as upstream's (volume/api.py _create_snapshot: context.project_id).
	ref := req.Snapshot.VolumeID
	var volumeID string
	var size int
	var status string
	if !svc.scanReachable(c, "SELECT id, size_gb, status FROM volumes WHERE id = $1 AND "+ownerOrAdmin,
		ref, volumeNotFound(ref), &volumeID, &size, &status,
	) || !svc.authorizeVolume(c, ref, ruleVolumeGet) {
		return
	}
	if refuseAwaitingTransfer(c, req.Snapshot.VolumeID, status) {
		return
	}
	// The volume's own backing is not there yet (FR-036a): a snapshot of it would capture a
	// half-written image, and the volume's create failing would cascade the snapshot away.
	if status == "creating" {
		common.SendError(c, common.NewBadRequestError(
			fmt.Sprintf("Invalid volume: Volume %s status must be available, but current status is: creating.", volumeID)))
		return
	}

	now := time.Now()
	ctx := c.Request.Context()
	if err := svc.provisionSnapshot(ctx, snapshotSpec{
		ID: snapshotID, Name: req.Snapshot.Name, Description: req.Snapshot.Description,
		VolumeID: volumeID, ProjectID: projectID, SizeGB: size, CreatedAt: now,
	}); err != nil {
		sendProvisionError(c, err, "failed to create snapshot")
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"snapshot": serializeSnapshot(snapshotRow{
			ID: snapshotID, Name: req.Snapshot.Name, Description: req.Snapshot.Description,
			VolumeID: volumeID, Status: "creating", Size: size, CreatedAt: now,
		}),
	})
}

// snapshotSpec is one snapshot create, assembled by the handler and provisioned outside any
// transaction (reserve, backing, finalise), as volumeSpec is.
type snapshotSpec struct {
	ID, Name, Description, VolumeID, ProjectID string
	SizeGB                                     int
	CreatedAt                                  time.Time
}

// provisionSnapshot reserves the snapshot under the project's quota lock, makes the backing
// snapshot outside any transaction, then finalises it (FR-032, FR-028a). Snapshots consume the
// snapshot count AND gigabytes (FR-026), and concurrent snapshots count each other under the lock.
// A reservation failure is returned as is (the handler maps a quota refusal); a backing failure as
// a *volumeBackingError, as CreateVolume maps one.
func (svc *Service) provisionSnapshot(ctx context.Context, spec snapshotSpec) error {
	defer svc.creates.Hold(spec.ID)()
	if err := withCinderQuota(ctx, svc.pool, spec.ProjectID,
		[]quotaWant{{"snapshots", 1}, {"gigabytes", spec.SizeGB}},
		func(tx database.Tx) error {
			_, ierr := tx.Exec(ctx, `
				INSERT INTO snapshots (id, name, description, volume_id, project_id, size_gb, status, reserved_by, reserved_owner, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, 'creating', $7, $8, $9)`,
				spec.ID, spec.Name, spec.Description, spec.VolumeID, spec.ProjectID, spec.SizeGB, svc.owner.Node, svc.owner.ID, spec.CreatedAt)
			return ierr
		}); err != nil {
		return err
	}
	// From here the row and the backing are this call's to finalise or remove, even when the
	// client has gone away.
	done := context.WithoutCancel(ctx)
	if cerr := svc.cephClient.CreateSnapshot(ctx, spec.VolumeID, spec.ID); cerr != nil {
		log.Error().Err(cerr).Str("operation", "create_snapshot_ceph").Str("volume_id", spec.VolumeID).Msg("failed to create snapshot in Ceph")
		svc.abandonSnapshot(done, spec.VolumeID, spec.ID)
		return &volumeBackingError{"failed to create snapshot", cerr}
	}
	return svc.finaliseSnapshot(done, spec)
}

// finaliseSnapshot marks a reserved snapshot available now its backing is made — upstream's 202
// stays status creating (FR-036) — or abandons it if the row vanished meanwhile. ctx must be
// uncancellable: the row is this call's to finish.
func (svc *Service) finaliseSnapshot(ctx context.Context, spec snapshotSpec) error {
	tag, err := svc.pool.Exec(ctx,
		`UPDATE snapshots SET status = 'available', reserved_by = NULL, reserved_owner = NULL
		 WHERE id = $1 AND status = 'creating'`, spec.ID)
	if err == nil && tag.RowsAffected() == 0 {
		err = fmt.Errorf("snapshot %s was removed while it was being created", spec.ID)
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "finalise_snapshot").Str("snapshot_id", spec.ID).Msg("failed to finalise a created snapshot")
		svc.abandonSnapshot(ctx, spec.VolumeID, spec.ID)
		return fmt.Errorf("finalising snapshot %s: %w", spec.ID, err)
	}
	return nil
}

// ListSnapshotsDetail is an alias that works with both URL patterns
func (svc *Service) ListSnapshotsDetail(c *gin.Context) {
	f := &common.SQLFilter{}
	listScope(c, f, "project_id")
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT id, name, COALESCE(description, ''), volume_id, size_gb, status, created_at
		FROM snapshots`+f.Where()+`
		ORDER BY created_at DESC, id DESC
	`, f.Args()...)

	if err != nil {
		log.Error().Err(err).Str("operation", "list_snapshots_detail").Msg("failed to query snapshots")
		common.SendError(c, common.NewInternalServerError("failed to list snapshots"))
		return
	}
	defer rows.Close()

	var snapshots []gin.H
	var ids []string
	for rows.Next() {
		var id, name, description, volumeID, status string
		var size int
		var createdAt time.Time

		if err := rows.Scan(&id, &name, &description, &volumeID, &size, &status, &createdAt); err != nil {
			log.Warn().Err(err).Msg("failed to scan snapshot row")
			continue
		}

		snapshots = append(snapshots, serializeSnapshot(snapshotRow{
			ID: id, Name: name, Description: description, VolumeID: volumeID,
			Status: status, Size: size, CreatedAt: createdAt,
		}))
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	// User metadata for every listed snapshot in one query (SPEC-031).
	metadata, err := snapshotMetadataRows(c.Request.Context(), svc.pool, ids)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_snapshots_metadata").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to list snapshots"))
		return
	}
	for i, id := range ids {
		if m, ok := metadata[id]; ok {
			snapshots[i]["metadata"] = m
		}
	}

	if snapshots == nil {
		snapshots = []gin.H{}
	}

	c.JSON(http.StatusOK, gin.H{"snapshots": snapshots})
}

// GetDefaultVolumeType returns the default volume type
func (svc *Service) GetDefaultVolumeType(c *gin.Context) {
	// Return the default volume type for Horizon compatibility. The name matches
	// what a typeless volume reads back via serializeVolume (F9, spec Q2).
	if !svc.authorize(c) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"volume_type": svc.typeView(c, defaultTypeRow(), false)})
}

// ListSnapshots lists all snapshots
func (svc *Service) ListSnapshots(c *gin.Context) {
	f := &common.SQLFilter{}
	listScope(c, f, "project_id")
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT id, name, COALESCE(description, ''), volume_id, size_gb, status, created_at
		FROM snapshots`+f.Where()+`
		ORDER BY created_at DESC, id DESC
	`, f.Args()...)

	if err != nil {
		log.Error().Err(err).Str("operation", "list_snapshots").Msg("failed to query snapshots")
		common.SendError(c, common.NewInternalServerError("failed to list snapshots"))
		return
	}
	defer rows.Close()

	var snapshots []gin.H
	var ids []string
	for rows.Next() {
		var id, name, description, volumeID, status string
		var size int
		var createdAt time.Time

		if err := rows.Scan(&id, &name, &description, &volumeID, &size, &status, &createdAt); err != nil {
			log.Warn().Err(err).Msg("failed to scan snapshot row")
			continue
		}

		snapshots = append(snapshots, serializeSnapshot(snapshotRow{
			ID: id, Name: name, Description: description, VolumeID: volumeID,
			Status: status, Size: size, CreatedAt: createdAt,
		}))
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	// User metadata for every listed snapshot in one query (SPEC-031).
	metadata, err := snapshotMetadataRows(c.Request.Context(), svc.pool, ids)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_snapshots_metadata").Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to list snapshots"))
		return
	}
	for i, id := range ids {
		if m, ok := metadata[id]; ok {
			snapshots[i]["metadata"] = m
		}
	}

	if snapshots == nil {
		snapshots = []gin.H{}
	}

	c.JSON(http.StatusOK, gin.H{"snapshots": snapshots})
}

// GetSnapshot returns a snapshot: the caller's own, or any project's for an administrator, a deleted
// project's included (SPEC-035 FR-027), so a client can look up the snapshot it is about to delete.
func (svc *Service) GetSnapshot(c *gin.Context) {
	snapshotID := c.Param("id")
	var snap snapshotRow
	if !svc.scanReachable(c,
		"SELECT id, name, COALESCE(description, ''), volume_id, size_gb, status, created_at FROM snapshots WHERE id = $1 AND "+ownerOrAdmin,
		snapshotID, snapshotNotFound(snapshotID),
		&snap.ID, &snap.Name, &snap.Description, &snap.VolumeID, &snap.Size, &snap.Status, &snap.CreatedAt,
	) || !svc.authorize(c) {
		return
	}

	// User metadata on the object, not only via the metadata endpoint
	// (SPEC-031).
	metadata, err := snapshotMetadataRows(c.Request.Context(), svc.pool, []string{snap.ID})
	if err != nil {
		log.Error().Err(err).Str("operation", "get_snapshot_metadata").Str("snapshot_id", snapshotID).Msg("database error")
		common.SendError(c, common.NewInternalServerError("failed to get snapshot"))
		return
	}
	snap.Metadata = metadata[snap.ID]
	c.JSON(http.StatusOK, gin.H{"snapshot": serializeSnapshot(snap)})
}

// DeleteSnapshot deletes a snapshot: the caller's own, or any project's for an administrator, a
// deleted project's included (SPEC-035 FR-027).
func (svc *Service) DeleteSnapshot(c *gin.Context) {
	snapshotID := c.Param("id")
	var volumeID, status string
	if !svc.scanReachable(c, "SELECT volume_id, status FROM snapshots WHERE id = $1 AND "+ownerOrAdmin,
		snapshotID, snapshotNotFound(snapshotID), &volumeID, &status,
	) || !svc.authorize(c, ruleGetSnapshot) {
		return
	}
	// Its create is still under way (FR-036a); upstream's refusal (cinder/volume/api.py).
	if status == "creating" {
		common.SendError(c, common.NewBadRequestError("Invalid snapshot: Snapshot status must be available or error and must not be part of a group."))
		return
	}

	// Delete from Ceph
	if err := svc.cephClient.DeleteSnapshot(c.Request.Context(), volumeID, snapshotID); err != nil {
		log.Error().Err(err).Str("operation", "delete_snapshot_ceph").Str("snapshot_id", snapshotID).Msg("failed to delete snapshot from Ceph")
		common.SendError(c, common.NewServiceUnavailableError("failed to delete snapshot"))
		return
	}

	// Delete from database; the lookup above has already decided the caller may.
	if _, err := svc.pool.Exec(c.Request.Context(), "DELETE FROM snapshots WHERE id = $1", snapshotID); err != nil {
		log.Error().Err(err).Str("operation", "delete_snapshot_db").Str("snapshot_id", snapshotID).Msg("failed to delete snapshot from database")
		common.SendError(c, common.NewInternalServerError("failed to delete snapshot"))
		return
	}

	c.Status(http.StatusAccepted)
}

// SnapshotAction handles POST /v3/snapshots/:id/action. It supports os-reset_status, the
// admin-only escape upstream Cinder provides for a snapshot stuck in creating: the startup sweep
// reclaims a creating snapshot only on the node that reserved it, so one whose node never returns
// under the same name — a replaced multi-node PostgreSQL host — can be freed no other way (its own
// delete is refused while creating, and its volume's delete is refused while it holds a snapshot).
func (svc *Service) SnapshotAction(c *gin.Context) {
	snapshotID := c.Param("id")

	var req map[string]any
	if err := c.ShouldBindBodyWith(&req, binding.JSON); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	// os-reset_status is the route's one action (common.Router.POSTActions refused any other body). Its
	// body is checked before the lookup, as upstream's schema is.
	status, refusal := readSnapshotReset(rawAction(c, "os-reset_status"))
	if refusal != nil {
		common.SendError(c, refusal)
		return
	}
	if !svc.ownRow(c, "snapshots", snapshotID, snapshotNotFound(snapshotID)) || !svc.authorize(c) {
		return
	}

	// Like upstream's worker_destroy, the reset releases the snapshot's reservation, so no sweep takes
	// the reset row for an interrupted create (SweepInterruptedReservations).
	tag, err := svc.pool.Exec(c.Request.Context(),
		`UPDATE snapshots SET status = $1, reserved_by = NULL, reserved_owner = NULL WHERE id = $2`,
		status, snapshotID)
	if err != nil {
		log.Error().Err(err).Str("operation", "reset_snapshot_status").Str("snapshot_id", snapshotID).Msg("failed to reset snapshot status")
		common.SendError(c, common.NewInternalServerError("failed to reset snapshot status"))
		return
	}
	if tag.RowsAffected() == 0 {
		common.SendError(c, snapshotNotFound(snapshotID))
		return
	}
	c.Status(http.StatusAccepted)
}

// Volume types

// ListVolumeTypes lists the volume types as upstream filters them for the caller (typeListFilter).
func (svc *Service) ListVolumeTypes(c *gin.Context) {
	filter, args, refusal := typeListFilter(c)
	if refusal != nil {
		common.SendError(c, refusal)
		return
	}
	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT "+volumeTypeColumns+" FROM volume_types WHERE "+filter+" ORDER BY name", args...)
	if err != nil {
		log.Error().Err(err).Str("operation", "list_volume_types").Msg("failed to query volume types")
		common.SendError(c, common.NewInternalServerError("failed to list volume types"))
		return
	}
	defer rows.Close()

	types := []gin.H{}
	for rows.Next() {
		var t volumeTypeRow
		if err := rows.Scan(t.fields()...); err != nil {
			log.Warn().Err(err).Msg("failed to scan volume type row")
			continue
		}
		types = append(types, svc.typeView(c, t, true))
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"volume_types": types})
}

// GetVolumeType returns a single volume type, one the caller may see.
func (svc *Service) GetVolumeType(c *gin.Context) {
	t, ok := svc.lookupVolumeType(c, c.Param("id"))
	if !ok || !svc.authorize(c) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"volume_type": svc.typeView(c, t, true)})
}

// UpdateVolume updates volume properties
func (svc *Service) UpdateVolume(c *gin.Context) {
	volumeID := c.Param("id")

	var req struct {
		Volume struct {
			Name        *string `json:"name"`
			Description *string `json:"description"`
			// python-cinderclient still PUTs the legacy v2 field names for
			// set --name/--description (captured with --debug against OSC 7:
			// {"volume": {"display_description": ...}}); real Cinder accepts
			// both aliases, and only the v3 names were bound here, so the
			// request succeeded but persisted nothing (SPEC-031).
			DisplayName        *string `json:"display_name"`
			DisplayDescription *string `json:"display_description"`
		} `json:"volume"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	var currentName, currentDesc string
	var sizeGB int
	var status string
	var createdAt time.Time
	if !svc.scanReachable(c,
		"SELECT name, COALESCE(description, ''), size_gb, status, created_at FROM volumes WHERE id = $1 AND "+ownerOrAdmin,
		volumeID, volumeNotFound(volumeID), &currentName, &currentDesc, &sizeGB, &status, &createdAt,
	) || !svc.authorizeVolume(c, volumeID, ruleVolumeGet) {
		return
	}

	// Apply updates
	if req.Volume.Name != nil {
		currentName = *req.Volume.Name
	}
	if req.Volume.Description != nil {
		currentDesc = *req.Volume.Description
	}
	if req.Volume.DisplayName != nil && req.Volume.Name == nil {
		currentName = *req.Volume.DisplayName
	}
	if req.Volume.DisplayDescription != nil && req.Volume.Description == nil {
		currentDesc = *req.Volume.DisplayDescription
	}

	now := time.Now()
	_, err := svc.pool.Exec(c.Request.Context(),
		"UPDATE volumes SET name = $1, description = $2, updated_at = $3 WHERE id = $4",
		currentName, currentDesc, now, volumeID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "update_volume").Str("volume_id", volumeID).Msg("failed to update volume")
		common.SendError(c, common.NewInternalServerError("failed to update volume"))
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"volume": gin.H{
			"id":          volumeID,
			"name":        currentName,
			"description": currentDesc,
			"size":        sizeGB,
			"status":      status,
			"created_at":  apiTime(createdAt),
			"updated_at":  apiTime(now),
		},
	})
}

// UpdateSnapshot updates snapshot properties
func (svc *Service) UpdateSnapshot(c *gin.Context) {
	snapshotID := c.Param("id")

	var req struct {
		Snapshot struct {
			Name        *string `json:"name"`
			Description *string `json:"description"`
		} `json:"snapshot"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}

	var currentName, currentDesc string
	var volumeID string
	var sizeGB int
	var status string
	var createdAt time.Time
	if !svc.scanReachable(c,
		"SELECT name, COALESCE(description, ''), volume_id, size_gb, status, created_at FROM snapshots WHERE id = $1 AND "+ownerOrAdmin,
		snapshotID, snapshotNotFound(snapshotID), &currentName, &currentDesc, &volumeID, &sizeGB, &status, &createdAt,
	) || !svc.authorize(c, ruleGetSnapshot) {
		return
	}

	// Apply updates
	if req.Snapshot.Name != nil {
		currentName = *req.Snapshot.Name
	}
	if req.Snapshot.Description != nil {
		currentDesc = *req.Snapshot.Description
	}

	_, err := svc.pool.Exec(c.Request.Context(),
		"UPDATE snapshots SET name = $1, description = $2 WHERE id = $3",
		currentName, currentDesc, snapshotID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "update_snapshot").Str("snapshot_id", snapshotID).Msg("failed to update snapshot")
		common.SendError(c, common.NewInternalServerError("failed to update snapshot"))
		return
	}

	metadata, err := snapshotMetadataRows(c.Request.Context(), svc.pool, []string{snapshotID})
	if err != nil {
		common.SendError(c, common.NewInternalServerError("failed to read snapshot metadata"))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"snapshot": serializeSnapshot(snapshotRow{
			ID: snapshotID, Name: currentName, Description: currentDesc, VolumeID: volumeID,
			Status: status, Size: sizeGB, CreatedAt: createdAt, Metadata: metadata[snapshotID],
		}),
	})
}

// GetVolumeMetadata returns all metadata for a volume
func (svc *Service) GetVolumeMetadata(c *gin.Context) {
	volumeID := c.Param("id")

	if !svc.ownRow(c, "volumes", volumeID, volumeNotFound(volumeID)) || !svc.authorizeVolume(c, volumeID, ruleVolumeGet) {
		return
	}

	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT meta_key, meta_value FROM volume_metadata WHERE volume_id = $1",
		volumeID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "get_volume_metadata").Str("volume_id", volumeID).Msg("failed to query volume metadata")
		common.SendError(c, common.NewInternalServerError("failed to get volume metadata"))
		return
	}
	defer rows.Close()

	metadata := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			log.Warn().Err(err).Msg("failed to scan metadata row")
			continue
		}
		metadata[key] = value
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"metadata": metadata})
}

// SetVolumeMetadata sets the body's keys on a volume and keeps its others, answering the whole
// metadata afterwards (api/v3/volume_metadata.py:76-82, create, delete=False): the body checked
// (volumeMetadata), then the lookup and the rules.
func (svc *Service) SetVolumeMetadata(c *gin.Context) {
	volumeID := c.Param("id")
	metadata, apiErr := readMetadataBody(c, "metadata", volumeMetadata)
	if apiErr != nil {
		common.SendError(c, apiErr)
		return
	}

	if !svc.ownRow(c, "volumes", volumeID, volumeNotFound(volumeID)) || !svc.authorizeVolume(c, volumeID, ruleVolumeGet) {
		return
	}

	ctx := c.Request.Context()
	var stored map[string]map[string]string
	if err := database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		for key, value := range metadata {
			if err := upsertVolumeMetadata(ctx, tx, volumeID, key, value); err != nil {
				return err
			}
		}
		var err error
		stored, err = volumeMetadataRows(ctx, tx, []string{volumeID})
		return err
	}); err != nil {
		log.Error().Err(err).Str("operation", "set_volume_metadata").Str("volume_id", volumeID).Msg("failed to set volume metadata")
		common.SendError(c, common.NewInternalServerError("failed to set volume metadata"))
		return
	}

	result := stored[volumeID]
	if result == nil {
		result = map[string]string{}
	}
	c.JSON(http.StatusOK, gin.H{"metadata": result})
}

// upsertVolumeMetadata sets one key of a volume's metadata.
func upsertVolumeMetadata(ctx context.Context, q database.Querier, volumeID, key, value string) error {
	if _, err := q.Exec(ctx, `
		INSERT INTO volume_metadata (volume_id, meta_key, meta_value, updated_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (volume_id, meta_key)
		DO UPDATE SET meta_value = $3, updated_at = NOW()
	`, volumeID, key, value); err != nil {
		return fmt.Errorf("upsert_volume_metadata: %w", err)
	}
	return nil
}

// GetVolumeMetadataKey returns a single metadata key
func (svc *Service) GetVolumeMetadataKey(c *gin.Context) {
	volumeID := c.Param("id")
	key := c.Param("key")

	if !svc.ownRow(c, "volumes", volumeID, volumeNotFound(volumeID)) || !svc.authorizeVolume(c, volumeID, ruleVolumeGet) {
		return
	}

	var value string
	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT meta_value FROM volume_metadata WHERE volume_id = $1 AND meta_key = $2",
		volumeID, key,
	).Scan(&value)

	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, volumeMetadataNotFound(volumeID, key))
		return
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "get_volume_metadata_key").Str("volume_id", volumeID).Msg("failed to query volume metadata key")
		common.SendError(c, common.NewInternalServerError("failed to get metadata key"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"meta": map[string]string{key: value}})
}

// UpdateVolumeMetadataKey sets one key of a volume's metadata (api/v3/volume_metadata.py update): the
// body checked (volumeMetadata), then its one key must be the URI's, then the lookup and the rules.
func (svc *Service) UpdateVolumeMetadataKey(c *gin.Context) {
	volumeID := c.Param("id")
	key := c.Param("key")

	meta, apiErr := readMetadataBody(c, "meta", volumeMetadata)
	if apiErr != nil {
		common.SendError(c, apiErr)
		return
	}
	value, ok := meta[key]
	if !ok {
		common.SendError(c, common.NewBadRequestError("Request body and URI mismatch"))
		return
	}

	if !svc.ownRow(c, "volumes", volumeID, volumeNotFound(volumeID)) || !svc.authorizeVolume(c, volumeID, ruleVolumeGet) {
		return
	}

	if err := upsertVolumeMetadata(c.Request.Context(), svc.pool, volumeID, key, value); err != nil {
		log.Error().Err(err).Str("operation", "update_volume_metadata_key").Str("volume_id", volumeID).Msg("failed to update volume metadata key")
		common.SendError(c, common.NewInternalServerError("failed to update metadata key"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"meta": map[string]string{key: value}})
}

// DeleteVolumeMetadataKey deletes a single metadata key, in upstream's order
// (api/v3/volume_metadata.py delete): volume:get and volume:get_volume_metadata, then the key — 404
// when the volume does not hold it — and only then volume:delete_volume_metadata, the route's rule.
// Upstream answers 200 with no body.
func (svc *Service) DeleteVolumeMetadataKey(c *gin.Context) {
	volumeID, key := c.Param("id"), c.Param("key")
	if svc.ownRow(c, "volumes", volumeID, volumeNotFound(volumeID)) && svc.checkVolume(c, volumeID, ruleVolumeGet, ruleGetVolumeMetadata) {
		svc.deleteMetadataKey(c, "volume_metadata", "volume_id", volumeID, key, volumeMetadataNotFound(volumeID, key))
	}
}

// deleteMetadataKey ends a metadata key delete whose owner — ownerID in table's ownerColumn — was
// looked up and whose read rules allowed it: the key, notFound when the owner does not hold it; only
// then the route's rule; then the delete, answered 200 with no body.
func (svc *Service) deleteMetadataKey(c *gin.Context, table, ownerColumn, ownerID, key string, notFound *common.OpenStackError) {
	ctx := c.Request.Context()
	where := " WHERE " + ownerColumn + " = $1 AND meta_key = $2"
	var held bool
	if err := svc.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+where+")", ownerID, key).Scan(&held); err != nil {
		log.Error().Err(err).Str("operation", "delete_metadata_key").Str("table", table).Str("owner_id", ownerID).Msg("failed to read metadata key")
		common.SendError(c, common.NewInternalServerError("failed to delete metadata key"))
		return
	}
	if !held {
		common.SendError(c, notFound)
		return
	}
	if !svc.authorize(c) {
		return
	}
	if _, err := svc.pool.Exec(ctx, "DELETE FROM "+table+where, ownerID, key); err != nil {
		log.Error().Err(err).Str("operation", "delete_metadata_key").Str("table", table).Str("owner_id", ownerID).Msg("failed to delete metadata key")
		common.SendError(c, common.NewInternalServerError("failed to delete metadata key"))
		return
	}
	c.Status(http.StatusOK)
}

// volumeMetadataNotFound is upstream's VolumeMetadataNotFound (exception.py:348-350): the volume holds
// no metadata under key.
func volumeMetadataNotFound(volumeID, key string) *common.OpenStackError {
	return common.NewItemNotFoundError("Volume " + volumeID + " has no metadata with key " + key + ".")
}

// GetSnapshotMetadata returns all metadata for a snapshot
func (svc *Service) GetSnapshotMetadata(c *gin.Context) {
	snapshotID := c.Param("id")

	if !svc.ownRow(c, "snapshots", snapshotID, snapshotNotFound(snapshotID)) || !svc.authorize(c, ruleGetSnapshot) {
		return
	}

	rows, err := svc.pool.Query(c.Request.Context(),
		"SELECT meta_key, meta_value FROM snapshot_metadata WHERE snapshot_id = $1",
		snapshotID,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "get_snapshot_metadata").Str("snapshot_id", snapshotID).Msg("failed to query snapshot metadata")
		common.SendError(c, common.NewInternalServerError("failed to get snapshot metadata"))
		return
	}
	defer rows.Close()

	metadata := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			log.Warn().Err(err).Msg("failed to scan metadata row")
			continue
		}
		metadata[key] = value
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"metadata": metadata})
}

// SetSnapshotMetadata sets the body's keys on a snapshot and keeps its others, answering the whole
// metadata afterwards (api/v3/snapshot_metadata.py:49-59, delete=False).
func (svc *Service) SetSnapshotMetadata(c *gin.Context) { svc.writeSnapshotMetadata(c, false) }

// ReplaceSnapshotMetadata replaces a snapshot's metadata with the body's, answering it
// (api/v3/snapshot_metadata.py:81-91, update_all, delete=True).
func (svc *Service) ReplaceSnapshotMetadata(c *gin.Context) { svc.writeSnapshotMetadata(c, true) }

// writeSnapshotMetadata is upstream's _update_snapshot_metadata (api/v3/snapshot_metadata.py:93-111)
// and update_snapshot_metadata (volume/api.py:1387-1416): the body checked, then the lookup and
// volume:get_snapshot, then the route's rule; the body's keys upserted, with replace every other key
// removed; the answer the snapshot's metadata as stored, read in the same transaction.
func (svc *Service) writeSnapshotMetadata(c *gin.Context, replace bool) {
	snapshotID := c.Param("id")
	metadata, apiErr := readMetadataBody(c, "metadata", snapshotMetadata)
	if apiErr != nil {
		common.SendError(c, apiErr)
		return
	}
	if !svc.ownRow(c, "snapshots", snapshotID, snapshotNotFound(snapshotID)) || !svc.authorize(c, ruleGetSnapshot) {
		return
	}

	ctx := c.Request.Context()
	var stored map[string]string
	if err := database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		var err error
		stored, err = storeSnapshotMetadata(ctx, tx, snapshotID, metadata, replace)
		return err
	}); err != nil {
		log.Error().Err(err).Str("operation", "set_snapshot_metadata").Str("snapshot_id", snapshotID).Msg("failed to set snapshot metadata")
		common.SendError(c, common.NewInternalServerError("failed to set snapshot metadata"))
		return
	}
	c.JSON(http.StatusOK, gin.H{"metadata": stored})
}

// storeSnapshotMetadata upserts metadata's keys on the snapshot, with replace removing every other key
// first, and returns the snapshot's metadata as stored afterwards, never nil.
func storeSnapshotMetadata(ctx context.Context, tx database.Tx, snapshotID string, metadata map[string]string, replace bool) (map[string]string, error) {
	if replace {
		// Never a nil slice: PostgreSQL binds it as NULL, and NOT (k = ANY(NULL)) removes nothing.
		kept := slices.AppendSeq(make([]string, 0, len(metadata)), maps.Keys(metadata))
		if _, err := tx.Exec(ctx,
			"DELETE FROM snapshot_metadata WHERE snapshot_id = $1 AND NOT (meta_key = ANY($2))",
			snapshotID, kept,
		); err != nil {
			return nil, fmt.Errorf("delete_snapshot_metadata: %w", err)
		}
	}
	for key, value := range metadata {
		if err := upsertSnapshotMetadata(ctx, tx, snapshotID, key, value); err != nil {
			return nil, err
		}
	}
	stored, err := snapshotMetadataRows(ctx, tx, []string{snapshotID})
	if err != nil {
		return nil, err
	}
	if stored[snapshotID] == nil {
		return map[string]string{}, nil
	}
	return stored[snapshotID], nil
}

// upsertSnapshotMetadata sets one key of a snapshot's metadata.
func upsertSnapshotMetadata(ctx context.Context, q database.Querier, snapshotID, key, value string) error {
	if _, err := q.Exec(ctx, `
		INSERT INTO snapshot_metadata (snapshot_id, meta_key, meta_value, updated_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (snapshot_id, meta_key)
		DO UPDATE SET meta_value = $3, updated_at = NOW()
	`, snapshotID, key, value); err != nil {
		return fmt.Errorf("upsert_snapshot_metadata: %w", err)
	}
	return nil
}

// GetSnapshotMetadataKey returns a single metadata key
func (svc *Service) GetSnapshotMetadataKey(c *gin.Context) {
	snapshotID := c.Param("id")
	key := c.Param("key")

	if !svc.ownRow(c, "snapshots", snapshotID, snapshotNotFound(snapshotID)) || !svc.authorize(c, ruleGetSnapshot) {
		return
	}

	var value string
	err := svc.pool.QueryRow(c.Request.Context(),
		"SELECT meta_value FROM snapshot_metadata WHERE snapshot_id = $1 AND meta_key = $2",
		snapshotID, key,
	).Scan(&value)

	if errors.Is(err, database.ErrNoRows) {
		common.SendError(c, snapshotMetadataNotFound(snapshotID, key))
		return
	}
	if err != nil {
		log.Error().Err(err).Str("operation", "get_snapshot_metadata_key").Str("snapshot_id", snapshotID).Msg("failed to query snapshot metadata key")
		common.SendError(c, common.NewInternalServerError("failed to get metadata key"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"meta": map[string]string{key: value}})
}

// UpdateSnapshotMetadataKey sets one key of a snapshot's metadata (api/v3/snapshot_metadata.py:61-79):
// the body checked, then its one key must be the URI's, then the lookup and the rules.
func (svc *Service) UpdateSnapshotMetadataKey(c *gin.Context) {
	snapshotID := c.Param("id")
	key := c.Param("key")

	meta, apiErr := readMetadataBody(c, "meta", snapshotMetadata)
	if apiErr != nil {
		common.SendError(c, apiErr)
		return
	}
	value, ok := meta[key]
	if !ok {
		common.SendError(c, common.NewBadRequestError("Request body and URI mismatch"))
		return
	}

	if !svc.ownRow(c, "snapshots", snapshotID, snapshotNotFound(snapshotID)) || !svc.authorize(c, ruleGetSnapshot) {
		return
	}

	if err := upsertSnapshotMetadata(c.Request.Context(), svc.pool, snapshotID, key, value); err != nil {
		log.Error().Err(err).Str("operation", "update_snapshot_metadata_key").Str("snapshot_id", snapshotID).Msg("failed to update snapshot metadata key")
		common.SendError(c, common.NewInternalServerError("failed to update metadata key"))
		return
	}

	c.JSON(http.StatusOK, gin.H{"meta": map[string]string{key: value}})
}

// DeleteSnapshotMetadataKey deletes a single metadata key, in upstream's order
// (api/v3/snapshot_metadata.py delete): volume:get_snapshot and volume:get_snapshot_metadata, then the
// key — 404 when the snapshot does not hold it — and only then volume:delete_snapshot_metadata, the
// route's rule. Upstream answers 200 with no body.
func (svc *Service) DeleteSnapshotMetadataKey(c *gin.Context) {
	snapshotID, key := c.Param("id"), c.Param("key")
	if svc.ownRow(c, "snapshots", snapshotID, snapshotNotFound(snapshotID)) && svc.check(c, ruleGetSnapshot, ruleGetSnapshotMetadata) {
		svc.deleteMetadataKey(c, "snapshot_metadata", "snapshot_id", snapshotID, key, snapshotMetadataNotFound(snapshotID, key))
	}
}

// snapshotMetadataNotFound is upstream's SnapshotMetadataNotFound (exception.py:361-363): the
// snapshot holds no metadata under key.
func snapshotMetadataNotFound(snapshotID, key string) *common.OpenStackError {
	return common.NewItemNotFoundError("Snapshot " + snapshotID + " has no metadata with key " + key + ".")
}

// ListExtensions lists the Cinder v3 API extensions Lightstack implements. Horizon's
// volume-create form calls extension_supported() while building the dialog, so a
// 404 here raises during form construction and the modal never opens (SPEC-020 F8).
// Only extensions Lightstack genuinely implements are advertised.
func (svc *Service) ListExtensions(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"extensions": []gin.H{
			{
				"alias":       "os-availability-zone",
				"name":        "AvailabilityZones",
				"description": "Describe Availability Zones.",
				"updated":     "2013-06-27T00:00:00+00:00",
				"links":       []gin.H{},
			},
		},
	})
}

// GetLimits returns volume service limits and quotas for the caller's project.
// Limits come from the shared helper (defaults overlaid with cinder_quotas), so this
// view agrees with the quota-set views and reflects an admin's quota override
// (SPEC-020 FR-003) — previously every maxTotal* value here was hardcoded and the
// cinder_quotas table was ignored entirely.
func (svc *Service) GetLimits(c *gin.Context) {
	projectID := c.GetString("project_id")
	// An unscoped token carries no project, and its empty id would reach the uuid-typed
	// queries below — a 500. Answered as the quota routes answer it (QuotaTargetProject).
	if projectID == "" {
		common.SendError(c, common.NewNotFoundError("project"))
		return
	}

	limits, err := resolveCinderQuotaLimits(c.Request.Context(), svc.pool, projectID)
	if err != nil {
		log.Error().Err(err).Str("project_id", projectID).Msg("failed to resolve cinder quota limits")
		common.SendError(c, common.NewInternalServerError("failed to get limits"))
		return
	}

	// Usage comes from the SHARED resolution, not from a second copy of the counting
	// (SPEC-025-followup FR-026a).
	//
	// This view previously counted usage inline — three queries duplicating
	// cinderQuotaUsage — which is how it came to disagree with the quota-set views the
	// moment `gigabytes` was corrected to include snapshot size (FR-026). The limits it
	// reports already resolve through resolveCinderQuotaLimits; usage now does too, so a
	// correction to either lands in every surface at once instead of in whichever copy the
	// author happened to be editing.
	//
	// A count that fails answers 500, never zero usage.
	usage, err := cinderQuotaUsage(c.Request.Context(), svc.pool, projectID)
	if err != nil {
		log.Error().Err(err).Str("project_id", projectID).Msg("failed to query usage for limits")
		common.SendError(c, common.NewInternalServerError("failed to get limits"))
		return
	}
	volumesUsed := usage["volumes"]
	snapshotsUsed := usage["snapshots"]
	gigabytesUsed := usage["gigabytes"]
	backupsUsed := usage["backups"]
	backupGigabytesUsed := usage["backup_gigabytes"]

	absolute := gin.H{
		"maxTotalVolumes":         limits["volumes"],
		"maxTotalSnapshots":       limits["snapshots"],
		"maxTotalVolumeGigabytes": limits["gigabytes"],
		"maxTotalBackups":         limits["backups"],
		"maxTotalBackupGigabytes": limits["backup_gigabytes"],
	}
	// The used fields only where limits_extension:used_limits passes; the limits are never refused.
	if svc.allowed(c, ruleUsedLimits) {
		absolute["totalVolumesUsed"] = volumesUsed
		absolute["totalSnapshotsUsed"] = snapshotsUsed
		absolute["totalGigabytesUsed"] = gigabytesUsed
		absolute["totalBackupsUsed"] = backupsUsed
		absolute["totalBackupGigabytesUsed"] = backupGigabytesUsed
	}
	c.JSON(200, gin.H{
		"limits": gin.H{
			"rate":     []gin.H{}, // No rate limiting
			"absolute": absolute,
		},
	})
}

// GetLimitsNoProject serves the limits endpoint registered without a project_id in
// the URL. The project always comes from the token, so it simply delegates to
// GetLimits rather than duplicating its body.
func (svc *Service) GetLimitsNoProject(c *gin.Context) {
	svc.GetLimits(c)
}

// ListServices returns list of volume services
func (svc *Service) ListServices(c *gin.Context) {
	// Format: OpenStack timestamp without Z
	now := apiTime(time.Now())

	// Return list of volume services for Horizon System Info
	c.JSON(200, gin.H{
		"services": []gin.H{
			{
				"binary":          "cinder-volume",
				"host":            "lightstack-volume-1",
				"zone":            "nova",
				"status":          "enabled",
				"state":           "up",
				"updated_at":      now,
				"disabled_reason": nil,
			},
			{
				"binary":          "cinder-scheduler",
				"host":            "lightstack-controller",
				"zone":            "internal",
				"status":          "enabled",
				"state":           "up",
				"updated_at":      now,
				"disabled_reason": nil,
			},
			{
				"binary":          "cinder-backup",
				"host":            "lightstack-backup-1",
				"zone":            "nova",
				"status":          "enabled",
				"state":           "up",
				"updated_at":      now,
				"disabled_reason": nil,
			},
		},
	})
}

// GetVersions returns the root version discovery response. It advertises the same maximum as
// /v3, the selected release's (SPEC-036 FR-011).
func (svc *Service) GetVersions(c *gin.Context) {
	v := svc.release.BlockStorage
	c.JSON(http.StatusOK, gin.H{
		"versions": []gin.H{
			{
				"id":          v.ID,
				"status":      v.Status,
				"version":     v.Max.String(),
				"min_version": v.Min.String(),
				"updated":     v.Updated,
				"links": []gin.H{
					{
						"rel": "self",
						// Derived, not hardcoded: "http://lightstack:8776/v3/" resolves only
						// inside the compose network, so every client outside it was
						// handed an unreachable address (SPEC-025 FR-007a/FR-007b).
						"href": fmt.Sprintf("%s/v3/", common.BaseURL(c, 8776)),
					},
				},
				"media-types": []gin.H{
					{
						"base": "application/json",
						"type": "application/vnd.openstack.volume+json;version=3",
					},
				},
			},
		},
	})
}

// GetVersionV3 returns the v3 version information
func (svc *Service) GetVersionV3(c *gin.Context) {
	v := svc.release.BlockStorage
	c.JSON(http.StatusOK, gin.H{
		"version": gin.H{
			"id":          v.ID,
			"status":      v.Status,
			"version":     v.Max.String(),
			"min_version": v.Min.String(),
			"updated":     v.Updated,
			"links": []gin.H{
				{
					"rel": "self",
					// Derived, not hardcoded: "http://lightstack:8776/v3/" resolves only
					// inside the compose network, so every client outside it was
					// handed an unreachable address (SPEC-025 FR-007a/FR-007b).
					"href": fmt.Sprintf("%s/v3/", common.BaseURL(c, 8776)),
				},
			},
			"media-types": []gin.H{
				{
					"base": "application/json",
					"type": "application/vnd.openstack.volume+json;version=3",
				},
			},
		},
	})
}
