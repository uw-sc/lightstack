package glance

import (
	"cmp"
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/database"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/cobaltcore-dev/lightstack/pkg/cache"
	"github.com/cobaltcore-dev/lightstack/pkg/storage"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// Service handles Glance API endpoints
type Service struct {
	pool        database.DB
	release     apiversion.Release // the OpenStack release the API presents (SPEC-036)
	mode        string
	storageMode string
	cephPool    string
	cephConf    string
	s3Bucket    string
	s3Region    string
	s3Endpoint  string
	imageStore  *storage.ImageStore
	cache       *cache.Cache
	uploadCap   int64
	// owner is this process as the owner of its data claims: an image in saving or importing
	// records its node and id, so the sweep sets a stopped owner's image killed but never a live
	// sibling's (SPEC-038 FR-020, internal/reservation).
	owner *reservation.Owner
	// importFilter and importClient are the web-download's rules and the client bound to them
	// (web_download.go).
	importFilter *importFilter
	importClient *http.Client
	inFlight     reservation.Holds
	// routes is the policy wrapper the routes were registered through (RegisterRoutes); handlers
	// check their route's rule through it after their lookup.
	routes *common.Router
}

const defaultMaxImageUploadBytes int64 = 10 << 30

// NewService creates a new Glance service.
//
// Returns an error if the configured storage backend fails to initialize
// in a way that cannot be served by a hybrid fallback (e.g. mode == "s3"
// with no AWS credentials). See storage.NewImageStore for the per-mode
// failure policy.
// release is the OpenStack release the API presents (SPEC-036); the version documents read it.
// store configures the image store (storage.ImageStoreOptions). owner is the process's reservation
// owner, shared with the other services that reserve.
func NewService(pool database.DB, release apiversion.Release, store storage.ImageStoreOptions, cacheInstance *cache.Cache, owner *reservation.Owner) (*Service, error) {
	imageStore, err := storage.NewImageStore(store)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize Glance image store: %w", err)
	}
	filter := newImportFilter()
	return &Service{
		pool:         pool,
		release:      release,
		mode:         store.Mode,
		storageMode:  store.Mode, // storageMode same as mode for backward compatibility
		cephPool:     store.CephPool,
		cephConf:     store.CephConf,
		s3Bucket:     store.S3.Bucket,
		s3Region:     store.S3.Region,
		s3Endpoint:   store.S3.Endpoint,
		imageStore:   imageStore,
		cache:        cacheInstance,
		uploadCap:    defaultMaxImageUploadBytes,
		owner:        owner,
		importFilter: filter,
		importClient: newImportClient(filter),
	}, nil
}

// ImageStore returns the underlying image store so other services (e.g. Nova's
// lazy fetch-on-boot) can share the same backend client (SPEC-014).
func (svc *Service) ImageStore() *storage.ImageStore {
	return svc.imageStore
}

// RegisterRoutes registers Image's routes through the policy wrapper on r: the version documents at
// the root without authentication, as upstream, and the API under /v2 behind auth.
func (svc *Service) RegisterRoutes(r *gin.RouterGroup, auth gin.HandlerFunc) {
	root := common.Routes(r, policyEnforcer())
	svc.routes = root
	const (
		before      = common.Before
		afterLookup = common.AfterLookup
		unenforced  = common.Unenforced
	)
	none := common.Rule{}

	// Version discovery: no authentication, no rule.
	root.GET("/", none, unenforced, svc.GetVersions)
	root.GET("/v2", none, unenforced, svc.GetVersionV2)

	p := root.Group("/v2", auth)

	// Images
	p.GET("/images", ruleGetImages, afterLookup, svc.ListImages)
	p.POST("/images", ruleAddImage, afterLookup, svc.CreateImage)
	p.GET("/images/:id", ruleGetImage, afterLookup, svc.GetImage)
	p.DELETE("/images/:id", ruleDeleteImage, afterLookup, svc.DeleteImage)
	p.PATCH("/images/:id", ruleModifyImage, afterLookup, svc.UpdateImage)

	// Image data
	p.PUT("/images/:id/file", ruleUploadImage, afterLookup, svc.UploadImageData)
	p.GET("/images/:id/file", ruleDownloadImage, afterLookup, svc.DownloadImageData)

	// Image import: upstream stages with PUT only, and lists the import methods at /info/import.
	// Staging has no rule of its own: modify_image.
	p.PUT("/images/:id/stage", ruleModifyImage, afterLookup, svc.StageImageData)
	p.POST("/images/:id/import", ruleModifyImage, afterLookup, svc.ImportImage)

	// Image members (sharing): get_image, then the route's rule (get_member before the row for the
	// update and the delete).
	p.POST("/images/:id/members", ruleAddMember, afterLookup, svc.CreateImageMember)
	p.GET("/images/:id/members", ruleGetMembers, afterLookup, svc.ListImageMembers)
	p.GET("/images/:id/members/:member_id", ruleShowMember, afterLookup, svc.GetImageMember)
	p.PUT("/images/:id/members/:member_id", ruleModifyMember, afterLookup, svc.UpdateImageMember)
	p.DELETE("/images/:id/members/:member_id", ruleDeleteMember, afterLookup, svc.DeleteImageMember)

	// Image tags
	p.PUT("/images/:id/tags/:tag", ruleModifyImage, afterLookup, svc.AddImageTag)
	p.DELETE("/images/:id/tags/:tag", ruleModifyImage, afterLookup, svc.DeleteImageTag)

	// Image actions
	p.POST("/images/:id/actions/deactivate", ruleDeactivate, afterLookup, svc.DeactivateImage)
	p.POST("/images/:id/actions/reactivate", ruleReactivate, afterLookup, svc.ReactivateImage)

	// Schemas: no rule, any authenticated caller.
	p.GET("/schemas/image", none, unenforced, svc.GetImageSchema)
	p.GET("/schemas/images", none, unenforced, svc.GetImagesSchema)
	p.GET("/schemas/member", none, unenforced, svc.GetMemberSchema)
	p.GET("/schemas/members", none, unenforced, svc.GetMembersSchema)
	// Metadefs schema documents (Horizon Create Image loads /schemas/metadefs/namespace).
	p.GET("/schemas/metadefs/namespace", none, unenforced, svc.GetMetadefNamespaceSchema)
	p.GET("/schemas/metadefs/namespaces", none, unenforced, svc.GetMetadefNamespacesSchema)
	p.GET("/schemas/metadefs/resource_type", none, unenforced, svc.GetMetadefResourceTypeSchema)
	p.GET("/schemas/metadefs/resource_types", none, unenforced, svc.GetMetadefResourceTypesSchema)
	p.GET("/schemas/metadefs/object", none, unenforced, svc.GetMetadefObjectSchema)
	p.GET("/schemas/metadefs/objects", none, unenforced, svc.GetMetadefObjectsSchema)
	p.GET("/schemas/metadefs/property", none, unenforced, svc.GetMetadefPropertySchema)
	p.GET("/schemas/metadefs/properties", none, unenforced, svc.GetMetadefPropertiesSchema)
	p.GET("/schemas/metadefs/tag", none, unenforced, svc.GetMetadefTagSchema)
	p.GET("/schemas/metadefs/tags", none, unenforced, svc.GetMetadefTagsSchema)

	// Tasks: tasks_api_access, checked before anything else (tasks.py).
	p.POST("/tasks", ruleTasksAPIAccess, before, svc.CreateTask)
	p.GET("/tasks", ruleTasksAPIAccess, before, svc.ListTasks)
	p.GET("/tasks/:id", ruleTasksAPIAccess, before, svc.GetTask)

	// Discovery, at upstream's paths (SPEC-038 FR-013)
	p.GET("/info/import", none, unenforced, svc.GetImageImportInfo)
	p.GET("/info/stores", none, unenforced, svc.ListStores)
	p.GET("/info/stores/detail", ruleStoresDetail, before, svc.GetStoresDetail)

	// Metadefs
	p.GET("/metadefs/namespaces", ruleGetNamespaces, before, svc.ListMetadefNamespaces)
	p.POST("/metadefs/namespaces", ruleAddNamespace, afterLookup, svc.CreateMetadefNamespace)
	p.GET("/metadefs/namespaces/:namespace", ruleGetNamespace, afterLookup, svc.GetMetadefNamespace)
	p.PUT("/metadefs/namespaces/:namespace", ruleModifyNamespace, afterLookup, svc.UpdateMetadefNamespace)
	p.DELETE("/metadefs/namespaces/:namespace", ruleDeleteNamespace, afterLookup, svc.DeleteMetadefNamespace)
	p.GET("/metadefs/resource_types", ruleListResourceTypes, before, svc.ListMetadefResourceTypes)

	// Cache management, at upstream's paths (SPEC-038 FR-013)
	p.GET("/cache", ruleCacheList, before, svc.ListCache)
	p.DELETE("/cache", ruleCacheDelete, before, svc.ClearCache)
	p.PUT("/cache/:id", ruleCacheImage, afterLookup, svc.CacheImage)
	p.DELETE("/cache/:id", ruleCacheDelete, afterLookup, svc.DeleteCacheEntry)
	if svc.release.Image.CacheMaintenance {
		p.POST("/cache/clean", ruleCacheClean, before, svc.CleanCache)
		p.POST("/cache/prune", ruleCachePrune, before, svc.PruneCache)
		p.GET("/cache/nodes/:id", ruleListCachedNodes, before, svc.CachedNodes)
		// Upstream answers any other method on these paths with 405 naming only theirs; gin alone
		// would also name /cache/:id's PUT and DELETE (research R3).
		rejectOtherMethods(p, "/cache/clean", http.MethodPost)
		rejectOtherMethods(p, "/cache/prune", http.MethodPost)
		rejectOtherMethods(p, "/cache/nodes/:id", http.MethodGet)
	}
}

// rejectOtherMethods answers every method but allowed on path with 405, Allow: allowed. The
// rejections carry no rule.
func rejectOtherMethods(p *common.Router, path, allowed string) {
	reject := func(c *gin.Context) {
		c.Header("Allow", allowed)
		common.SendError(c, common.NewMethodNotAllowedError(c.Request.Method))
	}
	for _, m := range []struct {
		method string
		handle func(string, common.Rule, common.When, ...gin.HandlerFunc)
	}{
		{http.MethodGet, p.GET}, {http.MethodPost, p.POST}, {http.MethodPut, p.PUT},
		{http.MethodPatch, p.PATCH}, {http.MethodDelete, p.DELETE},
	} {
		if m.method != allowed {
			m.handle(path, common.Rule{}, common.Unenforced, reject)
		}
	}
}

// CreateImageRequest represents an image creation request
type CreateImageRequest struct {
	Name            string   `json:"name"`
	DiskFormat      string   `json:"disk_format"`
	ContainerFormat string   `json:"container_format"`
	Visibility      string   `json:"visibility"`
	MinDisk         int      `json:"min_disk"`
	MinRAM          int      `json:"min_ram"`
	Protected       bool     `json:"protected"`
	Tags            []string `json:"tags"`
	// Owner is the `owner` as sent: nil when absent (the caller's project), `null` for an ownerless
	// image. Only an administrator names another project, or none (add_image binds to it).
	Owner json.RawMessage `json:"owner"`
}

// GetVersions returns all available API versions: the selected release's list, in order
// (SPEC-036).
func (svc *Service) GetVersions(c *gin.Context) {
	// Must include the /v2/ path: clients do version discovery against the unversioned catalog
	// endpoint and use this href as the base, so omitting it sends requests to /images (404).
	self := fmt.Sprintf("%s/v2/", common.BaseURL(c, 9292))
	versions := make([]gin.H, 0, len(svc.release.Image.Versions))
	for _, v := range svc.release.Image.Versions {
		versions = append(versions, gin.H{
			"id":     v.ID,
			"status": v.Status,
			"links":  []gin.H{{"rel": "self", "href": self}},
		})
	}
	c.JSON(http.StatusOK, gin.H{"versions": versions})
}

// GetVersionV2 returns v2 API version details: the selected release's CURRENT version, wherever its
// list puts it (Gazpacho lists it tenth, SPEC-038 FR-002).
func (svc *Service) GetVersionV2(c *gin.Context) {
	v := svc.release.Image.Current()
	c.JSON(http.StatusOK, gin.H{
		"version": gin.H{
			"id":     v.ID,
			"status": v.Status,
			"links": []gin.H{
				{
					"rel":  "self",
					"href": fmt.Sprintf("%s/v2/", common.BaseURL(c, 9292)),
				},
			},
		},
	})
}

// CreateImage creates a new image: the body, as upstream's deserializer checks it, then add_image on
// the owner as sent and the rule the visibility needs of its own (authorizeCreateOwner), then the
// image and its tags.
func (svc *Service) CreateImage(c *gin.Context) {
	var req CreateImageRequest
	if err := c.ShouldBindBodyWithJSON(&req); err != nil {
		common.SendError(c, common.NewBadRequestError("invalid request body"))
		return
	}
	visibility, perr := req.checkedVisibility()
	if perr != nil {
		common.SendError(c, perr)
		return
	}
	owner, ok := svc.authorizeCreateOwner(c, req.Owner, visibility)
	if !ok {
		return
	}
	created, err := svc.insertImage(c.Request.Context(), req, owner, visibility)
	if err != nil {
		log.Error().Err(err).Str("operation", "create_image").Msg("failed to create image")
		common.SendError(c, common.NewInternalServerError("failed to create image"))
		return
	}
	c.JSON(http.StatusCreated, created)
}

// checkedVisibility checks the body's visibility, name and tags as upstream's schema does, before
// any rule, and answers the visibility, private when absent. The name and tag columns are
// VARCHAR(255): upstream's 400, not a 500 from the overflow after (part of) the write.
func (req CreateImageRequest) checkedVisibility() (string, *common.OpenStackError) {
	// The patch path's vocabulary, through the same predicate.
	if req.Visibility != "" && !validImageVisibility(req.Visibility) {
		return "", common.NewInvalidValueError("visibility", req.Visibility, strings.Join(imageVisibilities, " or "))
	}
	if utf8.RuneCountInString(req.Name) > 255 {
		return "", common.NewBadRequestError("image name too long (max 255 characters)")
	}
	for _, tag := range req.Tags {
		if utf8.RuneCountInString(tag) > 255 {
			return "", common.NewBadRequestError("image tag too long (max 255 characters)")
		}
	}
	return cmp.Or(req.Visibility, "private"), nil
}

// authorizeCreateOwner checks a create's owner, raw as sent: upstream's schema (a string of at most
// 255 characters, or null), then add_image on the owner as upstream's controller sees it — the
// caller's project when absent, none when null (images.py:97-102) — with upstream's text when it is
// not the caller's (v2/policy.py:243-258); then the owner as Lightstack stores it, a project id or
// NULL, and the rule visibility needs of its own on it. ok is false once the answer is written.
func (svc *Service) authorizeCreateOwner(c *gin.Context, raw json.RawMessage, visibility string) (sql.NullString, bool) {
	asSent, perr := createOwnerAsSent(c, raw)
	if perr != nil {
		common.SendError(c, perr)
		return sql.NullString{}, false
	}
	project, _ := asSent.(string)
	if !withRefusalText(c, foreignOwnerRefusal(c, asSent), func() bool {
		return svc.authorize(c, common.Target{Projects: []string{project}})
	}) {
		return sql.NullString{}, false
	}
	owner := sql.NullString{String: project, Valid: project != ""}
	if raw != nil {
		if owner, perr = storedOwner("owner", asSent); perr != nil {
			common.SendError(c, perr)
			return sql.NullString{}, false
		}
	}
	return owner, svc.authorizeVisibility(c, common.Target{Projects: []string{owner.String}}, visibility)
}

// createOwnerAsSent is a create's owner as upstream's controller sees it: the caller's project when
// raw is absent, else raw's value — a string or nil — checked against upstream's schema.
func createOwnerAsSent(c *gin.Context, raw json.RawMessage) (any, *common.OpenStackError) {
	if raw == nil {
		return c.GetString("project_id"), nil
	}
	var asSent any
	_ = json.Unmarshal(raw, &asSent) // raw is a value of the JSON body bound
	return asSent, checkOwnerValue("owner", asSent)
}

// insertImage stores an authorized create — the image, queued, with its formats defaulted, and its
// tags, in one transaction, so a failed tag leaves no image for the client's retry to duplicate —
// and answers it as the create renders it. Every image records its owner, whatever its visibility:
// ownership governs who may delete it (F6, FR-014).
func (svc *Service) insertImage(ctx context.Context, req CreateImageRequest, owner sql.NullString, visibility string) (gin.H, error) {
	record := imageRecord{
		id: uuid.New().String(), name: req.Name, status: "queued", visibility: visibility, owner: owner,
		diskFormat: new(cmp.Or(req.DiskFormat, "qcow2")), containerFormat: new(cmp.Or(req.ContainerFormat, "bare")),
		minDisk: req.MinDisk, minRAM: req.MinRAM, createdAt: time.Now(),
	}
	record.updatedAt = record.createdAt
	err := database.WithTx(ctx, svc.pool, func(tx database.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO images (id, name, project_id, status, visibility, disk_format, container_format, min_disk_gb, min_ram_mb, rbd_pool, rbd_image, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		`, record.id, record.name, owner, record.status, visibility, *record.diskFormat, *record.containerFormat,
			req.MinDisk, req.MinRAM, svc.cephPool, "image-"+record.id, record.createdAt, record.updatedAt); err != nil {
			return fmt.Errorf("insert image: %w", err)
		}
		return insertTags(ctx, tx, record.id, req.Tags)
	})
	if err != nil {
		return nil, err
	}
	created := record.view()
	created["protected"] = req.Protected
	created["tags"] = req.Tags
	return created, nil
}

// insertTags stores a new image's tags. The dedicated PUT uses the same ON CONFLICT DO NOTHING, so
// a create repeating a tag stays legal (SPEC-031).
func insertTags(ctx context.Context, tx database.Tx, imageID string, tags []string) error {
	for _, tag := range tags {
		if _, err := tx.Exec(ctx, `
			INSERT INTO image_tags (image_id, tag) VALUES ($1, $2)
			ON CONFLICT (image_id, tag) DO NOTHING
		`, imageID, tag); err != nil {
			return fmt.Errorf("insert tag of image %s: %w", imageID, err)
		}
	}
	return nil
}

// ListImages lists the images the caller may read: the query as upstream's deserializer checks it
// (images.py:1663-1690), then get_images on the caller's project (:549-553), then the list.
func (svc *Service) ListImages(c *gin.Context) {
	projectID := c.GetString("project_id")

	// The filters upstream's own visibility rules take (glance/api/v2/images.py).
	visibility := c.Query("visibility")
	switch visibility {
	case "", "public", "private", "shared", "community", "all":
	default:
		common.SendError(c, common.NewBadRequestError("Invalid visibility value: "+visibility))
		return
	}
	memberStatus := c.DefaultQuery("member_status", "accepted")
	switch memberStatus {
	case "pending", "accepted", "rejected", "all":
	default:
		common.SendError(c, common.NewBadRequestError("Invalid status: "+memberStatus))
		return
	}
	if !svc.authorize(c, common.CallerTarget(c)) {
		return
	}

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

	// Which images the list holds follows upstream (glance/db/sqlalchemy/api.py
	// _select_images_query and _image_get_all, SPEC-020 FR-026): an administrator's list
	// starts from every image; anyone else's from public and community images, their own,
	// and shared images whose membership has member_status (accepted unless asked).
	// ?visibility= keeps one visibility, or "all" keeps everything; without it, community
	// images are left out unless they are the caller's own. Narrower than reading one image
	// (common.ImageVisibleSQL): a pending share can be shown but is not listed by default.
	//
	// The caller and the membership status are each read by several placeholders, so each is
	// appended once and its placeholder reused.
	f := &common.SQLFilter{}
	caller := f.Arg(common.CallerProjectID(projectID))
	admin := f.Arg(common.HasRole(c, common.RoleAdmin))
	membership := f.Arg(memberStatus)
	f.Cond("(" + admin + `
		OR i.visibility IN ('public', 'community')
		OR i.project_id::text = ` + caller + `
		OR (i.visibility = 'shared' AND ` + caller + ` <> '' AND EXISTS (
			SELECT 1 FROM image_members m
			WHERE m.image_id = i.id
			  AND ` + common.MemberIDMatches("m.member_id", caller) + `
			  AND (` + membership + ` = 'all' OR m.status = ` + membership + `))))`)
	switch visibility {
	case "":
		f.Cond("(i.visibility <> 'community' OR i.project_id::text = " + caller + ")")
	case "all":
	default:
		f.Eq("i.visibility", visibility)
	}
	if status := c.Query("status"); status != "" {
		f.Eq("i.status", status)
	}

	// The remaining standard Glance v2 list parameters (glance's ALLOWED_PARAMS):
	// name, disk_format, container_format, size_min, size_max, owner, tag. All are
	// exact matches upstream. They were silently ignored before, which broke the
	// terraform-provider-openstack image data source (it sends `name` server-side
	// and does no client-side matching) and `openstack image list --tag` (SPEC-031).
	if name := c.Query("name"); name != "" {
		f.Eq("i.name", name)
	}
	if diskFormat := c.Query("disk_format"); diskFormat != "" {
		f.Eq("i.disk_format", diskFormat)
	}
	if containerFormat := c.Query("container_format"); containerFormat != "" {
		f.Eq("i.container_format", containerFormat)
	}
	// size_min/size_max are byte bounds; a NULL size (a queued image) matches
	// neither, which is upstream's behaviour too.
	if sizeMin := c.Query("size_min"); sizeMin != "" {
		if n, err := strconv.ParseInt(sizeMin, 10, 64); err == nil && n >= 0 {
			f.Cond("i.size_bytes >= " + f.Arg(n))
		} else {
			common.SendError(c, common.NewBadRequestError("Invalid size_min value: "+sizeMin))
			return
		}
	}
	if sizeMax := c.Query("size_max"); sizeMax != "" {
		if n, err := strconv.ParseInt(sizeMax, 10, 64); err == nil && n >= 0 {
			f.Cond("i.size_bytes <= " + f.Arg(n))
		} else {
			common.SendError(c, common.NewBadRequestError("Invalid size_max value: "+sizeMax))
			return
		}
	}
	if owner := c.Query("owner"); owner != "" {
		// Dash-insensitive, like the membership comparison above — callers hold
		// the id in either spelling.
		f.Cond("replace(i.project_id::text, '-', '') = replace(" + f.Arg(owner) + ", '-', '')")
	}
	if tag := c.Query("tag"); tag != "" {
		f.Cond("EXISTS (SELECT 1 FROM image_tags t WHERE t.image_id = i.id AND t.tag = " + f.Arg(tag) + ")")
	}

	// Marker-based pagination over a TOTAL order.
	//
	// This used to order by created_at alone and resolve the marker to `created_at < $n`. created_at
	// is not unique — images uploaded by one script or seed share it — so the order was undefined
	// among ties AND the predicate excluded every row sharing the marker's timestamp rather than only
	// those before it, silently dropping the marker's siblings from the walk. id is the primary key,
	// so (created_at, id) is total and the composite comparison is exclusive of exactly one row.
	// Same defect and same fix as the compute listings in #549.
	//
	// The marker is resolved as a show resolves an image (common.ImageVisibleSQL), as upstream resolves
	// it with _image_get, and one that does not resolve is refused with upstream's 400. It used to be
	// read with no visibility at all and ignored when absent, so another project's private image
	// narrowed the listing where an unknown id did not — telling the caller that image exists.
	if marker := c.Query("marker"); marker != "" {
		var markerCreatedAt time.Time
		var markerID string
		err := svc.pool.QueryRow(c.Request.Context(),
			"SELECT i.created_at, i.id FROM images i WHERE i.id::text = $1 AND "+common.ImageVisibleSQL("i", 2, 3),
			marker, common.CallerProjectID(projectID), common.HasRole(c, common.RoleAdmin),
		).Scan(&markerCreatedAt, &markerID)
		if errors.Is(err, database.ErrNoRows) {
			common.SendError(c, common.NewBadRequestError(fmt.Sprintf("No image found with ID %s", marker)))
			return
		}
		if err != nil {
			log.Error().Err(err).Str("marker", marker).Msg("failed to resolve pagination marker")
			common.SendError(c, common.NewInternalServerError("failed to list images"))
			return
		}
		f.Cond(fmt.Sprintf("(i.created_at, i.id) < (%s, %s)", f.Arg(markerCreatedAt), f.Arg(markerID)))
	}

	where := f.Where()
	limitOffset := fmt.Sprintf(" LIMIT %s OFFSET %s", f.Arg(limit), f.Arg(offset))
	rows, err := svc.pool.Query(c.Request.Context(), `
		SELECT `+imageRecordColumns+`
		FROM images i`+where+`
		ORDER BY i.created_at DESC, i.id DESC`+limitOffset, f.Args()...)

	if err != nil {
		log.Error().Err(err).Str("operation", "list_images").Msg("failed to query images")
		common.SendError(c, common.NewInternalServerError("failed to list images"))
		return
	}
	defer rows.Close()

	var images []gin.H
	for rows.Next() {
		row, err := scanImageRecord(rows)
		if err != nil {
			log.Error().Err(err).Str("operation", "list_images").Msg("failed to scan an image row")
			common.SendError(c, common.NewInternalServerError("failed to read results"))
			return
		}
		images = append(images, row.view())
	}
	if err := rows.Err(); err != nil {
		log.Error().Err(err).Msg("rows iteration error")
		common.SendError(c, common.NewInternalServerError("failed to read results"))
		return
	}

	if images == nil {
		images = []gin.H{}
	}

	c.JSON(http.StatusOK, gin.H{
		"images": images,
		"schema": "/v2/schemas/images",
		"first":  "/v2/images",
	})
}

// imageCacheKey names a cached image entry, scoped to the caller: its project, and whether
// it reads as an administrator.
//
// The caller is part of the key because GetImage reads the cache BEFORE applying its
// visibility predicate (common.ImageVisibleSQL). Keyed on the image alone, the first fetch
// by an owner populated an entry that any authenticated caller knowing the id could then
// read for the whole TTL, where the uncached answer is 404. An administrator reads every
// image, so its entries must not reach a member of the same project. Same shape as
// networkCacheKey in internal/neutron, raised on PR #79.
func imageCacheKey(projectID string, admin bool, imageID string) string {
	scope := "member"
	if admin {
		scope = "admin"
	}
	return "image:" + projectID + ":" + scope + ":" + imageID
}

// noImageFound is upstream's 404 for an image the caller cannot see, on show, patch, data, staging,
// import and the actions (glance/api/v2/images.py, image_data.py, image_actions.py).
func noImageFound(imageID string) *common.OpenStackError {
	return common.NewItemNotFoundError("No image found with ID " + imageID)
}

// imageNotFound is upstream's 404 for an image the caller cannot see, on tags, members and the cache
// (image_tags.py, image_members.py, cached_images.py).
func imageNotFound(imageID string) *common.OpenStackError {
	return common.NewItemNotFoundError(fmt.Sprintf("Image %s not found.", imageID))
}

// lookupImage is the visibility lookup each route on one image starts with, before any rule
// (common.ImageVisibleSQL, upstream's image_repo.get): an image the caller cannot see answers
// notFound, as one that does not exist. ok is false once the answer is written.
func (svc *Service) lookupImage(c *gin.Context, imageID string, notFound *common.OpenStackError) (imageRef, bool) {
	img, err := svc.readImageRef(c, imageID)
	switch {
	case errors.Is(err, database.ErrNoRows):
		common.SendError(c, notFound)
	case err != nil:
		log.Error().Err(err).Str("image_id", imageID).Msg("failed to look up image")
		common.SendError(c, common.NewInternalServerError("failed to look up image"))
	default:
		return img, true
	}
	return imageRef{}, false
}

// readImageRef reads what the visibility lookup reads of an image the caller may see.
func (svc *Service) readImageRef(c *gin.Context, imageID string) (img imageRef, err error) {
	var owner sql.NullString
	err = svc.pool.QueryRow(c.Request.Context(),
		`SELECT i.id, i.project_id, i.visibility, i.status, i.size_bytes,
		        COALESCE(i.disk_format, ''), COALESCE(i.container_format, '')
		 FROM images i WHERE i.id::text = $1 AND `+common.ImageVisibleSQL("i", 2, 3),
		imageID, common.CallerProjectID(c.GetString("project_id")), common.HasRole(c, common.RoleAdmin),
	).Scan(&img.id, &owner, &img.visibility, &img.status, &img.size, &img.diskFormat, &img.containerFormat)
	img.owner = owner.String
	img.consumer = consumerOf(c, img.owner, img.visibility)
	return img, err
}

// authorizeImage is lookupImage, then the route's rule on the image's owner (member@owner), preceded
// by before. ok is false once a refusal is written.
func (svc *Service) authorizeImage(c *gin.Context, imageID string, notFound *common.OpenStackError, before ...common.Rule) (imageRef, bool) {
	img, ok := svc.lookupImage(c, imageID, notFound)
	if !ok || !svc.authorize(c, img.ownerTarget(), before...) {
		return imageRef{}, false
	}
	return img, true
}

// GetImage returns a single image: the visibility lookup, then get_image.
func (svc *Service) GetImage(c *gin.Context) {
	svc.showImage(c, true)
}

// showImage answers an image the caller may read; authorize checks get_image after the lookup, as
// GetImage does. A patch shows the image it has just written, authorized already.
func (svc *Service) showImage(c *gin.Context, authorize bool) {
	image, cached, ok := svc.imageView(c, c.Param("id"))
	if !ok || authorize && !svc.authorize(c, viewTarget(image)) {
		return
	}
	if !cached && svc.cache != nil {
		svc.cache.TrySet(c.Request.Context(), callerImageCacheKey(c, image["id"].(string)), image, 1*time.Hour)
	}
	c.JSON(http.StatusOK, image)
}

// callerImageCacheKey is imageCacheKey for the caller of c.
func callerImageCacheKey(c *gin.Context, imageID string) string {
	return imageCacheKey(c.GetString("project_id"), common.HasRole(c, common.RoleAdmin), imageID)
}

// imageView is the view of an image the caller may read, cached or read, and whether it came from
// the cache. The cache is tried first. Its key is scoped to the caller (imageCacheKey): the entry is
// read before any visibility predicate, so an unscoped key would serve one tenant's private image to
// another. A cached view was visible to the key's callers, and carries what get_image binds to
// (viewTarget). ok is false once the answer is written.
func (svc *Service) imageView(c *gin.Context, imageID string) (image gin.H, cached, ok bool) {
	if svc.cache != nil && svc.cache.Get(c.Request.Context(), callerImageCacheKey(c, imageID), &image) == nil {
		return image, true, true
	}
	image, err := svc.queryImageView(c, imageID)
	switch {
	case errors.Is(err, database.ErrNoRows):
		common.SendError(c, noImageFound(imageID))
	case err != nil:
		log.Error().Err(err).Str("operation", "get_image").Str("image_id", imageID).Msg("failed to read image")
		common.SendError(c, common.NewInternalServerError("failed to get image"))
	default:
		return image, false, true
	}
	return nil, false, false
}

// queryImageView reads the view of an image the caller may read, by id or by name (a Lightstack
// extension), by upstream's rule for reading one image (SPEC-020 FR-026), with its tags.
func (svc *Service) queryImageView(c *gin.Context, imageID string) (gin.H, error) {
	row, err := scanImageRecord(svc.pool.QueryRow(c.Request.Context(), `
		SELECT `+imageRecordColumns+`
		FROM images i
		WHERE (i.id::text = $1 OR i.name = $1) AND `+common.ImageVisibleSQL("i", 2, 3)+`
		LIMIT 1
	`, imageID, common.CallerProjectID(c.GetString("project_id")), common.HasRole(c, common.RoleAdmin)))
	if err != nil {
		return nil, err
	}
	tags, err := svc.imageTags(c.Request.Context(), row.id)
	image := row.view()
	image["tags"] = tags
	return image, err
}

// imageTags reads an image's tags, in order; never nil.
func (svc *Service) imageTags(ctx context.Context, imageID string) ([]string, error) {
	rows, err := svc.pool.Query(ctx, "SELECT tag FROM image_tags WHERE image_id = $1 ORDER BY tag", imageID)
	if err != nil {
		return nil, fmt.Errorf("query tags of image %s: %w", imageID, err)
	}
	defer rows.Close()
	tags := []string{}
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, fmt.Errorf("scan a tag of image %s: %w", imageID, err)
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

// imageRecord is an image's row as its views render it.
type imageRecord struct {
	id, name, status, visibility string
	owner                        sql.NullString // NULL for an ownerless image
	// Nullable, and null in upstream's schema until set. A plain string would make pgx end the whole
	// result set on one image without formats, failing every caller's list.
	diskFormat, containerFormat *string
	size                        sql.NullInt64
	checksum                    sql.NullString
	minDisk, minRAM             int
	createdAt, updatedAt        time.Time
}

// imageRecordColumns are the columns scanImageRecord reads, in its order, of the images row aliased i.
const imageRecordColumns = `i.id, i.name, i.status, i.visibility, i.project_id, i.disk_format, i.container_format,
	i.size_bytes, i.checksum, i.min_disk_gb, i.min_ram_mb, i.created_at, i.updated_at`

// scanImageRecord reads one row of imageRecordColumns.
func scanImageRecord(row interface{ Scan(dest ...any) error }) (imageRecord, error) {
	var r imageRecord
	err := row.Scan(&r.id, &r.name, &r.status, &r.visibility, &r.owner, &r.diskFormat, &r.containerFormat,
		&r.size, &r.checksum, &r.minDisk, &r.minRAM, &r.createdAt, &r.updatedAt)
	return r, err
}

// view is the image as its views render it (images.py _format_image), tags aside. owner is null for
// an ownerless image, as upstream renders an owner of None.
func (r imageRecord) view() gin.H {
	image := gin.H{
		"id":               r.id,
		"name":             r.name,
		"status":           r.status,
		"visibility":       r.visibility,
		"owner":            nil,
		"disk_format":      r.diskFormat,
		"container_format": r.containerFormat,
		"min_disk":         r.minDisk,
		"min_ram":          r.minRAM,
		"created_at":       r.createdAt.Format(time.RFC3339),
		"updated_at":       r.updatedAt.Format(time.RFC3339),
		"self":             fmt.Sprintf("/v2/images/%s", r.id),
		"file":             fmt.Sprintf("/v2/images/%s/file", r.id),
		"schema":           "/v2/schemas/image",
	}
	if r.owner.Valid {
		image["owner"] = r.owner.String
	}
	if r.size.Valid {
		image["size"] = r.size.Int64
	}
	if r.checksum.Valid && r.checksum.String != "" {
		image["checksum"] = r.checksum.String
	}
	return image
}

// viewTarget is the target of an image as its view renders it: what a show, cached or not, binds
// get_image to.
func viewTarget(image gin.H) common.Target {
	owner, _ := image["owner"].(string)
	visibility, _ := image["visibility"].(string)
	return imageRef{owner: owner, visibility: visibility}.ownerTarget()
}

// imageInUse reports whether any instance boots from the image (instances.image_id)
// or any volume was cloned from it (volumes.source_image_id) — either pins the image
// against deletion (OpenStack-standard 409). Independent local copies do not set
// source_image_id, so they do not pin.
func (svc *Service) imageInUse(ctx context.Context, imageID string) (bool, error) {
	var inUse bool
	err := svc.pool.QueryRow(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM instances WHERE image_id = $1
			UNION ALL
			SELECT 1 FROM volumes WHERE source_image_id = $1)`,
		imageID,
	).Scan(&inUse)
	return inUse, err
}

// DeleteImage removes an image: the visibility lookup, then delete_image on the image's owner
// (member@owner; 403 for a visible image, 404 for an invisible one), 409 when in use, 204 on
// success.
func (svc *Service) DeleteImage(c *gin.Context) {
	imageID := c.Param("id")
	ctx := c.Request.Context()

	if _, ok := svc.authorizeImage(c, imageID,
		common.NewItemNotFoundError(fmt.Sprintf("Failed to find image %s to delete", imageID))); !ok {
		return
	}

	inUse, err := svc.imageInUse(ctx, imageID)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_image_inuse_check").Str("image_id", imageID).Msg("failed to check image usage")
		common.SendError(c, common.NewInternalServerError("failed to delete image"))
		return
	}
	if inUse {
		common.SendError(c, common.NewConflictError("image is in use by one or more instances or volumes"))
		return
	}

	// Delete from the database by id (authorization verified above) and confirm a row
	// was removed, so a no-op delete surfaces as 404 rather than a false success
	// (F6, FR-015). The former `AND project_id = $2` never matched a public image —
	// whose project_id is NULL — which was the root cause of the silent no-op.
	tag, err := svc.pool.Exec(ctx, "DELETE FROM images WHERE id = $1", imageID)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_image_db").Str("image_id", imageID).Msg("failed to delete image from database")
		common.SendError(c, common.NewInternalServerError("failed to delete image"))
		return
	}
	if tag.RowsAffected() == 0 {
		common.SendError(c, common.NewNotFoundError("image"))
		return
	}

	// Delete from storage (best effort — the metadata row is already gone, so the API
	// result stays 204). Log a failure: nothing will retry it, so the backend object is
	// orphaned and this line is the only record of which image it belonged to.
	if err := svc.imageStore.DeleteImage(ctx, imageID); err != nil {
		log.Warn().Err(err).Str("image_id", imageID).Msg("image row deleted but backend object delete failed; object may be orphaned")
	}

	// Invalidate cache. Entries are keyed per caller (imageCacheKey), so evicting this image
	// means evicting every project's view of it, not just the deleter's.
	// (Only `image:<project>:<scope>:<id>` keys are ever written — imageCacheKey —
	// so this one pattern is the complete eviction.)
	if svc.cache != nil {
		svc.cache.TryDeletePattern(ctx, "image:*:"+imageID)
	}

	c.Status(http.StatusNoContent)
}

// imageFieldKind is the column's type, so a value of the wrong shape is refused as a
// client error rather than handed to PostgreSQL to reject as a fault (FR-012).
type imageFieldKind int

const (
	imageFieldString imageFieldKind = iota
	imageFieldInt
	imageFieldProject // a project id: the owner
)

// ownerColumn is the column `/owner` writes, which only an administrator may (UpdateImage), and
// visibilityColumn the one `/visibility` writes, which some values need a rule of their own for.
const (
	ownerColumn      = "project_id"
	visibilityColumn = "visibility"
)

type imageUpdateField struct {
	column string
	kind   imageFieldKind
	// allowed, when non-empty, is the closed set of values this property may take.
	// Type-checking alone let any string through; see imageVisibilities.
	allowed []string
}

// imageVisibilities is the visibility vocabulary this product HONOURS: upstream's whole
// set. Every value is honoured on read (common.ImageVisibleSQL and ListImages, SPEC-020
// FR-026) — a `shared` image is read by the projects it is shared with, through
// image_members, and a `community` image by anyone.
//
// The value used to be type-checked and not domain-checked, so any string was stored and
// answered 200. An unrecognised visibility is none of these four, so the image then read
// as owner-only, which fails closed but is still a success the product did not carry out —
// the silent success this feature exists to remove, and the same reason the server-list
// filters refuse `host` rather than ignoring it. A closed set refuses it instead and names
// the accepted values.
var imageVisibilities = []string{"public", "private", "shared", "community"}

// validImageVisibility is shared by the create and patch paths so the two cannot accept
// different vocabularies — they did, and only the patch path was reviewed.
func validImageVisibility(v string) bool {
	return slices.Contains(imageVisibilities, v)
}

// imageUpdateFields is the set of paths a patch may write. Unchanged by
// SPEC-025-followup: this feature makes the handler honest about what it will NOT write,
// it does not widen what can be written. SPEC-039 adds /owner, upstream's administrator-only
// write.
//
// All of them are Glance BASE properties carrying a schema-defined default, which is why
// `remove` is refused for every one of them (FR-011) — there is no absent state to restore
// them to, and resetting one to its default would make `remove` a synonym for a write the
// client never asked for.
var imageUpdateFields = map[string]imageUpdateField{
	"/name":       {"name", imageFieldString, nil},
	"/visibility": {visibilityColumn, imageFieldString, imageVisibilities},
	"/min_disk":   {"min_disk_gb", imageFieldInt, nil},
	"/min_ram":    {"min_ram_mb", imageFieldInt, nil},
	// The owner: an administrator's write only (UpdateImage). Lightstack's owner is a project id.
	"/owner": {ownerColumn, imageFieldProject, nil},
}

func allowedImageUpdateField(path string) (string, bool) {
	f, ok := imageUpdateFields[path]
	return f.column, ok
}

// UpdateImage applies a JSON-Patch document to an image (SPEC-025-followup US2).
//
// The media type is `application/openstack-images-v2.1-json-patch`, which upstream defines
// as conforming to RFC 6902 — so `add`, `remove` and `replace` are all part of the
// contract. This handler previously applied only `replace`, `continue`d past every other
// operation and every non-allowlisted path, then fell through to GetImage and answered
// **200 with the unchanged image**. `openstack image set --min-disk N` sends `add`, so the
// documented way to set a property reported success and did nothing, silently in both
// directions: the only log line fired when a `replace` UPDATE errored, so a discarded
// operation left no trace at all.
//
// Three properties the shape below exists to guarantee:
//
//   - ATOMIC (FR-014). The whole document becomes ONE update statement, so it cannot
//     half-apply. The previous form ran an Exec per operation and logged-and-continued on
//     failure, which is how a partial write was reachable.
//   - NO SILENT SUCCESS (FR-012, FR-013). Every operation and path the handler cannot
//     honour is refused, naming what was refused. Nothing is discarded.
//   - NO ZERO-ROW SUCCESS (FR-015). RowsAffected is checked. The trailing GetImage already
//     answered 404 for a missing or other-project image, so this was the right answer for
//     the wrong reason — the UPDATE matched nothing and nobody looked.
func (svc *Service) UpdateImage(c *gin.Context) {
	imageID := c.Param("id")

	var updates []map[string]any
	if err := c.ShouldBindJSON(&updates); err != nil {
		common.SendError(c, common.NewBadRequestError("request body must be a JSON-Patch document (an array of operations)"))
		return
	}

	ops, perr := planImagePatch(updates)
	if perr != nil {
		common.SendError(c, perr)
		return
	}

	img, ok := svc.lookupImage(c, imageID, noImageFound(imageID))
	if !ok {
		return
	}
	if len(ops) == 0 {
		// An empty document changes nothing, checks no rule and is not an error; the client still
		// gets the image, which is what upstream returns (images.py:623-628). Nothing was written,
		// so nothing is evicted.
		common.MarkEvaluated(c)
		svc.showImage(c, false)
		return
	}
	if !svc.authorizePatch(c, img, ops) {
		return
	}
	if perr := resolveOwners(ops); perr != nil {
		common.SendError(c, perr)
		return
	}

	matched, err := applyImagePatch(c.Request.Context(), svc.pool, img.id, ops)
	if err != nil {
		log.Error().Err(err).Str("operation", "update_image").Str("image_id", imageID).Msg("failed to apply image patch")
		common.SendError(c, common.NewInternalServerError("failed to update image"))
		return
	}
	if !matched {
		// The image went between the lookup and the write.
		common.SendError(c, noImageFound(imageID))
		return
	}

	// Evict before re-reading. showImage below tries the cache first, so without this the
	// response is the pre-patch body and every caller's view stays stale for the whole TTL.
	// Entries are keyed per caller (imageCacheKey), so evicting this image means evicting
	// every project's view of it, not just the patcher's — same as DeleteImage.
	svc.evictImage(c.Request.Context(), imageID)

	// The response reports the applied state (FR-016).
	svc.showImage(c, false)
}

// planPatchOperation validates ONE operation and reports the field it writes and the
// coerced value.
//
// It RETURNS the refusal rather than sending it. Keeping *gin.Context out is the point:
// all five refusals below are then reachable from a unit test, where previously the only
// way to exercise any of them was an HTTP request — which is how a value-coercion defect
// survived nine passing tests that bound their JSON with a decoder production does not use.
func planPatchOperation(update map[string]any) (imageUpdateField, any, *common.OpenStackError) {
	var none imageUpdateField

	op, ok := update["op"].(string)
	if !ok {
		return none, nil, common.NewBadRequestError("each patch operation must carry a string \"op\"")
	}
	path, ok := update["path"].(string)
	if !ok {
		return none, nil, common.NewBadRequestError("each patch operation must carry a string \"path\"")
	}

	// `remove` is refused for every writable path (FR-011): all four are base properties
	// with schema defaults, so none has an absent state. Upstream answers 403 for a base
	// property, which is also what it answers for the unwritable paths below — the two
	// refusals are the same kind of thing.
	if op == "remove" {
		return none, nil, common.NewForbiddenError(fmt.Sprintf(
			"Cannot remove %s: it is a base image property with a schema default and cannot be absent. Set a value with replace instead.", path))
	}
	if op != "add" && op != "replace" {
		return none, nil, common.NewBadRequestError(fmt.Sprintf(
			"Unsupported patch operation %q; this service implements add and replace", op))
	}

	// `add` and `replace` are the SAME write for these four scalar properties: each is one
	// column on one row, so setting a property that has no value and replacing one that
	// does are indistinguishable at the storage layer (FR-010).
	field, ok := imageUpdateFields[path]
	if !ok {
		return none, nil, common.NewForbiddenError(fmt.Sprintf(
			"Cannot modify %s: it is not a client-writable image property", path))
	}

	value, err := coerceImagePatchValue(field, path, update["value"])
	if err != nil {
		return none, nil, err
	}
	return field, value, nil
}

// patchOp is one validated operation of a patch document: the field it writes and the value.
type patchOp struct {
	field imageUpdateField
	value any
}

// authorizePatch checks a patch document's operations in order, as upstream's update does
// (images.py:617-721): `/owner` is the administrator's, context_is_admin before any rule (:668-669,
// :689-690); `/visibility` checks the rule its value needs of its own, then modify_image; every
// other path modify_image.
func (svc *Service) authorizePatch(c *gin.Context, img imageRef, ops []patchOp) bool {
	for _, op := range ops {
		if !svc.authorizeOperation(c, img, op) {
			return false
		}
	}
	return true
}

// authorizeOperation checks one operation of a patch document (authorizePatch).
func (svc *Service) authorizeOperation(c *gin.Context, img imageRef, op patchOp) bool {
	switch op.field.column {
	case ownerColumn:
		if !svc.requireAdmin(c, "Owner can't be updated by non admin.") {
			return false
		}
	case visibilityColumn:
		visibility, _ := op.value.(string)
		if !svc.authorizeVisibility(c, img.ownerTarget(), visibility) {
			return false
		}
	}
	return svc.authorize(c, img.ownerTarget())
}

// planImagePatch validates the ENTIRE document and reports its operations, in order.
//
// Validating everything before returning is what makes the operation atomic: a refusal
// happens before any statement is built, so there is no partial state to roll back. The
// previous form ran an Exec per operation and logged-and-continued on failure, which is
// how a half-applied patch was reachable.
func planImagePatch(updates []map[string]any) ([]patchOp, *common.OpenStackError) {
	ops := make([]patchOp, 0, len(updates))
	for _, update := range updates {
		field, value, err := planPatchOperation(update)
		if err != nil {
			return nil, err
		}
		ops = append(ops, patchOp{field, value})
	}
	return ops, nil
}

// applyImagePatch writes the plan as ONE statement and reports whether a row matched.
//
// The bool is not a convenience: a zero-row UPDATE means the image went after the lookup, and
// the caller has to answer 404 for it (FR-015). Who may write it, the lookup and modify_image
// decided.
func applyImagePatch(ctx context.Context, pool database.DB, imageID string, ops []patchOp) (bool, error) {
	// Last write wins for a repeated path, at its first position. PostgreSQL rejects two
	// assignments to one column in a single SET, so the document is collapsed rather than
	// passed through.
	assignments := make(map[string]any, len(ops))
	order := make([]string, 0, len(ops))
	for _, op := range ops {
		if _, seen := assignments[op.field.column]; !seen {
			order = append(order, op.field.column)
		}
		assignments[op.field.column] = op.value
	}

	var upd common.SQLUpdate
	for _, column := range order {
		upd.Set(column, assignments[column])
	}
	upd.Set("updated_at", time.Now())
	query := fmt.Sprintf("UPDATE images SET %s WHERE id::text = %s",
		upd.Assignments(), upd.Arg(imageID))

	tag, err := pool.Exec(ctx, query, upd.Args()...)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// coerceImagePatchValue checks a patch value against its column's type and returns the
// value to write, or the client error to answer with.
//
// A NUMBER ARRIVES AS json.Number, NOT float64. `internal/middleware` sets
// `binding.EnableDecoderUseNumber = true` in a package `init()`, so every JSON number
// bound into an `any` reaches a handler as json.Number — a string type. Nova's handlers
// document this in three separate places; cinder's os-extend action branches on it
// explicitly.
//
// This function accepted only float64 on its first pass, so EVERY integer patch was
// refused with 400 "Invalid field value" — `openstack image set --min-disk 10` traded one
// silent failure for a loud wrong one. Found on the 2026-09-02 real-mode host run, and NOT
// by the unit tests: the flag is set by an `init()` in a package the glance test harness
// never imported, so the tests bound numbers as float64 and asserted a shape production
// never produces. The harness now imports it (see image_patch_test.go).
//
// float64 is still accepted: a caller that binds without the flag is not wrong, and a
// coercion that works either way cannot be broken by a change in link order.
func coerceImagePatchValue(field imageUpdateField, path string, raw any) (any, *common.OpenStackError) {
	switch field.kind {
	case imageFieldInt:
		n, ok := patchInt(raw)
		if !ok {
			return nil, common.NewInvalidValueError(path, fmt.Sprintf("%v", raw), "an integer")
		}
		return n, nil
	case imageFieldString:
		s, ok := raw.(string)
		if !ok {
			return nil, common.NewInvalidValueError(path, fmt.Sprintf("%v", raw), "a string")
		}
		// A closed set is checked HERE rather than left to PostgreSQL, which has no
		// constraint on these columns (images.visibility is a VARCHAR(50) with no CHECK on
		// its values), so an unhonoured value would simply be stored.
		if len(field.allowed) > 0 && !slices.Contains(field.allowed, s) {
			return nil, common.NewInvalidValueError(path, s, strings.Join(field.allowed, " or "))
		}
		return s, nil
	case imageFieldProject:
		// Whether it names a project is Lightstack's own check, after the administrator's
		// (storedOwner).
		if err := checkOwnerValue(path, raw); err != nil {
			return nil, err
		}
		return raw, nil
	}
	return nil, common.NewBadRequestError(fmt.Sprintf("unhandled property %s", path))
}

// checkOwnerValue is upstream's schema for an owner: a string of at most 255 characters, or null
// (images.py:1943-1947), checked before any rule on a create and on a patch.
func checkOwnerValue(path string, raw any) *common.OpenStackError {
	if s, ok := raw.(string); raw != nil && (!ok || utf8.RuneCountInString(s) > 255) {
		return common.NewInvalidValueError(path, fmt.Sprintf("%v", raw), "a string of at most 255 characters")
	}
	return nil
}

// storedOwner is an owner, raw a string or nil (checkOwnerValue), as Lightstack stores it: a project
// id, or NULL for none. Upstream stores any string; the owner column is a UUID, so anything else is
// refused, after every check upstream makes.
func storedOwner(path string, raw any) (sql.NullString, *common.OpenStackError) {
	if raw == nil {
		return sql.NullString{}, nil
	}
	s, _ := raw.(string)
	p, err := uuid.Parse(s)
	if err != nil {
		return sql.NullString{}, common.NewInvalidValueError(path, s, "a project id")
	}
	return sql.NullString{String: p.String(), Valid: true}, nil
}

// resolveOwners turns each `/owner` value of an authorized patch into the owner it stores, a project
// id or NULL.
func resolveOwners(ops []patchOp) *common.OpenStackError {
	for i := range ops {
		if ops[i].field.column != ownerColumn {
			continue
		}
		owner, err := storedOwner("/owner", ops[i].value)
		if err != nil {
			return err
		}
		ops[i].value = owner
	}
	return nil
}

// patchInt narrows a bound JSON value to an integer, accepting every shape the decoder can
// produce for one. A bool is deliberately NOT accepted: Go would not convert it anyway, and
// `{"value": true}` for min_disk is a client error rather than a 1.
func patchInt(raw any) (int64, bool) {
	switch v := raw.(type) {
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case float64:
		if v != float64(int64(v)) {
			return 0, false
		}
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	}
	return 0, false
}

// UploadImageData uploads image data: the visibility lookup, then upload_image on the image's owner.
// Ownership, not visibility: seeing a public image must not grant write access to its bytes —
// otherwise anyone could poison an operator-staged public base image that every tenant boots from.
func (svc *Service) UploadImageData(c *gin.Context) {
	imageID := c.Param("id")
	if _, ok := svc.authorizeImage(c, imageID, noImageFound(imageID)); !ok {
		return
	}

	// Bound the upload: without a cap an unbounded
	// stream lands on disk (and, in local mode, is normalized) until the
	// host fills. Same default as upstream Glance's image_size_cap.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, svc.uploadCap)

	// Claim the queued image atomically: only one request may write its bytes.
	defer svc.inFlight.Hold(imageID)()
	claimed, err := svc.claimImageData(c.Request.Context(), imageID, "saving")
	if err != nil {
		log.Error().Err(err).Str("image_id", imageID).Msg("failed to mark image as saving")
		common.SendError(c, common.NewInternalServerError("failed to start image upload"))
		return
	}
	if !claimed {
		common.SendError(c, common.NewConflictError("image data already exists"))
		return
	}
	active := false
	defer func() {
		if !active {
			// A failed or disconnected upload must not leave the image in saving.
			svc.abandonImageData(imageID, "saving")
		}
	}()

	body := &recordingReader{r: c.Request.Body}
	if err := svc.storeImageData(c.Request.Context(), imageID, "saving", body); err != nil {
		common.SendError(c, svc.uploadFailure(imageID, body, err))
		return
	}
	active = true
	c.Status(http.StatusNoContent)
}

// uploadFailure is the answer to an upload whose write failed: 413 over the cap (upstream's answer
// to image_size_cap, not a storage failure), 400 for a client that went away under a release that
// says so, 503 for the store or the finalise.
func (svc *Service) uploadFailure(imageID string, body *recordingReader, err error) *common.OpenStackError {
	var tooLarge *http.MaxBytesError
	var storeErr *imageStoreError
	switch {
	case errors.As(err, &tooLarge):
		return common.NewRequestEntityTooLargeError("Image data exceeds the maximum upload size")
	case body.err != nil && svc.release.Image.DisconnectIsClientError:
		return common.NewBadRequestError(clientDisconnected)
	case errors.As(err, &storeErr):
		log.Error().Err(err).Str("operation", "upload_image").Str("image_id", imageID).Msg("failed to upload image to storage")
		return common.NewServiceUnavailableError("failed to upload image")
	}
	log.Error().Err(err).Str("image_id", imageID).Msg("failed to finalize image upload")
	return common.NewServiceUnavailableError("failed to finalize image upload")
}

// downloadOrder reads ?prefer= (Hibiscus, StorePreference): the named stores first, in the order
// given, then the rest in their configured order; items are trimmed and empty ones dropped, as
// upstream. A store that is not configured is refused. nil means the configured order, which is
// also what a release without store preference always uses (Gazpacho ignores the parameter).
func (svc *Service) downloadOrder(prefer string) ([]string, *common.OpenStackError) {
	if !svc.release.Image.StorePreference {
		return nil, nil
	}
	configured := svc.imageStore.Stores()
	var order []string
	for _, store := range strings.Split(prefer, ",") {
		store = strings.TrimSpace(store)
		if store == "" || slices.Contains(order, store) {
			continue
		}
		if !slices.Contains(configured, store) {
			return nil, common.NewBadRequestError(fmt.Sprintf("Store '%s' is not configured.", store))
		}
		order = append(order, store)
	}
	if order == nil {
		return nil, nil
	}
	for _, store := range configured {
		if !slices.Contains(order, store) {
			order = append(order, store)
		}
	}
	return order, nil
}

// clientDisconnected is Hibiscus's answer to an upload its client cut short (glance/common/wsgi.py),
// with DisconnectIsClientError; the image is queued again either way (SPEC-038 FR-011).
const clientDisconnected = "Client disconnected during chunked upload."

// recordingReader keeps the first error reading a request body that is neither its end nor the
// upload cap: the client went away before it sent everything — a short Content-Length body, a reset
// connection, a cancelled request. It tells a disconnect from a store failure.
type recordingReader struct {
	r   io.Reader
	err error
}

func (b *recordingReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	var tooLarge *http.MaxBytesError
	if err != nil && err != io.EOF && !errors.As(err, &tooLarge) && b.err == nil {
		b.err = err
	}
	return n, err
}

// imageStoreError is a failure of the store write itself, as against the finalise after it.
type imageStoreError struct{ err error }

func (e *imageStoreError) Error() string { return "store image data: " + e.err.Error() }
func (e *imageStoreError) Unwrap() error { return e.err }

// storeImageData writes body as the image's data and publishes it from the claimed status from,
// the one path an upload and a web-download import share. The bytes are hashed on the way, so the
// image's checksum (MD5, Glance convention) is recorded: it lets a lazily fetched base be verified
// on boot (SPEC-014 FR-002/FR-017).
func (svc *Service) storeImageData(ctx context.Context, imageID, from string, body io.Reader) error {
	hasher := md5.New() // #nosec G401 -- Glance checksum is MD5 (compatibility), not a security control
	size, normalizedToRaw, err := svc.imageStore.UploadImage(ctx, imageID, io.TeeReader(body, hasher))
	if err != nil {
		return &imageStoreError{err}
	}
	return svc.finishImageData(ctx, imageID, from, size, normalizedToRaw, hex.EncodeToString(hasher.Sum(nil)))
}

// claimImageData claims a queued image for a data write (an upload: saving; a web-download
// import: importing), recording this node and process as the claim, so the node's sweep can tell a
// stopped writer's image from a live one's (SPEC-038 FR-020). It reports whether the image was
// queued. The caller holds the image in svc.inFlight from before the claim until it returns, so
// the sweep never takes a live write of this process for a leftover.
func (svc *Service) claimImageData(ctx context.Context, imageID, status string) (bool, error) {
	tag, err := svc.pool.Exec(ctx,
		`UPDATE images SET status = $1, reserved_by = $2, reserved_owner = $3, updated_at = $4
		 WHERE id = $5 AND status = 'queued'`,
		status, svc.owner.Node, svc.owner.ID, time.Now(), imageID)
	if err != nil {
		return false, fmt.Errorf("claim image %s: %w", imageID, err)
	}
	if tag.RowsAffected() != 1 {
		return false, nil
	}
	svc.evictImage(ctx, imageID)
	return true, nil
}

// abandonImageData undoes this process's claim after a failed write: it deletes whatever the
// store holds, then returns the image from its claimed status to queued, compare-and-set on the
// status and this owner. When the sweep has already set the image killed, the reset matches no row
// and the image stays killed; the delete was harmless, since a killed image takes no other writer
// (research R12). It runs detached from the request, which may already be gone. The reset waits for
// a lock another request holds as long as the database's lock wait allows, not less: given up
// early, it would leave the claim behind. One that fails all the same is returned to queued by the
// sweep, once the request has released its hold (SweepInterruptedWrites).
func (svc *Service) abandonImageData(imageID, from string) {
	if err := svc.imageStore.DeleteImage(context.Background(), imageID); err != nil {
		log.Warn().Err(err).Str("image_id", imageID).Msg("abandon: failed to delete partial image data")
	}
	ctx, cancel := context.WithTimeout(context.Background(), database.LockWait+time.Second)
	defer cancel()
	if _, err := svc.pool.Exec(ctx,
		`UPDATE images SET status = 'queued', reserved_by = NULL, reserved_owner = NULL, updated_at = $1
		 WHERE id = $2 AND status = $3 AND reserved_owner = $4`,
		time.Now(), imageID, from, svc.owner.ID); err != nil {
		log.Warn().Err(err).Str("image_id", imageID).Msg("abandon: failed to return the image to queued")
		return
	}
	svc.evictImage(ctx, imageID)
}

// finishImageData publishes only a stored object whose checksum and state were recorded
// successfully, and only while this process still holds the claim, compare-and-set on the status
// it claimed and its owner id. An unreadable normalized object must never fall back to the
// original stream's checksum: those bytes can be different.
func (svc *Service) finishImageData(ctx context.Context, imageID, from string, size int64, normalizedToRaw bool, checksum string) error {
	// Mark active and set size + checksum. Normalizing backends (local/RBD real
	// mode) store a raw base, so disk_format becomes "raw" (SPEC-009 WS-0/FR-003);
	// the S3 backend stores the bytes as-is, so its create-time disk_format is left
	// untouched rather than mislabeled "raw" (SPEC-014).
	if normalizedToRaw {
		// The recorded checksum must describe the STORED bytes: downloads serve
		// them, and EnsureLocalBase verifies a lazily fetched base against this
		// value on every boot — hashing the upload stream
		// instead broke boot-from-image on any node without the local base,
		// because MD5(raw replica) != MD5(original qcow2)).
		stored, csErr := svc.imageStore.StoredChecksum(ctx, imageID)
		if csErr != nil {
			return fmt.Errorf("hash stored image: %w", csErr)
		}
		checksum = stored
	}
	result, err := svc.pool.Exec(ctx,
		`UPDATE images SET status = 'active', size_bytes = $1,
			disk_format = CASE WHEN $2 THEN 'raw' ELSE disk_format END,
			checksum = $3, reserved_by = NULL, reserved_owner = NULL, updated_at = $4
		 WHERE id = $5 AND status = $6 AND reserved_owner = $7`,
		size, normalizedToRaw, checksum, time.Now(), imageID, from, svc.owner.ID)
	if err != nil {
		return fmt.Errorf("record active image: %w", err)
	}
	if result.RowsAffected() != 1 {
		return fmt.Errorf("image %s is no longer %s under this process's claim", imageID, from)
	}
	svc.evictImage(ctx, imageID)
	return nil
}

// DownloadImageData downloads image data: the visibility lookup; a deactivated image refused to
// anyone but an administrator; then download_image (member@visible), as upstream
// (image_data.py:479-508).
func (svc *Service) DownloadImageData(c *gin.Context) {
	imageID := c.Param("id")

	img, ok := svc.lookupImage(c, imageID, noImageFound(imageID))
	if !ok || !svc.authorizeDownload(c, img) {
		return
	}
	// Stores before state, as upstream: a store that is not configured is refused right after the
	// lookup and the download authorization (SPEC-038 FR-009).
	order, refusal := svc.downloadOrder(c.Query("prefer"))
	if refusal != nil {
		common.SendError(c, refusal)
		return
	}
	svc.writeImageData(c, img, order)
}

// authorizeDownload refuses a deactivated image to anyone but an administrator, then checks
// download_image on the image.
func (svc *Service) authorizeDownload(c *gin.Context, img imageRef) bool {
	if img.status == "deactivated" && !svc.requireAdmin(c, "The requested image has been deactivated. Image data download is forbidden.") {
		return false
	}
	return svc.authorize(c, img.ownerTarget())
}

// writeImageData answers an authorized download: the image's data from the stores in order. An
// active image has data to serve, and so has a deactivated one, which only an administrator gets
// this far with; any other is 409.
func (svc *Service) writeImageData(c *gin.Context, img imageRef, order []string) {
	if img.status != "active" && img.status != "deactivated" {
		common.SendError(c, common.NewConflictError("image is not active"))
		return
	}
	c.Header("Content-Type", "application/octet-stream")
	if img.size.Valid {
		c.Header("Content-Length", fmt.Sprintf("%d", img.size.Int64))
	}
	if err := svc.imageStore.DownloadImageFrom(c.Request.Context(), img.id, c.Writer, order); err != nil {
		// The data has started already: no JSON error can follow it.
		c.AbortWithStatus(http.StatusInternalServerError)
	}
}

// GetImageSchema returns the image schema
func (svc *Service) GetImageSchema(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"name": "image",
		"properties": gin.H{
			"id":               gin.H{"type": "string"},
			"name":             gin.H{"type": "string"},
			"status":           gin.H{"type": "string"},
			"visibility":       gin.H{"type": "string"},
			"size":             gin.H{"type": "integer"},
			"disk_format":      gin.H{"type": "string"},
			"container_format": gin.H{"type": "string"},
			"min_disk":         gin.H{"type": "integer"},
			"min_ram":          gin.H{"type": "integer"},
			"owner":            gin.H{"type": []string{"null", "string"}, "maxLength": 255},
			"created_at":       gin.H{"type": "string"},
			"updated_at":       gin.H{"type": "string"},
		},
	})
}

// GetImagesSchema returns the images list schema
func (svc *Service) GetImagesSchema(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"name": "images",
		"properties": gin.H{
			"images": gin.H{
				"type": "array",
				"items": gin.H{
					"type": "object",
					"name": "image",
				},
			},
		},
	})
}

// memberImage is the lookup each member route starts with, then upstream's first check, before any
// rule: only a shared image has members (image_members.py:75-79). notShared is the route's own
// refusal of any other image.
func (svc *Service) memberImage(c *gin.Context, imageID string, notShared *common.OpenStackError) (imageRef, bool) {
	img, ok := svc.lookupImage(c, imageID, imageNotFound(imageID))
	if !ok {
		return imageRef{}, false
	}
	if img.visibility != "shared" {
		common.SendError(c, notShared)
		return imageRef{}, false
	}
	return img, true
}

// seesEveryMember reports whether the caller reads every member row of img: an administrator, and
// the owner (a shared image has no consumer for its owner). Anyone else reads only its own row
// (glance/db/sqlalchemy/api.py:1433-1439).
func seesEveryMember(c *gin.Context, img imageRef) bool {
	return common.HasRole(c, common.RoleAdmin) || img.consumer == ""
}

// memberNotFound is upstream's 404 for a member row the caller cannot read.
func memberNotFound(memberID, imageID string) *common.OpenStackError {
	return common.NewItemNotFoundError(fmt.Sprintf("%s not found in the member list of the image %s.", memberID, imageID))
}

// imageMember is one member row of an image.
type imageMember struct {
	memberID, status     string
	createdAt, updatedAt time.Time
}

// memberColumns are the columns scanMember reads, in its order.
const memberColumns = `member_id, status, created_at, updated_at`

// scanMember reads one row of memberColumns.
func scanMember(row interface{ Scan(dest ...any) error }) (imageMember, error) {
	var m imageMember
	err := row.Scan(&m.memberID, &m.status, &m.createdAt, &m.updatedAt)
	return m, err
}

func (m imageMember) view(imageID string) gin.H {
	return gin.H{
		"member_id":  m.memberID,
		"image_id":   imageID,
		"status":     m.status,
		"created_at": m.createdAt.Format(time.RFC3339),
		"updated_at": m.updatedAt.Format(time.RFC3339),
		"schema":     "/v2/schemas/member",
	}
}

// memberRow reads img's row for memberID as the caller may read it (seesEveryMember). ok is false
// once the answer is written: 404 for a row the caller cannot read or that does not exist.
func (svc *Service) memberRow(c *gin.Context, img imageRef, memberID string) (imageMember, bool) {
	m, err := imageMember{}, database.ErrNoRows
	if seesEveryMember(c, img) || common.CallerProjectID(memberID) == img.consumer {
		m, err = scanMember(svc.pool.QueryRow(c.Request.Context(),
			`SELECT `+memberColumns+` FROM image_members WHERE image_id = $1 AND `+common.MemberIDMatches("member_id", "$2"),
			img.id, memberID))
	}
	switch {
	case errors.Is(err, database.ErrNoRows):
		common.SendError(c, memberNotFound(memberID, img.id))
	case err != nil:
		log.Error().Err(err).Str("operation", "get_image_member").Str("image_id", img.id).Msg("failed to query image member")
		common.SendError(c, common.NewInternalServerError("failed to get image member"))
	default:
		return m, true
	}
	return m, false
}

// memberBodyField reads key of a member request's body as upstream's deserializer does
// (image_members.py:358-387), before the lookup: the body must be a JSON object, refused with form
// otherwise, holding key, refused with missing otherwise. ok is false once the answer is written.
func memberBodyField(c *gin.Context, key, missing, form string) (any, bool) {
	var body any
	err := c.ShouldBindJSON(&body)
	obj, isObject := body.(map[string]any)
	v, present := obj[key]
	switch {
	case err != nil:
		common.SendError(c, common.NewBadRequestError("invalid request body"))
	case !isObject:
		common.SendError(c, common.NewBadRequestError(form))
	case !present:
		common.SendError(c, common.NewBadRequestError(missing))
	default:
		return v, true
	}
	return nil, false
}

// bindMember is a member create's `member`: a non-empty string, refused as upstream refuses an
// empty one (image_members.py:358-374). Lightstack's member is a project id, so a value of any other
// type is refused with the form of the body. ok is false once the answer is written.
func bindMember(c *gin.Context) (string, bool) {
	const form = `Expected a member in the form: {"member": "image_id"}`
	v, ok := memberBodyField(c, "member", "Member to be added not specified", form)
	if !ok {
		return "", false
	}
	member, isString := v.(string)
	switch {
	case v == nil || isString && member == "":
		common.SendError(c, common.NewBadRequestError("Member can't be empty"))
		return "", false
	case !isString:
		common.SendError(c, common.NewBadRequestError(form))
		return "", false
	}
	return member, true
}

// CreateImageMember shares an image with another project: the body, the lookup, the shared check,
// get_image, then add_member on the image's owner. A member the image has already is 409
// (image_members.py:172-177).
func (svc *Service) CreateImageMember(c *gin.Context) {
	imageID := c.Param("id")
	member, ok := bindMember(c)
	if !ok {
		return
	}
	img, ok := svc.memberImage(c, imageID,
		common.NewForbiddenError(fmt.Sprintf("Not allowed to create members for image %s.", imageID)))
	if !ok || !svc.authorize(c, img.ownerTarget(), ruleGetImage) {
		return
	}
	svc.addMember(c, img, member)
}

// addMember stores an authorized membership, pending, and answers it.
func (svc *Service) addMember(c *gin.Context, img imageRef, member string) {
	m := imageMember{memberID: member, status: "pending", createdAt: time.Now()}
	m.updatedAt = m.createdAt
	if _, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO image_members (id, image_id, member_id, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, uuid.New().String(), img.id, m.memberID, m.status, m.createdAt, m.updatedAt); err != nil {
		common.SendError(c, memberInsertFailure(err, member, img.id))
		return
	}
	svc.evictImage(c.Request.Context(), img.id)
	c.JSON(http.StatusOK, m.view(img.id))
}

// memberInsertFailure is the answer to a failed member insert: 409 for a member the image has,
// upstream's text, else a logged 500.
func memberInsertFailure(err error, member, imageID string) *common.OpenStackError {
	if database.IsUniqueViolation(err) {
		return common.NewConflictError(fmt.Sprintf("Member %s is duplicated for image %s", member, imageID))
	}
	log.Error().Err(err).Str("operation", "create_image_member").Str("image_id", imageID).Msg("failed to insert image member")
	return common.NewInternalServerError("failed to create image member")
}

// ListImageMembers lists an image's members: the lookup, the shared check, get_image, then
// get_members on the owner and the consumer; a consumer lists its own row only.
func (svc *Service) ListImageMembers(c *gin.Context) {
	imageID := c.Param("id")
	img, ok := svc.memberImage(c, imageID, common.NewForbiddenError(
		fmt.Sprintf("Not allowed to list members for image %s: Only shared images have members.", imageID)))
	if !ok || !svc.authorize(c, img.memberTarget(), ruleGetImage) {
		return
	}
	members, err := svc.listMembers(c.Request.Context(), img, seesEveryMember(c, img))
	if err != nil {
		log.Error().Err(err).Str("operation", "list_image_members").Str("image_id", imageID).Msg("failed to list image members")
		common.SendError(c, common.NewInternalServerError("failed to list image members"))
		return
	}
	c.JSON(http.StatusOK, gin.H{"members": members, "schema": "/v2/schemas/members"})
}

// listMembers reads img's member rows, newest first: every row when all, else the consumer's only.
func (svc *Service) listMembers(ctx context.Context, img imageRef, all bool) ([]gin.H, error) {
	rows, err := svc.pool.Query(ctx, `SELECT `+memberColumns+` FROM image_members
		WHERE image_id = $1 AND ($2 OR `+common.MemberIDMatches("member_id", "$3")+`)
		ORDER BY created_at DESC`, img.id, all, img.consumer)
	if err != nil {
		return nil, fmt.Errorf("query members of image %s: %w", img.id, err)
	}
	defer rows.Close()
	members := []gin.H{}
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, fmt.Errorf("scan a member of image %s: %w", img.id, err)
		}
		members = append(members, m.view(img.id))
	}
	return members, rows.Err()
}

// GetImageMember shows one member row: the lookup, the shared check, get_image and get_member, then
// the row. Every refusal is a 404, as upstream's member show (image_members.py:299-312).
func (svc *Service) GetImageMember(c *gin.Context) {
	imageID := c.Param("id")
	memberID := c.Param("member_id")

	img, ok := svc.memberImage(c, imageID, common.NewItemNotFoundError("Only shared images have members."))
	if !ok || !svc.authorize(c, img.memberTarget(), ruleGetImage) {
		return
	}
	m, ok := svc.memberRow(c, img, memberID)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, m.view(img.id))
}

// authorizeMemberWrite is a member write's checks after its body: the lookup, the shared check
// (refused "Not allowed to <verb> members for image <id>."), get_image and get_member, the row, then
// the route's rule on target's project. ok is false once the answer is written.
func (svc *Service) authorizeMemberWrite(c *gin.Context, verb string, target func(imageRef) common.Target) (imageRef, bool) {
	imageID := c.Param("id")
	img, ok := svc.memberImage(c, imageID,
		common.NewForbiddenError(fmt.Sprintf("Not allowed to %s members for image %s.", verb, imageID)))
	if !ok || !svc.check(c, img.memberTarget(), ruleGetImage, ruleGetMember) {
		return imageRef{}, false
	}
	if _, ok := svc.memberRow(c, img, c.Param("member_id")); !ok || !svc.authorize(c, target(img)) {
		return imageRef{}, false
	}
	return img, true
}

// memberStatuses are the statuses a membership takes (ImageMembership.status).
var memberStatuses = []string{"pending", "accepted", "rejected"}

// UpdateImageMember sets a membership's status. The body needs `status` before the lookup
// (image_members.py:377-387); then the member write's checks with modify_member on the consumer —
// the owner, whose member_id is None, is refused — and only then the status's value, as upstream
// sets it after the rule (:204-221).
func (svc *Service) UpdateImageMember(c *gin.Context) {
	status, ok := memberBodyField(c, "status", "Status not specified", `Expected a status in the form: {"status": "status"}`)
	if !ok {
		return
	}
	img, ok := svc.authorizeMemberWrite(c, "update", imageRef.consumerTarget)
	if !ok {
		return
	}
	value, _ := status.(string)
	if !slices.Contains(memberStatuses, value) {
		common.SendError(c, common.NewBadRequestError(`Incorrect request: Status must be "pending", "accepted" or "rejected".`))
		return
	}
	svc.setMemberStatus(c, img, c.Param("member_id"), value)
}

// setMemberStatus writes an authorized membership's status and answers the row as written.
func (svc *Service) setMemberStatus(c *gin.Context, img imageRef, memberID, status string) {
	if _, err := svc.pool.Exec(c.Request.Context(), `
		UPDATE image_members SET status = $1, updated_at = $2
		WHERE image_id = $3 AND `+common.MemberIDMatches("member_id", "$4"),
		status, time.Now(), img.id, memberID); err != nil {
		log.Error().Err(err).Str("operation", "update_image_member").Str("image_id", img.id).Msg("failed to update image member")
		common.SendError(c, common.NewInternalServerError("failed to update image member"))
		return
	}
	svc.evictImage(c.Request.Context(), img.id)
	if m, ok := svc.memberRow(c, img, memberID); ok {
		c.JSON(http.StatusOK, m.view(img.id))
	}
}

// DeleteImageMember unshares an image: the member write's checks with delete_member on the image's
// owner.
func (svc *Service) DeleteImageMember(c *gin.Context) {
	img, ok := svc.authorizeMemberWrite(c, "delete", imageRef.ownerTarget)
	if !ok {
		return
	}
	if _, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM image_members WHERE image_id = $1 AND "+common.MemberIDMatches("member_id", "$2"), img.id, c.Param("member_id"),
	); err != nil {
		log.Error().Err(err).Str("operation", "delete_image_member").Str("image_id", img.id).Msg("failed to delete image member")
		common.SendError(c, common.NewInternalServerError("failed to delete image member"))
		return
	}
	svc.evictImage(c.Request.Context(), img.id)
	c.Status(http.StatusNoContent)
}

// evictImage drops every caller's cached view of an image. Every write a show reads must call it:
// a membership change decides who may read a shared image, and a status write — a data claim, its
// finalise or undo, an import, staging, deactivate, reactivate, a sweep — changes what every
// reader sees; a cached read must not outlive either for the cache's TTL.
func (svc *Service) evictImage(ctx context.Context, imageID string) {
	if svc.cache != nil {
		svc.cache.TryDeletePattern(ctx, "image:*:"+imageID)
	}
}

// AddImageTag adds a tag to an image: the tag's schema, the lookup, then modify_image on the
// image's owner.
func (svc *Service) AddImageTag(c *gin.Context) {
	imageID := c.Param("id")
	tag := c.Param("tag")

	// Upstream's schema caps a tag at 255 characters and answers 400 before the lookup; the
	// column's VARCHAR(255) would instead surface as a 500.
	if utf8.RuneCountInString(tag) > 255 {
		common.SendError(c, common.NewBadRequestError("image tag too long (max 255 characters)"))
		return
	}
	img, ok := svc.authorizeImage(c, imageID, imageNotFound(imageID))
	if !ok {
		return
	}

	// Add tag (ignore if already exists due to UNIQUE constraint)
	_, err := svc.pool.Exec(c.Request.Context(), `
		INSERT INTO image_tags (image_id, tag)
		VALUES ($1, $2)
		ON CONFLICT (image_id, tag) DO NOTHING
	`, img.id, tag)

	if err != nil {
		log.Error().Err(err).Str("operation", "add_image_tag").Str("image_id", imageID).Msg("failed to add image tag")
		common.SendError(c, common.NewInternalServerError("failed to add image tag"))
		return
	}

	// Evict like every other image mutation (UpdateImage, members): GetImage
	// caches the object INCLUDING its tags, so without this a tag added here
	// stays invisible to `image show` for the cache's whole TTL (SPEC-031).
	// evictImage drops every caller's view via the one key family that
	// exists (image:<project>:<scope>:<id>).
	svc.evictImage(c.Request.Context(), img.id)

	c.Status(http.StatusNoContent)
}

// DeleteImageTag removes a tag from an image: the lookup, then modify_image on the image's owner, then
// a tag the image does not carry answers the bare 404 (image_tags.py:75-83).
func (svc *Service) DeleteImageTag(c *gin.Context) {
	imageID := c.Param("id")
	tag := c.Param("tag")

	img, ok := svc.authorizeImage(c, imageID, imageNotFound(imageID))
	if !ok {
		return
	}

	result, err := svc.pool.Exec(c.Request.Context(),
		"DELETE FROM image_tags WHERE image_id = $1 AND tag = $2",
		img.id, tag,
	)
	if err != nil {
		log.Error().Err(err).Str("operation", "delete_image_tag").Str("image_id", imageID).Msg("failed to delete image tag")
		common.SendError(c, common.NewInternalServerError("failed to delete image tag"))
		return
	}
	if result.RowsAffected() == 0 {
		common.SendError(c, common.NewItemNotFoundError(resourceNotFound))
		return
	}

	// Evict like every other image mutation — the cached image body carries
	// the tags array, and a removal must not linger in `image show` either.
	svc.evictImage(c.Request.Context(), img.id)

	c.Status(http.StatusNoContent)
}

// statusAction is an image action that moves an image between two statuses
// (glance/domain/__init__.py deactivate, reactivate).
type statusAction struct{ name, from, to string }

var (
	deactivateAction = statusAction{"deactivate", "active", "deactivated"}
	reactivateAction = statusAction{"reactivate", "deactivated", "active"}
)

// DeactivateImage deactivates an active image: the lookup, then deactivate on the image's owner.
func (svc *Service) DeactivateImage(c *gin.Context) {
	svc.setImageStatus(c, deactivateAction)
}

// ReactivateImage reactivates a deactivated image: the lookup, then reactivate on the image's owner.
func (svc *Service) ReactivateImage(c *gin.Context) {
	svc.setImageStatus(c, reactivateAction)
}

// setImageStatus is an image action: the lookup, the action's rule on the image's owner, then the
// move, compare-and-set on the action's source status. An image already in the target status is a
// no-op; any other status is refused 403, as upstream (image_actions.py; the domain's
// deactivate/reactivate).
func (svc *Service) setImageStatus(c *gin.Context, a statusAction) {
	imageID := c.Param("id")
	img, ok := svc.authorizeImage(c, imageID, noImageFound(imageID))
	if !ok {
		return
	}
	status, err := svc.moveImageStatus(c.Request.Context(), img, a)
	if refusal := statusMoveRefusal(a, imageID, status, err); refusal != nil {
		common.SendError(c, refusal)
		return
	}
	c.Status(http.StatusNoContent)
}

// statusMoveRefusal is the answer to a move that left the image in status with err, or nil when the
// image has the action's target status.
func statusMoveRefusal(a statusAction, imageID, status string, err error) *common.OpenStackError {
	switch {
	case errors.Is(err, database.ErrNoRows):
		return noImageFound(imageID)
	case err != nil:
		log.Error().Err(err).Str("operation", a.name).Str("image_id", imageID).Msg("failed to set the image's status")
		return common.NewInternalServerError("failed to update image status")
	case status != a.to:
		return common.NewForbiddenError(fmt.Sprintf("Not allowed to %s image in status '%s'", a.name, status))
	}
	return nil
}

// moveImageStatus moves img from a.from to a.to, compare-and-set, and reports the status the image
// has after: a.to once moved or when it had it already, else the one that stopped the move — read
// again when the image left a.from after the lookup. database.ErrNoRows: the image is gone.
func (svc *Service) moveImageStatus(ctx context.Context, img imageRef, a statusAction) (string, error) {
	if img.status != a.from {
		return img.status, nil
	}
	tag, err := svc.pool.Exec(ctx, "UPDATE images SET status = $1, updated_at = $2 WHERE id = $3 AND status = $4",
		a.to, time.Now(), img.id, a.from)
	if err != nil || tag.RowsAffected() == 1 {
		svc.evictImage(ctx, img.id)
		return a.to, err
	}
	var status string
	return status, svc.pool.QueryRow(ctx, "SELECT status FROM images WHERE id = $1", img.id).Scan(&status)
}

// GetMemberSchema returns the member schema
func (svc *Service) GetMemberSchema(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"name": "member",
		"properties": gin.H{
			"created_at": gin.H{
				"type":        "string",
				"description": "Date and time of member creation",
				"readOnly":    true,
			},
			"image_id": gin.H{
				"type":        "string",
				"description": "An identifier for the image",
				"pattern":     "^([0-9a-fA-F]){8}-([0-9a-fA-F]){4}-([0-9a-fA-F]){4}-([0-9a-fA-F]){4}-([0-9a-fA-F]){12}$",
			},
			"member_id": gin.H{
				"type":        "string",
				"description": "An identifier for the image member (tenant ID)",
			},
			"status": gin.H{
				"type":        "string",
				"description": "The status of this image member",
				"enum":        []string{"pending", "accepted", "rejected"},
			},
			"updated_at": gin.H{
				"type":        "string",
				"description": "Date and time of last member update",
				"readOnly":    true,
			},
			"schema": gin.H{
				"type":        "string",
				"description": "The URL for the schema describing this member",
				"readOnly":    true,
			},
		},
	})
}

// GetMembersSchema returns the members list schema
func (svc *Service) GetMembersSchema(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"name": "members",
		"properties": gin.H{
			"members": gin.H{
				"type": "array",
				"items": gin.H{
					"type": "object",
					"name": "member",
					"properties": gin.H{
						"created_at": gin.H{
							"type":        "string",
							"description": "Date and time of member creation",
						},
						"image_id": gin.H{
							"type":        "string",
							"description": "An identifier for the image",
						},
						"member_id": gin.H{
							"type":        "string",
							"description": "An identifier for the image member",
						},
						"status": gin.H{
							"type":        "string",
							"description": "The status of this image member",
						},
						"updated_at": gin.H{
							"type":        "string",
							"description": "Date and time of last member update",
						},
						"schema": gin.H{
							"type": "string",
						},
					},
				},
			},
			"schema": gin.H{
				"type": "string",
			},
		},
	})
}
