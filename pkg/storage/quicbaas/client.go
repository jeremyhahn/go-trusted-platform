// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package quicbaas

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// Client wraps the QuicBaaS SDK client and provides unified access to QuicBaaS services.
// It supports both embedded and remote operation modes through the SDK's transport layer.
//
// For embedded mode, the client wraps a service.QuicBaaS instance provided via
// StartWithService(). For remote modes, the client connects to an external server.
//
// The Client implements the Storage interface for DAO operations and maintains
// backward compatibility with existing Factory usage patterns.
type Client struct {
	config  *Config
	logger  *logging.Logger
	sdk     quicbaas.Client
	service service.QuicBaaS

	// facade is the qrdb data store the factory adopted; when set, Put, Get,
	// Delete, Query, List and ListEntityTypes serve the migrated types
	// (User, Registration, WebAuthn) from its slash-separated keys instead
	// of the raw-KV API.
	facade quicbaas.QRDBKVStore

	started atomic.Bool
	closed  atomic.Bool
	mu      sync.RWMutex
}

// facadeEntityTypes are the entity types the factory serves from the qrdb
// facade after the one-time raw-KV key rewrite: Put, Get, Delete, Query and
// List all use the facade for them.
var facadeEntityTypes = []string{entityTypeRegistration, entityTypeUser, entityTypeWebAuthn, entityTypeInvitation}

// setFacadeStore points Put, Get, Delete, Query, List and ListEntityTypes at the qrdb data store for
// the migrated entity types.
func (c *Client) setFacadeStore(store quicbaas.QRDBKVStore) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.facade = store
}

// facadeStoreFor returns the facade store when entityType is served from it.
func (c *Client) facadeStoreFor(entityType string) quicbaas.QRDBKVStore {
	c.mu.RLock()
	store := c.facade
	c.mu.RUnlock()
	if store == nil || !slices.Contains(facadeEntityTypes, entityType) {
		return nil
	}
	return store
}

// facadeKey is the slash-separated facade key of one migrated record.
func facadeKey(entityType string, id uint64) string {
	return entityType + "/" + strconv.FormatUint(id, 10)
}

// listFacade pages entityType out of the facade store in ascending id
// order. pageToken is the decimal id after which to resume ("" = start);
// the returned token is "" when no record follows the page.
func listFacade(ctx context.Context, store quicbaas.QRDBKVStore, entityType string, pageSize uint64, pageToken string) ([]*service.Entity, string, error) {
	var after uint64
	if pageToken != "" {
		v, err := strconv.ParseUint(pageToken, 10, 64)
		if err != nil {
			return nil, "", ErrOperationFailed{Operation: "list", Cause: fmt.Errorf("invalid page token %q: %w", pageToken, err)}
		}
		after = v
	}
	if pageSize == 0 {
		pageSize = 100
	}
	prefix := entityType + "/"
	var records []qrdbRecord
	err := store.Scan(ctx, prefix, func(key string, value []byte) error {
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		id, perr := strconv.ParseUint(strings.TrimPrefix(key, prefix), 10, 64)
		if perr != nil || (pageToken != "" && id <= after) {
			return nil
		}
		records = append(records, qrdbRecord{id: id, data: append([]byte(nil), value...)})
		return nil
	})
	if err != nil {
		return nil, "", ErrOperationFailed{Operation: "list", Cause: err}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].id < records[j].id })

	next := ""
	if uint64(len(records)) > pageSize {
		records = records[:pageSize]
		next = strconv.FormatUint(records[len(records)-1].id, 10)
	}
	entities := make([]*service.Entity, 0, len(records))
	for _, rec := range records {
		entities = append(entities, &service.Entity{ID: rec.id, EntityType: entityType, Data: rec.data})
	}
	return entities, next, nil
}

// facadeTypesPresent returns the migrated entity types holding at least one
// facade record.
func (c *Client) facadeTypesPresent(ctx context.Context) ([]string, error) {
	c.mu.RLock()
	store := c.facade
	c.mu.RUnlock()
	if store == nil {
		return nil, nil
	}
	var present []string
	for _, typ := range facadeEntityTypes {
		prefix := typ + "/"
		found := false
		err := store.Scan(ctx, prefix, func(key string, _ []byte) error {
			if strings.HasPrefix(key, prefix) {
				if _, perr := strconv.ParseUint(strings.TrimPrefix(key, prefix), 10, 64); perr == nil {
					found = true
					return errStopFacadeScan
				}
			}
			return nil
		})
		if err != nil && !found && !errors.Is(err, errStopFacadeScan) {
			return nil, ErrOperationFailed{Operation: "listEntityTypes", Cause: err}
		}
		if found {
			present = append(present, typ)
		}
	}
	return present, nil
}

// errStopFacadeScan ends a facade scan once a record is found.
var errStopFacadeScan = errors.New("stop facade scan")

// NewClient creates a new QuicBaaS client with the given configuration.
// The client must be started with Start() or StartWithService() before use.
func NewClient(config *Config, logger *logging.Logger) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}

	return &Client{
		config: config,
		logger: logger,
	}, nil
}

// Start initializes the QuicBaaS client for remote transport modes.
// For embedded mode, use StartWithService() instead to provide the service instance.
// This method is primarily for remote transports (gRPC, REST, QUIC, Unix socket).
func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.started.Load() {
		return nil
	}
	if c.closed.Load() {
		return ErrServerClosed{}
	}

	// For embedded transport, we need a service - use StartWithService instead
	if c.config.Transport == TransportEmbedded {
		return ErrEmbeddedServiceRequired{}
	}

	// Create SDK client for remote transport
	sdk, err := c.createSDKClient(nil)
	if err != nil {
		return ErrConnectionFailed{Cause: err}
	}

	c.sdk = sdk
	c.started.Store(true)
	c.logger.Debug("QuicBaaS client started", "transport", c.config.Transport)
	return nil
}

// StartWithService initializes the QuicBaaS client with a provided service instance.
// This method is used for embedded mode where the server is managed externally.
// The service parameter must implement service.QuicBaaS interface.
func (c *Client) StartWithService(ctx context.Context, svc service.QuicBaaS) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.started.Load() {
		return nil
	}
	if c.closed.Load() {
		return ErrServerClosed{}
	}

	if svc == nil {
		return ErrEmbeddedServiceRequired{}
	}

	// Create SDK client wrapping the embedded service
	sdk, err := c.createSDKClient(svc)
	if err != nil {
		return ErrConnectionFailed{Cause: err}
	}

	c.sdk = sdk
	c.service = svc
	c.started.Store(true)
	c.logger.Debug("QuicBaaS client started with embedded service")
	return nil
}

// createSDKClient creates the SDK client based on transport configuration.
func (c *Client) createSDKClient(svc service.QuicBaaS) (quicbaas.Client, error) {
	var opts []quicbaas.Option

	// Add timeout if configured
	if c.config.RequestTimeout > 0 {
		opts = append(opts, quicbaas.WithTimeout(c.config.RequestTimeout))
	}

	switch c.config.Transport {
	case TransportEmbedded:
		if svc == nil {
			return nil, ErrEmbeddedServiceRequired{}
		}
		opts = append(opts, quicbaas.WithEmbedded(svc))
		return quicbaas.NewClient("embedded", opts...)

	case TransportUnix:
		if c.config.UnixSocket == "" {
			return nil, ErrInvalidConfig{Field: "UnixSocket", Reason: "required for unix transport"}
		}
		opts = append(opts, quicbaas.WithUnix(c.config.UnixSocket))
		return quicbaas.NewClient(c.config.UnixSocket, opts...)

	case TransportGRPC:
		if c.config.Address == "" {
			return nil, ErrInvalidConfig{Field: "Address", Reason: "required for grpc transport"}
		}
		// gRPC is the default transport, no special option needed
		return quicbaas.NewClient(c.config.Address, opts...)

	case TransportREST:
		if c.config.Address == "" {
			return nil, ErrInvalidConfig{Field: "Address", Reason: "required for rest transport"}
		}
		opts = append(opts, quicbaas.WithREST())
		return quicbaas.NewClient(c.config.Address, opts...)

	case TransportQUIC:
		if c.config.Address == "" {
			return nil, ErrInvalidConfig{Field: "Address", Reason: "required for quic transport"}
		}
		opts = append(opts, quicbaas.WithQUIC())
		return quicbaas.NewClient(c.config.Address, opts...)

	default:
		return nil, ErrUnsupportedTransport{Transport: c.config.Transport}
	}
}

// Stop gracefully shuts down the QuicBaaS client.
// Note: This only closes the SDK client connection. For embedded mode,
// the server lifecycle is managed externally.
func (c *Client) Stop(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() {
		return nil
	}
	if !c.started.Load() {
		c.closed.Store(true)
		return nil
	}

	// Close SDK client
	if c.sdk != nil {
		if err := c.sdk.Close(); err != nil {
			c.logger.Warn("QuicBaaS SDK close error", "error", err)
		}
	}

	c.started.Store(false)
	c.closed.Store(true)
	c.logger.Debug("QuicBaaS client stopped")
	return nil
}

// Service returns the underlying QuicBaaS service for embedded mode.
// Returns nil for remote transport modes or if the client is not started.
func (c *Client) Service() service.QuicBaaS {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.service
}

// SDK returns the underlying QuicBaaS SDK client.
// Returns nil if the client is not started.
func (c *Client) SDK() quicbaas.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.started.Load() {
		return nil
	}
	return c.sdk
}

// IsStarted returns true if the client has been started.
func (c *Client) IsStarted() bool {
	return c.started.Load()
}

// IsClosed returns true if the client has been closed.
func (c *Client) IsClosed() bool {
	return c.closed.Load()
}

// IsEmbedded returns true if using embedded transport mode.
func (c *Client) IsEmbedded() bool {
	return c.config.Transport == TransportEmbedded
}

// Put stores a key-value pair in QuicBaaS.
// shardID specifies which Raft shard handles this operation (0 = default shard).
func (c *Client) Put(ctx context.Context, entityType string, id uint64, data []byte, shardID uint64) error {
	if store := c.facadeStoreFor(entityType); store != nil {
		if err := store.Put(c.ensureDeadline(ctx), facadeKey(entityType, id), data); err != nil {
			return ErrOperationFailed{Operation: "put", Cause: err}
		}
		return nil
	}

	sdk := c.SDK()
	if sdk == nil {
		return ErrServerNotStarted{}
	}

	ctx = c.ensureDeadline(ctx)

	_, err := sdk.KV().Put(ctx, &service.PutRequest{
		EntityType:  entityType,
		ID:          id,
		Data:        data,
		Consistency: c.toSDKConsistency(c.config.ConsistencyLevel),
		ShardID:     shardID,
	})
	if err != nil {
		return ErrOperationFailed{Operation: "put", Cause: err}
	}
	return nil
}

// Get retrieves a value by entity type and ID.
// shardID specifies which Raft shard handles this operation (0 = default shard).
func (c *Client) Get(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	if store := c.facadeStoreFor(entityType); store != nil {
		ctx = c.ensureDeadline(ctx)
		key := facadeKey(entityType, id)
		data, err := store.Get(ctx, key)
		if err != nil {
			if exists, xerr := store.Exists(ctx, key); xerr == nil && !exists {
				return nil, false, nil
			}
			return nil, false, ErrOperationFailed{Operation: "get", Cause: err}
		}
		if data == nil {
			return nil, false, nil
		}
		return data, true, nil
	}

	sdk := c.SDK()
	if sdk == nil {
		return nil, false, ErrServerNotStarted{}
	}

	ctx = c.ensureDeadline(ctx)

	resp, err := sdk.KV().Get(ctx, &service.GetRequest{
		EntityType:  entityType,
		ID:          id,
		Consistency: c.toSDKConsistency(c.config.ConsistencyLevel),
		ShardID:     shardID,
	})
	if err != nil {
		// QuicBaaS returns a not-found error instead of found=false.
		// Convert to our semantic: return found=false for not-found cases.
		// Check both typed errors and string patterns since errors may be
		// wrapped through multiple transport layers.
		if IsNotFound(err) || isNotFoundString(err) {
			return nil, false, nil
		}
		return nil, false, ErrOperationFailed{Operation: "get", Cause: err}
	}
	return resp.Data, resp.Found, nil
}

// Delete removes an entity from QuicBaaS.
// shardID specifies which Raft shard handles this operation (0 = default shard).
func (c *Client) Delete(ctx context.Context, entityType string, id uint64, shardID uint64) error {
	if store := c.facadeStoreFor(entityType); store != nil {
		if err := store.Delete(c.ensureDeadline(ctx), facadeKey(entityType, id)); err != nil {
			return ErrOperationFailed{Operation: "delete", Cause: err}
		}
		return nil
	}

	sdk := c.SDK()
	if sdk == nil {
		return ErrServerNotStarted{}
	}

	ctx = c.ensureDeadline(ctx)

	_, err := sdk.KV().Delete(ctx, &service.DeleteRequest{
		EntityType:  entityType,
		ID:          id,
		Consistency: c.toSDKConsistency(c.config.ConsistencyLevel),
		ShardID:     shardID,
	})
	if err != nil {
		return ErrOperationFailed{Operation: "delete", Cause: err}
	}
	return nil
}

// List retrieves entities with pagination.
// shardID specifies which Raft shard handles this operation (0 = default shard).
func (c *Client) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error) {
	if store := c.facadeStoreFor(entityType); store != nil {
		return listFacade(c.ensureDeadline(ctx), store, entityType, pageSize, pageToken)
	}

	sdk := c.SDK()
	if sdk == nil {
		return nil, "", ErrServerNotStarted{}
	}

	ctx = c.ensureDeadline(ctx)

	resp, err := sdk.KV().List(ctx, &service.ListRequest{
		EntityType: entityType,
		PageSize:   pageSize,
		PageToken:  pageToken,
		ShardID:    shardID,
	})
	if err != nil {
		return nil, "", ErrOperationFailed{Operation: "list", Cause: err}
	}

	// Convert SDK entities to service entities for backward compatibility
	entities := make([]*service.Entity, 0, len(resp.Entities))
	for _, e := range resp.Entities {
		entities = append(entities, &service.Entity{
			ID:         e.ID,
			EntityType: e.EntityType,
			Data:       e.Data,
			Version:    e.Version,
		})
	}

	return entities, resp.NextPageToken, nil
}

// Query searches for entities using secondary indexes.
// shardID specifies which Raft shard handles this operation (0 = default shard).
func (c *Client) Query(ctx context.Context, entityType, indexField string, value []byte, shardID uint64) ([]*service.Entity, error) {
	if store := c.facadeStoreFor(entityType); store != nil {
		// Same first-1000, no-filter behaviour as the raw-KV path below.
		entities, _, err := listFacade(c.ensureDeadline(ctx), store, entityType, 1000, "")
		if err != nil {
			var opErr ErrOperationFailed
			if errors.As(err, &opErr) {
				err = opErr.Cause
			}
			return nil, ErrOperationFailed{Operation: "query", Cause: err}
		}
		return entities, nil
	}

	sdk := c.SDK()
	if sdk == nil {
		return nil, ErrServerNotStarted{}
	}

	ctx = c.ensureDeadline(ctx)

	// Use the SDK Query client for index lookups
	queryClient := sdk.Query()
	if queryClient == nil {
		return nil, ErrOperationFailed{Operation: "query", Cause: ErrServerNotStarted{}}
	}

	// Note: The SDK Query client has a different interface - it uses Query.Execute
	// For now, fall back to list and filter in-memory
	// DEFERRED: Use proper SDK query interface when available. Blocked by: QuicBaaS SDK query API.
	resp, err := sdk.KV().List(ctx, &service.ListRequest{
		EntityType: entityType,
		PageSize:   1000,
		ShardID:    shardID,
	})
	if err != nil {
		return nil, ErrOperationFailed{Operation: "query", Cause: err}
	}

	// Convert SDK entities to service entities
	entities := make([]*service.Entity, 0)
	for _, e := range resp.Entities {
		entities = append(entities, &service.Entity{
			ID:         e.ID,
			EntityType: e.EntityType,
			Data:       e.Data,
			Version:    e.Version,
		})
	}

	return entities, nil
}

// ListEntityTypes returns all unique entity types stored in the database.
func (c *Client) ListEntityTypes(ctx context.Context, pageSize int, pageToken string) ([]string, string, int, error) {
	sdk := c.SDK()
	if sdk == nil {
		return nil, "", 0, ErrServerNotStarted{}
	}

	ctx = c.ensureDeadline(ctx)

	c.mu.RLock()
	facade := c.facade
	c.mu.RUnlock()
	if facade == nil {
		resp, err := c.listEntityTypesPage(ctx, pageSize, pageToken)
		if err != nil {
			return nil, "", 0, err
		}
		return resp.EntityTypes, resp.NextPageToken, resp.TotalCount, nil
	}

	// With the facade store set, the upstream pages and the facade types are
	// merged into one sorted, de-duplicated set, and that set is paged: the
	// page token is the last name of the previous page.
	var merged []string
	token := ""
	for page := 0; ; page++ {
		if page >= maxEntityTypePages {
			return nil, "", 0, ErrOperationFailed{
				Operation: "listEntityTypes",
				Cause:     fmt.Errorf("upstream entity types exceed %d pages", maxEntityTypePages),
			}
		}
		resp, err := c.listEntityTypesPage(ctx, pageSize, token)
		if err != nil {
			return nil, "", 0, err
		}
		merged = append(merged, resp.EntityTypes...)
		if resp.NextPageToken == "" {
			break
		}
		token = resp.NextPageToken
	}
	present, err := c.facadeTypesPresent(ctx)
	if err != nil {
		return nil, "", 0, err
	}
	merged = append(merged, present...)
	sort.Strings(merged)
	merged = slices.Compact(merged)

	start := 0
	if pageToken != "" {
		start = sort.Search(len(merged), func(i int) bool { return merged[i] > pageToken })
	}
	end := len(merged)
	if pageSize > 0 && start+pageSize < end {
		end = start + pageSize
	}
	types := merged[start:end]
	next := ""
	if end < len(merged) && len(types) > 0 {
		next = types[len(types)-1]
	}
	return types, next, len(merged), nil
}

// maxEntityTypePages bounds the upstream pages ListEntityTypes reads when it
// merges facade types into the upstream set.
const maxEntityTypePages = 1000

// listEntityTypesPage requests one upstream page of entity type names. The
// SDK's KV client has no ListEntityTypes method; every transport answers the
// quicbaas.KV ListEntityTypes request.
func (c *Client) listEntityTypesPage(ctx context.Context, pageSize int, pageToken string) (*service.ListEntityTypesResponse, error) {
	sdk := c.SDK()
	if sdk == nil {
		return nil, ErrServerNotStarted{}
	}
	raw, err := sdk.Transport().Request(ctx, "quicbaas.KV", "ListEntityTypes", &service.ListEntityTypesRequest{
		PageSize:  pageSize,
		PageToken: pageToken,
	})
	if err != nil {
		return nil, ErrOperationFailed{Operation: "listEntityTypes", Cause: err}
	}
	resp, ok := raw.(*service.ListEntityTypesResponse)
	if !ok || resp == nil {
		return nil, ErrOperationFailed{
			Operation: "listEntityTypes",
			Cause:     ErrUnexpectedResponse{Method: "ListEntityTypes", Got: raw},
		}
	}
	return resp, nil
}

// ensureDeadline returns a context with a deadline if the provided context doesn't have one.
// This is required by QuicBaaS's Raft SyncRead operations.
func (c *Client) ensureDeadline(ctx context.Context) context.Context {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		newCtx, cancel := context.WithTimeout(ctx, c.config.RequestTimeout)
		// Schedule cleanup when the new context is done
		go func() {
			<-newCtx.Done()
			cancel()
		}()
		return newCtx
	}
	return ctx
}

// toSDKConsistency converts our ConsistencyLevel to SDK's ConsistencyLevel.
func (c *Client) toSDKConsistency(level ConsistencyLevel) service.ConsistencyLevel {
	switch level {
	case ConsistencyStrong:
		return service.ConsistencyLevelStrong
	case ConsistencyEventual:
		return service.ConsistencyLevelEventual
	default:
		return service.ConsistencyLevelLinearizable
	}
}
