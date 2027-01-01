package snmp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/gatework/snmp/internal/model"
)

// BatchCollector runs a read-only query once per preauthorized asset ID.
// Dial is called concurrently. For each ID it must return a fresh, exclusive
// Dial or New client bound with WithDeviceID, without calling Discover or Open.
// The collector closes every returned client. The owner of a borrowed Reader
// remains responsible for that reader. Dial and readers must honor cancellation.
type BatchCollector struct {
	Dial        func(ctx context.Context, deviceID string) (*Client, error)
	Parallelism int           // Zero uses four workers.
	Timeout     time.Duration // Zero uses 30s per asset, including Dial.
}

// DeviceStatus summarizes collection separately from delivery and cleanup.
type DeviceStatus string

// Per-asset observation outcomes. Explicit absence counts as an observation.
const (
	DeviceNotStarted DeviceStatus = "not_started"
	DeviceComplete   DeviceStatus = "complete"
	DevicePartial    DeviceStatus = "partial"
	DeviceFailed     DeviceStatus = "failed"
	DeviceCanceled   DeviceStatus = "canceled"
)

// DeliveryStatus records the outcome of the host's consume callback.
type DeliveryStatus string

// Delivered means consume returned nil. Durability is up to the host.
const (
	NotDelivered   DeliveryStatus = "not_delivered"
	Delivered      DeliveryStatus = "delivered"
	DeliveryFailed DeliveryStatus = "failed"
)

// DeviceResult belongs to one input position. Its detached Snapshot can be
// nil on failure, or useful even with an Err. A conclusive negative response
// can have DeviceComplete status and an ErrUnsupported detail.
type DeviceResult struct {
	Index    int // Zero-based position in the input.
	DeviceID string
	Platform Platform
	Snapshot *CollectionSnapshot
	Status   DeviceStatus
	Err      error `json:"-"` // Factory or observation errors.
	CloseErr error `json:"-"` // Independent of observation and delivery.
}

// DeviceReceipt retains the outcome even if consumption stopped early.
// A deadline can interrupt a partial observation.
type DeviceReceipt struct {
	Index       int
	DeviceID    string
	Status      DeviceStatus
	Delivery    DeliveryStatus
	TimedOut    bool
	CloseFailed bool
}

// BatchReport contains one receipt per accepted input in input order.
// It retains no clients, snapshots, callback errors or credentials.
type BatchReport struct {
	Receipts   []DeviceReceipt
	Complete   int
	Partial    int
	Failed     int
	Canceled   int
	NotStarted int
	Delivered  int
}

// Collect freezes the inputs, then calls consume serially in completion order.
// Each callback runs with the batch context after the device client is closed.
// A slow consumer applies backpressure. The host authorizes the query, including
// its dependencies and scopes, on every asset before calling Collect.
//
// The returned error reports input, batch cancellation or consumer failures.
// Inspect individual results for device failures. On cancellation or a consumer
// error, Collect stops dispatch, cancels running reads and waits for all workers.
// No callback is retried. The consumer must also cooperate with cancellation.
func (b BatchCollector) Collect(ctx context.Context, devices []string, q CollectionQuery, consume func(context.Context, DeviceResult) error) (BatchReport, error) {
	if ctx == nil || b.Dial == nil || consume == nil || b.Parallelism < 0 || b.Timeout < 0 || len(devices) == 0 || q.empty() {
		return BatchReport{}, ErrMalformed
	}
	if err := validateCollectionQuery(q); err != nil {
		return BatchReport{}, err
	}
	if b.Parallelism == 0 {
		b.Parallelism = 4
	}
	if b.Timeout == 0 {
		b.Timeout = 30 * time.Second
	}
	receipts := make([]DeviceReceipt, len(devices))
	seen := make(map[string]bool, len(devices))
	for i, id := range devices {
		if !validName(id) || seen[id] {
			return BatchReport{}, fmt.Errorf("device at index %d: %w", i, ErrMalformed)
		}
		seen[id] = true
		receipts[i] = DeviceReceipt{Index: i, DeviceID: id, Status: DeviceNotStarted, Delivery: NotDelivered}
	}
	if err := ctx.Err(); err != nil {
		return summarizeBatch(receipts), err
	}
	err := b.run(ctx, receipts, freezeQuery(q), consume)
	return summarizeBatch(receipts), err
}

// Readers and consumers can use their own copies of the original input while
// workers share the private, immutable request.
func freezeQuery(q CollectionQuery) CollectionQuery {
	q.Methods, q.Scopes = slices.Clone(q.Methods), slices.Clone(q.Scopes)
	if q.Counters != nil {
		q.Counters = &CounterQuery{Interfaces: slices.Clone(q.Counters.Interfaces)}
	}
	if q.Inventory != nil {
		q.Inventory = new(*q.Inventory)
	}
	if q.Ports != nil {
		q.Ports = new(*q.Ports)
	}
	if q.Learning != nil {
		q.Learning = new(*q.Learning)
	}
	if q.Bindings != nil {
		q.Bindings = new(*q.Bindings)
	}
	if q.Endpoints != nil {
		q.Endpoints = new(*q.Endpoints)
	}
	return q
}

func (b BatchCollector) run(ctx context.Context, receipts []DeviceReceipt, q CollectionQuery, consume func(context.Context, DeviceResult) error) error {
	ctx, cancel := context.WithCancel(ctx)
	var pool sync.WaitGroup
	jobs := make(chan int)
	results := make(chan DeviceResult)
	defer func() {
		cancel()
		close(jobs)
		pool.Wait()
	}()
	for range min(b.Parallelism, len(receipts)) {
		pool.Go(func() { b.work(ctx, receipts, q, jobs, results) })
	}

	// Both channels are unbuffered. No new IDs are dispatched while the
	// caller consumes a snapshot. At most one result per worker is in flight.
	var sent, received int
	for received < len(receipts) {
		if err := ctx.Err(); err != nil {
			return err
		}
		dispatch := jobs
		if sent == len(receipts) {
			dispatch = nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case dispatch <- sent:
			sent++
		case result := <-results:
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := consume(ctx, result); err != nil {
				receipts[result.Index].Delivery = DeliveryFailed
				return errors.Join(err, ctx.Err())
			}
			receipts[result.Index].Delivery = Delivered
			received++
		}
	}
	return ctx.Err()
}

func (b BatchCollector) work(ctx context.Context, receipts []DeviceReceipt, q CollectionQuery, jobs <-chan int, results chan<- DeviceResult) {
	for i := range jobs {
		if ctx.Err() != nil {
			return
		}
		// One worker owns this slot until the send. Record it even when
		// cancellation prevents handing off the snapshot.
		slot := &receipts[i]
		result := b.read(ctx, i, slot.DeviceID, q)
		slot.Status = result.Status
		slot.TimedOut = errors.Is(result.Err, context.DeadlineExceeded) || errors.Is(result.Err, ErrRequestTimeout)
		slot.CloseFailed = result.CloseErr != nil
		select {
		case <-ctx.Done():
			return
		case results <- result:
		}
	}
}

func (b BatchCollector) read(ctx context.Context, index int, id string, q CollectionQuery) (result DeviceResult) {
	ctx, cancel := context.WithTimeout(ctx, b.Timeout)
	defer cancel()
	result.Index, result.DeviceID = index, id
	client, err := b.Dial(ctx, id)
	if client != nil {
		defer func() { result.CloseErr = client.Close() }()
	}
	switch {
	case err != nil:
		result.Err = err
	case ctx.Err() != nil:
		result.Err = ctx.Err()
	case client == nil || client.Device() == nil || client.options.deviceID != id:
		result.Err = fmt.Errorf("invalid batch client: %w", ErrMalformed)
	case client.Device().Identity() != (Identity{}) || client.Device().engine.ReadOnly:
		result.Err = fmt.Errorf("already identified batch client: %w", ErrMalformed)
	default:
		result.Snapshot, result.Err = client.collectTarget(ctx, q)
		result.Platform = client.Device().Platform()
	}
	if ctx.Err() != nil && !errors.Is(result.Err, ctx.Err()) {
		result.Err = errors.Join(result.Err, ctx.Err())
	}
	result.Status = deviceStatus(result.Snapshot, result.Err)
	return result
}

func summarizeBatch(receipts []DeviceReceipt) BatchReport {
	report := BatchReport{Receipts: receipts}
	for _, r := range receipts {
		switch r.Status {
		case DeviceComplete:
			report.Complete++
		case DevicePartial:
			report.Partial++
		case DeviceFailed:
			report.Failed++
		case DeviceCanceled:
			report.Canceled++
		case DeviceNotStarted:
			report.NotStarted++
		}
		if r.Delivery == Delivered {
			report.Delivered++
		}
	}
	return report
}

func deviceStatus(snapshot *CollectionSnapshot, err error) DeviceStatus {
	switch {
	case err == nil:
		return DeviceComplete
	case errors.Is(err, context.Canceled):
		return DeviceCanceled
	case snapshot == nil:
		return DeviceFailed
	}
	observed, complete := snapshotProgress(snapshot)
	if !observed {
		return DeviceFailed
	}
	if complete && model.Only(err, ErrNoSuchObject) {
		return DeviceComplete
	}
	return DevicePartial
}

// Classify without copying the result rows. A partial walk with no records
// cannot establish that the table was empty. Each scope contributes its own
// evidence, including conclusive exceptions from explicitly requested objects.
func snapshotProgress(s *CollectionSnapshot) (observed, complete bool) {
	complete = true
	for _, m := range s.results {
		conclusive := m.Conclusive()
		observed = observed || conclusive || len(m.Sample.Data) > 0
		complete = complete && conclusive
	}
	for _, c := range s.coverage {
		if c.Query.Name != "" || c.Domain == "scope" && len(s.scopes) != 0 {
			continue
		}
		observed = observed || c.Completion == Complete
		if c.Err != nil || c.Completion == Partial || c.Completion == Unverified {
			complete = false
		}
	}
	observed = observed || s.hasObservations()
	for _, child := range s.scopes {
		anyChild, allChild := snapshotProgress(child)
		observed = observed || anyChild
		complete = complete && allChild
	}
	return observed, complete
}

// Partial samples can contain useful evidence even when every requested
// table was interrupted. Discovery metadata alone is not a query result.
func (s *CollectionSnapshot) hasObservations() bool {
	return s.counters.Len() > 0 || len(s.learning.rows.Data) > 0 || len(s.bindings.rows.Data) > 0 ||
		s.ports.hasObservations() || s.endpoints.hasObservations() || s.inventory.hasObservations()
}
