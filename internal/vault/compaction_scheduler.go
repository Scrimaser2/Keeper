package vault

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"
)

const (
	AutomaticCompactionDisabled           = "disabled"
	AutomaticCompactionNoSession          = "session_unavailable"
	AutomaticCompactionCriticalOperation  = "critical_operation"
	AutomaticCompactionDamaged            = "incomplete_accounting"
	AutomaticCompactionNoReclaimable      = "no_reclaimable_bytes"
	AutomaticCompactionSmallContainer     = "small_container_rule"
	AutomaticCompactionBelowMinimum       = "below_minimum_reclaim"
	AutomaticCompactionBelowFragmentation = "below_fragmentation_threshold"
	AutomaticCompactionInsufficientSpace  = "insufficient_space"
	AutomaticCompactionCooldown           = "cooldown"
	AutomaticCompactionIdleDelay          = "idle_delay"
	AutomaticCompactionReady              = "ready"
	AutomaticCompactionPriority           = "priority"
	AutomaticCompactionRunning            = "running"
	AutomaticCompactionRetrying           = "retrying"
	AutomaticCompactionComplete           = "complete"
	AutomaticCompactionFailed             = "failed"
)

type AutomaticCompactionSettings struct {
	Enabled                        bool
	MinimumReclaimableBytes        int64
	FragmentationThreshold         float64
	PriorityFragmentationThreshold float64
	IdleDelay                      time.Duration
	Cooldown                       time.Duration
	SmallContainerMaximumBytes     int64
	SmallContainerMinimumReclaim   int64
	RetryLimit                     int
	IOBytesPerSecond               int64
}

func DefaultAutomaticCompactionSettings() AutomaticCompactionSettings {
	return AutomaticCompactionSettings{
		Enabled:                        true,
		MinimumReclaimableBytes:        100 << 20,
		FragmentationThreshold:         0.20,
		PriorityFragmentationThreshold: 0.50,
		IdleDelay:                      30 * time.Second,
		Cooldown:                       10 * time.Minute,
		SmallContainerMaximumBytes:     64 << 20,
		SmallContainerMinimumReclaim:   1 << 20,
		RetryLimit:                     3,
		IOBytesPerSecond:               32 << 20,
	}
}

func normalizeAutomaticCompactionSettings(settings AutomaticCompactionSettings) AutomaticCompactionSettings {
	defaults := DefaultAutomaticCompactionSettings()
	if settings.MinimumReclaimableBytes < 0 {
		settings.MinimumReclaimableBytes = defaults.MinimumReclaimableBytes
	}
	if settings.FragmentationThreshold < 0 || settings.FragmentationThreshold > 1 {
		settings.FragmentationThreshold = defaults.FragmentationThreshold
	}
	if settings.PriorityFragmentationThreshold < settings.FragmentationThreshold || settings.PriorityFragmentationThreshold > 1 {
		settings.PriorityFragmentationThreshold = max(defaults.PriorityFragmentationThreshold, settings.FragmentationThreshold)
	}
	if settings.IdleDelay < 0 {
		settings.IdleDelay = defaults.IdleDelay
	}
	if settings.Cooldown < 0 {
		settings.Cooldown = defaults.Cooldown
	}
	if settings.SmallContainerMaximumBytes < 0 {
		settings.SmallContainerMaximumBytes = defaults.SmallContainerMaximumBytes
	}
	if settings.SmallContainerMinimumReclaim < 0 {
		settings.SmallContainerMinimumReclaim = defaults.SmallContainerMinimumReclaim
	}
	if settings.RetryLimit < 0 || settings.RetryLimit > 5 {
		settings.RetryLimit = defaults.RetryLimit
	}
	if settings.IOBytesPerSecond < 0 {
		settings.IOBytesPerSecond = defaults.IOBytesPerSecond
	}
	return settings
}

type AutomaticCompactionBlockers struct {
	SessionAvailable  bool
	CriticalOperation bool
	FreeSpaceKnown    bool
	AvailableBytes    int64
}

type AutomaticCompactionDecision struct {
	Eligible  bool
	Priority  bool
	Reason    string
	WaitUntil time.Time
}

// EvaluateAutomaticCompaction is a pure policy check. A priority decision is
// still subject to the same idle, cooldown, resource, and lock checks.
func EvaluateAutomaticCompaction(usage StorageUsage, settings AutomaticCompactionSettings, blockers AutomaticCompactionBlockers, now, idleSince, lastRun time.Time) AutomaticCompactionDecision {
	settings = normalizeAutomaticCompactionSettings(settings)
	decision := AutomaticCompactionDecision{}
	switch {
	case !settings.Enabled:
		decision.Reason = AutomaticCompactionDisabled
	case !blockers.SessionAvailable:
		decision.Reason = AutomaticCompactionNoSession
	case blockers.CriticalOperation:
		decision.Reason = AutomaticCompactionCriticalOperation
	case !usage.AccountingComplete || usage.UnknownBytes > 0:
		decision.Reason = AutomaticCompactionDamaged
	case usage.ReclaimableBytes <= 0:
		decision.Reason = AutomaticCompactionNoReclaimable
	case !blockers.FreeSpaceKnown || blockers.AvailableBytes < usage.RequiredFreeBytes:
		decision.Reason = AutomaticCompactionInsufficientSpace
	default:
		eligible := false
		switch {
		case usage.ActiveFileCount == 0:
			eligible = true
			decision.Priority = true
		case usage.LogicalBytes <= settings.SmallContainerMaximumBytes &&
			usage.ReclaimableBytes >= settings.SmallContainerMinimumReclaim &&
			usage.Fragmentation >= settings.FragmentationThreshold:
			eligible = true
			decision.Priority = usage.Fragmentation >= settings.PriorityFragmentationThreshold
		case usage.ReclaimableBytes < settings.MinimumReclaimableBytes:
			decision.Reason = AutomaticCompactionBelowMinimum
		case usage.Fragmentation < settings.FragmentationThreshold:
			decision.Reason = AutomaticCompactionBelowFragmentation
		default:
			eligible = true
			decision.Priority = usage.Fragmentation >= settings.PriorityFragmentationThreshold
		}
		if !eligible {
			break
		}
		if !lastRun.IsZero() && now.Before(lastRun.Add(settings.Cooldown)) {
			decision.Reason = AutomaticCompactionCooldown
			decision.WaitUntil = lastRun.Add(settings.Cooldown)
			break
		}
		idleDeadline := idleSince.Add(settings.IdleDelay)
		if idleSince.IsZero() || now.Before(idleDeadline) {
			decision.Reason = AutomaticCompactionIdleDelay
			decision.WaitUntil = idleDeadline
			break
		}
		decision.Eligible = true
		if decision.Priority {
			decision.Reason = AutomaticCompactionPriority
		} else {
			decision.Reason = AutomaticCompactionReady
		}
	}
	return decision
}

type AutomaticCompactionStatus struct {
	ContainerPath       string
	State               string
	Reason              string
	Usage               *StorageUsage
	Progress            CompactionProgress
	FreedBytes          int64
	FreedBytesAllocated bool
	RequiredBytes       int64
	AvailableBytes      int64
	Err                 error
}

// AutomaticCompactor owns one bounded worker for the current open container.
// It coalesces notifications in a one-element channel and holds only an open
// Session key context; passwords and pending task queues are not stored.
type AutomaticCompactor struct {
	mu            sync.Mutex
	session       *Session
	settings      AutomaticCompactionSettings
	critical      int
	lastRun       time.Time
	currentCancel context.CancelFunc
	notify        chan struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	status        func(AutomaticCompactionStatus)
}

func NewAutomaticCompactor(session *Session, settings AutomaticCompactionSettings, status func(AutomaticCompactionStatus)) *AutomaticCompactor {
	ctx, cancel := context.WithCancel(context.Background())
	compactor := &AutomaticCompactor{
		session:  session,
		settings: normalizeAutomaticCompactionSettings(settings),
		notify:   make(chan struct{}, 1),
		ctx:      ctx,
		cancel:   cancel,
		done:     make(chan struct{}),
		status:   status,
	}
	go compactor.run()
	compactor.NotifyChange()
	return compactor
}

func (compactor *AutomaticCompactor) SetSession(session *Session) {
	compactor.mu.Lock()
	if compactor.currentCancel != nil {
		compactor.currentCancel()
	}
	compactor.session = session
	compactor.mu.Unlock()
	compactor.NotifyChange()
}

func (compactor *AutomaticCompactor) SetSettings(settings AutomaticCompactionSettings) {
	compactor.mu.Lock()
	compactor.settings = normalizeAutomaticCompactionSettings(settings)
	if !compactor.settings.Enabled && compactor.currentCancel != nil {
		compactor.currentCancel()
	}
	compactor.mu.Unlock()
	compactor.NotifyChange()
}

func (compactor *AutomaticCompactor) NotifyChange() {
	select {
	case compactor.notify <- struct{}{}:
	default:
	}
}

// BeginCriticalOperation prevents new automatic work and cancels an
// in-progress cancellable operation. Call the returned release once the write,
// migration, password change, or key rotation has completed.
func (compactor *AutomaticCompactor) BeginCriticalOperation() func() {
	compactor.mu.Lock()
	compactor.critical++
	if compactor.currentCancel != nil {
		compactor.currentCancel()
	}
	compactor.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			compactor.mu.Lock()
			if compactor.critical > 0 {
				compactor.critical--
			}
			compactor.mu.Unlock()
			compactor.NotifyChange()
		})
	}
}

func (compactor *AutomaticCompactor) CancelCurrent() bool {
	compactor.mu.Lock()
	defer compactor.mu.Unlock()
	if compactor.currentCancel == nil {
		return false
	}
	compactor.currentCancel()
	return true
}

func (compactor *AutomaticCompactor) Close() {
	compactor.cancel()
	compactor.mu.Lock()
	if compactor.currentCancel != nil {
		compactor.currentCancel()
	}
	compactor.mu.Unlock()
	<-compactor.done
}

func (compactor *AutomaticCompactor) run() {
	defer close(compactor.done)
	for {
		select {
		case <-compactor.ctx.Done():
			return
		case <-compactor.notify:
		}
		activityAt := time.Now()
		compactor.reportSnapshot(activityAt)
		for {
			settings := compactor.currentSettings()
			delay := settings.IdleDelay - time.Since(activityAt)
			if delay <= 0 {
				break
			}
			timer := time.NewTimer(delay)
			select {
			case <-compactor.ctx.Done():
				timer.Stop()
				return
			case <-compactor.notify:
				timer.Stop()
				activityAt = time.Now()
				compactor.reportSnapshot(activityAt)
			case <-timer.C:
			}
		}
		compactor.evaluateAndMaybeRun(activityAt)
	}
}

func (compactor *AutomaticCompactor) reportSnapshot(now time.Time) {
	compactor.mu.Lock()
	session, settings, lastRun, critical := compactor.session, compactor.settings, compactor.lastRun, compactor.critical
	compactor.mu.Unlock()
	if session == nil {
		compactor.emit(AutomaticCompactionStatus{State: AutomaticCompactionNoSession, Reason: AutomaticCompactionNoSession})
		return
	}
	usage, err := session.StorageUsage()
	if err != nil {
		compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionFailed, Reason: AutomaticCompactionDamaged, Err: err})
		return
	}
	available, known, spaceErr := availableDiskBytes(filepath.Dir(session.Path()))
	if spaceErr != nil {
		known = false
	}
	decision := EvaluateAutomaticCompaction(usage, settings, AutomaticCompactionBlockers{
		SessionAvailable:  true,
		CriticalOperation: critical > 0,
		FreeSpaceKnown:    known,
		AvailableBytes:    available,
	}, now, now, lastRun)
	usageCopy := usage
	compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: decision.Reason, Reason: decision.Reason, Usage: &usageCopy, RequiredBytes: usage.RequiredFreeBytes, AvailableBytes: available, Err: spaceErr})
}

func (compactor *AutomaticCompactor) evaluateAndMaybeRun(idleSince time.Time) {
	compactor.mu.Lock()
	session, settings, lastRun, critical := compactor.session, compactor.settings, compactor.lastRun, compactor.critical
	compactor.mu.Unlock()
	settings = normalizeAutomaticCompactionSettings(settings)
	if session == nil {
		compactor.emit(AutomaticCompactionStatus{State: AutomaticCompactionNoSession, Reason: AutomaticCompactionNoSession})
		return
	}
	usage, err := session.StorageUsage()
	if err != nil {
		compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionFailed, Reason: AutomaticCompactionDamaged, Err: err})
		return
	}
	available, known, spaceErr := availableDiskBytes(filepath.Dir(session.Path()))
	if spaceErr != nil {
		known = false
	}
	decision := EvaluateAutomaticCompaction(usage, settings, AutomaticCompactionBlockers{
		SessionAvailable:  true,
		CriticalOperation: critical > 0,
		FreeSpaceKnown:    known,
		AvailableBytes:    available,
	}, time.Now(), idleSince, lastRun)
	usageCopy := usage
	if !decision.Eligible {
		compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: decision.Reason, Reason: decision.Reason, Usage: &usageCopy, RequiredBytes: usage.RequiredFreeBytes, AvailableBytes: available, Err: spaceErr})
		if decision.Reason == AutomaticCompactionCooldown && !decision.WaitUntil.IsZero() {
			compactor.waitAndNotifyAt(decision.WaitUntil)
		}
		return
	}
	compactor.runCompaction(session, settings, usage, decision)
}

func (compactor *AutomaticCompactor) runCompaction(session *Session, settings AutomaticCompactionSettings, before StorageUsage, decision AutomaticCompactionDecision) {
	ctx, cancel := context.WithCancel(compactor.ctx)
	compactor.mu.Lock()
	if compactor.critical > 0 || compactor.session != session {
		compactor.mu.Unlock()
		cancel()
		compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionCriticalOperation, Reason: AutomaticCompactionCriticalOperation})
		return
	}
	compactor.currentCancel = cancel
	compactor.mu.Unlock()
	defer func() {
		cancel()
		compactor.mu.Lock()
		compactor.currentCancel = nil
		compactor.mu.Unlock()
	}()

	for attempt := 0; ; attempt++ {
		compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionRunning, Reason: decision.Reason, Usage: &before})
		err := (Service{}).CompactSessionWithOptions(session, CompactionOptions{
			Context:           ctx,
			TryLock:           true,
			MaxBytesPerSecond: settings.IOBytesPerSecond,
			Progress: func(progress CompactionProgress) {
				compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionRunning, Reason: decision.Reason, Usage: &before, Progress: progress})
			},
		})
		compactor.mu.Lock()
		isCritical := compactor.critical > 0
		isCurrent := compactor.session == session
		compactor.mu.Unlock()
		if isTemporaryCompactionError(err) && attempt < settings.RetryLimit {
			wait := time.Duration(1<<attempt) * 2 * time.Second
			compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionRetrying, Reason: AutomaticCompactionCooldown, Usage: &before})
			if !compactor.wait(ctx, wait) || isCritical || !isCurrent {
				return
			}
			continue
		}
		if err != nil {
			if isCritical || errors.Is(err, context.Canceled) || ctx.Err() != nil {
				compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionCriticalOperation, Reason: AutomaticCompactionCriticalOperation})
				return
			}
			compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionFailed, Reason: decision.Reason, Usage: &before, Err: err})
			return
		}
		compactor.mu.Lock()
		compactor.lastRun = time.Now()
		compactor.mu.Unlock()
		after, statErr := session.StorageUsage()
		freed := int64(0)
		freedAllocated := false
		if statErr == nil {
			freed, freedAllocated = ReclaimedStorageBytes(before, after)
		}
		if statErr != nil {
			compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionFailed, Reason: AutomaticCompactionComplete, FreedBytes: freed, Err: fmt.Errorf("compaction completed, but refreshed statistics failed: %w", statErr)})
			return
		}
		compactor.emit(AutomaticCompactionStatus{ContainerPath: session.Path(), State: AutomaticCompactionComplete, Reason: AutomaticCompactionComplete, Usage: &after, FreedBytes: freed, FreedBytesAllocated: freedAllocated})
		return
	}
}

func isTemporaryCompactionError(err error) bool {
	if errors.Is(err, ErrCollectionBusy) {
		return true
	}
	var temporary interface{ Temporary() bool }
	return errors.As(err, &temporary) && temporary.Temporary()
}

func (compactor *AutomaticCompactor) waitAndNotifyAt(deadline time.Time) {
	delay := time.Until(deadline)
	if delay <= 0 {
		compactor.NotifyChange()
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-compactor.ctx.Done():
	case <-compactor.notify:
		compactor.NotifyChange()
	case <-timer.C:
		compactor.NotifyChange()
	}
}

func (compactor *AutomaticCompactor) wait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (compactor *AutomaticCompactor) currentSettings() AutomaticCompactionSettings {
	compactor.mu.Lock()
	defer compactor.mu.Unlock()
	return compactor.settings
}

func (compactor *AutomaticCompactor) emit(status AutomaticCompactionStatus) {
	if compactor.status != nil {
		compactor.status(status)
	}
}
