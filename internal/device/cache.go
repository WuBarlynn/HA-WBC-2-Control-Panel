package device

import (
	"context"
	"time"
)

const (
	stateTTL   = 2 * time.Second
	infoTTL    = 60 * time.Second
	connectTTL = 5 * time.Second

	defaultConcurrency = 8
	overviewBudget     = 4 * time.Second
)

type cacheEntry struct {
	value      map[string]any
	err        error
	observedAt time.Time
	version    uint64
}

type inflightRead struct {
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	value   map[string]any
	err     error
}

func (s *Service) initRuntime() {
	if s.now == nil {
		s.now = time.Now
	}
	if s.limit == nil {
		s.limit = make(chan struct{}, defaultConcurrency)
	}
	if s.cache == nil {
		s.cache = make(map[string]cacheEntry)
	}
	if s.inflight == nil {
		s.inflight = make(map[string]*inflightRead)
	}
	if s.unprobed == nil {
		s.unprobed = make(map[string]bool)
	}
	if s.readGen == nil {
		s.readGen = make(map[string]uint64)
	}
}

func cacheKey(id string, ver uint64, kind string) string {
	return id + "@" + itoa(ver) + "#" + kind
}

func (s *Service) clock() time.Time {
	s.initRuntime()
	return s.now()
}

func (s *Service) lookupCache(id string, ver uint64, kind string, ttl time.Duration) (cacheEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initRuntime()
	ent, ok := s.cache[cacheKey(id, ver, kind)]
	if !ok || ent.version != ver {
		return cacheEntry{}, false
	}
	if s.clockLocked().Sub(ent.observedAt) > ttl {
		return ent, false
	}
	return ent, true
}

func (s *Service) clockLocked() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

func (s *Service) storeCache(id string, ver uint64, kind string, value map[string]any, err error) {
	if s.versionOf(id) != ver {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initRuntime()
	s.cache[cacheKey(id, ver, kind)] = cacheEntry{
		value:      value,
		err:        err,
		observedAt: s.clockLocked(),
		version:    ver,
	}
}

func (s *Service) dropCache(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initRuntime()
	for key := range s.cache {
		if len(key) >= len(id) && key[:len(id)] == id {
			delete(s.cache, key)
		}
	}
}

func (s *Service) acquire(ctx context.Context) error {
	s.mu.Lock()
	s.initRuntime()
	limit := s.limit
	s.mu.Unlock()
	select {
	case limit <- struct{}{}:
		s.mu.Lock()
		s.inFlightN++
		if s.inFlightN > s.peakInFlight {
			s.peakInFlight = s.inFlightN
		}
		s.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) release() {
	s.mu.Lock()
	limit := s.limit
	if s.inFlightN > 0 {
		s.inFlightN--
	}
	s.mu.Unlock()
	select {
	case <-limit:
	default:
	}
}

// PeakInFlight 返回后台设备请求峰值,供测试与诊断使用。
func (s *Service) PeakInFlight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peakInFlight
}

func (s *Service) mergedRead(ctx context.Context, id, kind string, ttl time.Duration, force bool, fetch func(context.Context) (map[string]any, error)) (map[string]any, error, bool) {
	dev, ver, err := s.load(id)
	if err != nil {
		return nil, err, false
	}
	_ = dev
	if !force {
		if ent, ok := s.lookupCache(id, ver, kind, ttl); ok {
			return ent.value, ent.err, false
		}
	}
	key := cacheKey(id, ver, kind)
	s.mu.Lock()
	s.initRuntime()
	call, exists := s.inflight[key]
	if !exists {
		bg, cancel := context.WithCancel(context.Background())
		call = &inflightRead{cancel: cancel, done: make(chan struct{})}
		s.inflight[key] = call
		go s.runMerged(bg, id, ver, kind, key, call, fetch)
	}
	call.waiters++
	s.mu.Unlock()

	select {
	case <-call.done:
		s.mu.Lock()
		call.waiters--
		s.mu.Unlock()
		return call.value, call.err, true
	case <-ctx.Done():
		s.mu.Lock()
		call.waiters--
		last := call.waiters <= 0
		s.mu.Unlock()
		if last {
			call.cancel()
		}
		return nil, ctx.Err(), false
	}
}

func (s *Service) runMerged(ctx context.Context, id string, ver uint64, kind, key string, call *inflightRead, fetch func(context.Context) (map[string]any, error)) {
	s.mu.Lock()
	gen := s.readGen[id]
	s.mu.Unlock()
	if err := s.acquire(ctx); err != nil {
		call.err = err
		close(call.done)
		s.mu.Lock()
		if s.inflight[key] == call {
			delete(s.inflight, key)
		}
		s.mu.Unlock()
		return
	}
	defer s.release()
	value, err := fetch(ctx)
	s.mu.Lock()
	stale := s.readGen[id] != gen
	s.mu.Unlock()
	if s.versionOf(id) == ver && !stale {
		s.storeCache(id, ver, kind, value, err)
	}
	call.value = value
	call.err = err
	close(call.done)
	s.mu.Lock()
	if s.inflight[key] == call {
		delete(s.inflight, key)
	}
	s.mu.Unlock()
}

// InvalidateReads 在写操作成功后丢弃旧读取,避免旧快照覆盖新状态。
func (s *Service) InvalidateReads(id string) {
	s.mu.Lock()
	s.initRuntime()
	s.readGen[id]++
	s.mu.Unlock()
	s.dropCache(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initRuntime()
	for key, call := range s.inflight {
		if len(key) >= len(id) && key[:len(id)] == id {
			call.cancel()
		}
	}
}
