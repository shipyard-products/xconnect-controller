package agentserver

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-workspace-services/xconnect-controller/internal/agentproto"
)

type countingStore struct {
	mu             sync.RWMutex
	users          []User
	blocked        map[string]bool
	blacklist      []string
	teams          []NetworkTeam
	memberships    []NetworkMembership
	billing        map[string]*AccountBillingProfile
	quotas         map[string]*AccountQuotaState
	agents         map[string]*AgentRecord
	billingGetCnt  atomic.Int64
	billingListCnt atomic.Int64
	quotaGetCnt    atomic.Int64
	quotaListCnt   atomic.Int64
	memberGetCnt   atomic.Int64
	listUsersCnt   atomic.Int64
	upsertCnt      atomic.Int64
	listUsersDelay time.Duration
}

func newCountingStore() *countingStore {
	return &countingStore{
		blocked: make(map[string]bool),
		billing: make(map[string]*AccountBillingProfile),
		quotas:  make(map[string]*AccountQuotaState),
		agents:  make(map[string]*AgentRecord),
	}
}

func (s *countingStore) ListAgents(_ context.Context) ([]*AgentRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*AgentRecord, 0, len(s.agents))
	for _, a := range s.agents {
		cp := *a
		out = append(out, &cp)
	}
	return out, nil
}

func (s *countingStore) UpsertAgent(_ context.Context, agent *AgentRecord) error {
	s.upsertCnt.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *agent
	s.agents[cp.ID] = &cp
	return nil
}

func (s *countingStore) ListUsers(_ context.Context) ([]User, error) {
	s.listUsersCnt.Add(1)
	if s.listUsersDelay > 0 {
		time.Sleep(s.listUsersDelay)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, len(s.users))
	copy(out, s.users)
	return out, nil
}

func (s *countingStore) GetUserByID(_ context.Context, id string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if u.ID == id {
			cp := u
			return &cp, nil
		}
	}
	return nil, ErrUserNotFound
}

func (s *countingStore) GetUserByEmail(_ context.Context, _ string) (*User, error) {
	return nil, ErrUserNotFound
}

func (s *countingStore) GetUserByProxyUUID(_ context.Context, _ string) (*User, error) {
	return nil, ErrUserNotFound
}

func (s *countingStore) ListProxyBlockedAccountUUIDs(_ context.Context) (map[string]bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]bool, len(s.blocked))
	for k, v := range s.blocked {
		out[k] = v
	}
	return out, nil
}

func (s *countingStore) ListBlacklist(_ context.Context) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.blacklist...), nil
}

func (s *countingStore) IsBlacklisted(_ context.Context, _ string) (bool, error) {
	return false, nil
}

func (s *countingStore) ListNetworkTeams(_ context.Context) ([]NetworkTeam, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]NetworkTeam(nil), s.teams...), nil
}

func (s *countingStore) ListNetworkMemberships(_ context.Context) ([]NetworkMembership, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]NetworkMembership(nil), s.memberships...), nil
}

func (s *countingStore) GetNetworkMembership(_ context.Context, userID string) (NetworkMembership, error) {
	s.memberGetCnt.Add(1)
	return NetworkMembership{UserID: userID}, nil
}

func (s *countingStore) GetAccountBillingProfile(_ context.Context, accountUUID string) (*AccountBillingProfile, error) {
	s.billingGetCnt.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.billing[accountUUID]; ok {
		cp := *p
		return &cp, nil
	}
	return nil, ErrUserNotFound
}

func (s *countingStore) ListAccountBillingProfiles(_ context.Context) (map[string]*AccountBillingProfile, error) {
	s.billingListCnt.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*AccountBillingProfile, len(s.billing))
	for k, p := range s.billing {
		if p != nil {
			cp := *p
			out[k] = &cp
		}
	}
	return out, nil
}

func (s *countingStore) GetAccountQuotaState(_ context.Context, accountUUID string) (*AccountQuotaState, error) {
	s.quotaGetCnt.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if q, ok := s.quotas[accountUUID]; ok {
		cp := *q
		return &cp, nil
	}
	return nil, ErrUserNotFound
}

func (s *countingStore) ListAccountQuotaStates(_ context.Context) (map[string]*AccountQuotaState, error) {
	s.quotaListCnt.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*AccountQuotaState, len(s.quotas))
	for k, q := range s.quotas {
		if q != nil {
			cp := *q
			out[k] = &cp
		}
	}
	return out, nil
}

func (s *countingStore) ListTeamAgents(_ context.Context) ([]TeamAgentEnrollment, error) {
	return nil, nil
}

func (s *countingStore) RegisterTeamAgent(_ context.Context, _, _ string) (TeamAgentEnrollment, error) {
	return TeamAgentEnrollment{}, nil
}

func (s *countingStore) UpsertNodeHealthSnapshot(_ context.Context, _ *NodeHealthSnapshot) error {
	return nil
}

func (s *countingStore) ListLatestNodeHealthSnapshots(_ context.Context) ([]NodeHealthSnapshot, error) {
	return nil, nil
}

func TestAuthorizedClientsUsesBulkLoadAndSingleflight(t *testing.T) {
	st := newCountingStore()
	for i := 0; i < 20; i++ {
		uid := fmt.Sprintf("u-%02d", i)
		st.users = append(st.users, User{
			ID:            uid,
			Email:         fmt.Sprintf("%s@example.com", uid),
			Active:        true,
			EmailVerified: true,
			ProxyUUID:     fmt.Sprintf("uuid-%02d", i),
			Groups:        []string{MonthlyFreeQuotaLimitGroup},
		})
		st.billing[uid] = &AccountBillingProfile{
			AccountUUID:        uid,
			PackageName:        "free",
			IncludedQuotaBytes: 1024,
		}
		remaining := int64(512)
		if i%2 == 0 {
			remaining = 0
		}
		st.quotas[uid] = &AccountQuotaState{
			AccountUUID:            uid,
			RemainingIncludedQuota: remaining,
		}
	}
	st.listUsersDelay = 40 * time.Millisecond

	svc := NewService(st, nil, nil, ServiceConfig{
		AgentUsersCacheTTL: time.Minute,
	})
	identity := Identity{
		ID:     "edge-free-1",
		Groups: []string{"resource:free"},
	}

	const concurrency = 12
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	counts := make(chan int, concurrency)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			clients, _, _, err := svc.authorizedAgentClientsForIdentityWithPolicy(context.Background(), identity, "")
			if err != nil {
				errs <- err
				return
			}
			counts <- len(clients)
		}()
	}
	wg.Wait()
	close(errs)
	close(counts)

	for err := range errs {
		t.Fatalf("unexpected error: %v", err)
	}
	for n := range counts {
		if n != 10 {
			t.Fatalf("expected 10 authorized clients, got %d", n)
		}
	}
	if got := st.listUsersCnt.Load(); got != 1 {
		t.Fatalf("expected singleflight to run ListUsers once, got %d", got)
	}
	if got := st.billingListCnt.Load(); got != 1 {
		t.Fatalf("expected ListAccountBillingProfiles once, got %d", got)
	}
	if got := st.quotaListCnt.Load(); got != 1 {
		t.Fatalf("expected ListAccountQuotaStates once, got %d", got)
	}
	if got := st.billingGetCnt.Load(); got != 0 {
		t.Fatalf("expected zero per-user GetAccountBillingProfile calls, got %d", got)
	}
	if got := st.quotaGetCnt.Load(); got != 0 {
		t.Fatalf("expected zero per-user GetAccountQuotaState calls, got %d", got)
	}
	if got := st.memberGetCnt.Load(); got != 0 {
		t.Fatalf("expected zero per-user GetNetworkMembership calls, got %d", got)
	}
}

func TestNodesCacheEvictsExpiredAndCapsSize(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	svc := NewService(nil, nil, nil, ServiceConfig{
		Clock: func() time.Time { return now },
	})

	for i := 0; i < maxNodesCacheEntries+50; i++ {
		key := fmt.Sprintf("user-%04d", i)
		staleUntil := now.Add(time.Duration(i+1) * time.Minute)
		if i < 10 {
			staleUntil = now.Add(-time.Minute) // expired
		}
		svc.nodesCacheMu.Lock()
		svc.pruneNodesCacheLocked(now, key)
		svc.nodesCache[key] = cachedUserNodesEntry{
			resolved:   &userNodesContext{},
			freshUntil: now.Add(time.Minute),
			staleUntil: staleUntil,
		}
		svc.nodesCacheMu.Unlock()
	}

	svc.nodesCacheMu.RLock()
	defer svc.nodesCacheMu.RUnlock()
	if got := len(svc.nodesCache); got > maxNodesCacheEntries {
		t.Fatalf("nodesCache exceeded cap: got %d, max %d", got, maxNodesCacheEntries)
	}
	for i := 0; i < 10; i++ {
		key := fmt.Sprintf("user-%04d", i)
		if _, ok := svc.nodesCache[key]; ok {
			t.Fatalf("expected expired entry %s to be evicted", key)
		}
	}
}

func TestAgentUsersCacheEvictsExpiredAndCapsSize(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	svc := NewService(nil, nil, nil, ServiceConfig{
		Clock: func() time.Time { return now },
	})

	for i := 0; i < maxAgentUsersCacheEntries+25; i++ {
		key := fmt.Sprintf("agent-%03d", i)
		expiresAt := now.Add(time.Duration(i+1) * time.Minute)
		if i < 5 {
			expiresAt = now.Add(-time.Minute) // expired
		}
		svc.cacheMu.Lock()
		svc.pruneAgentUsersCacheLocked(now, key)
		svc.agentUsersCache[key] = cachedAgentUsersEntry{
			revision:  key,
			expiresAt: expiresAt,
		}
		svc.cacheMu.Unlock()
	}

	svc.cacheMu.Lock()
	defer svc.cacheMu.Unlock()
	if got := len(svc.agentUsersCache); got > maxAgentUsersCacheEntries {
		t.Fatalf("agentUsersCache exceeded cap: got %d, max %d", got, maxAgentUsersCacheEntries)
	}
	for i := 0; i < 5; i++ {
		key := fmt.Sprintf("agent-%03d", i)
		if _, ok := svc.agentUsersCache[key]; ok {
			t.Fatalf("expected expired entry %s to be evicted", key)
		}
	}
}

func TestRegistryCoalescesReportStatusPersistence(t *testing.T) {
	st := newCountingStore()
	reg, err := NewRegistry(Config{})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	reg.SetStore(st)
	reg.SetPersistInterval(500 * time.Millisecond)

	agent := Identity{ID: "node-1", Name: "node-1", Groups: []string{"resource:free"}}
	for i := 0; i < 50; i++ {
		reg.ReportStatus(agent, agentproto.StatusReport{
			AgentID:      agent.ID,
			Healthy:      true,
			SyncRevision: fmt.Sprintf("rev-%02d", i),
			Xray:         agentproto.XrayStatus{Clients: i + 1},
		})
	}
	// Close flushes pending writes deterministically.
	reg.Close()

	if got := st.upsertCnt.Load(); got != 1 {
		t.Fatalf("expected 50 rapid heartbeats to coalesce into 1 UpsertAgent, got %d", got)
	}
	st.mu.RLock()
	rec := st.agents[agent.ID]
	st.mu.RUnlock()
	if rec == nil || rec.SyncRevision != "rev-49" || rec.ClientsCount != 50 {
		t.Fatalf("expected latest heartbeat state persisted, got %+v", rec)
	}
}
