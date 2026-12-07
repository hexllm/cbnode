package singbox

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	metadata "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/hexllm/cbnode/internal/model"
)

// FallbackOutboundOptions is the flat sing-box options object for the cbnode
// fallback group. JSON field names match the panel/custom_outbounds contract.
type FallbackOutboundOptions struct {
	Members         []string `json:"members"`
	CooldownSeconds int      `json:"cooldown_seconds,omitempty"`
}

// fallbackMemberLookup is the subset of adapter.OutboundManager the fallback
// group needs. Members are resolved at dial time (never at construction time),
// so outbound creation order cannot affect the group.
type fallbackMemberLookup interface {
	Outbound(tag string) (adapter.Outbound, bool)
}

// registerFallbackOutbound registers cbnode's custom "fallback" outbound type
// on the registry carried by ctx. Must be called after include.Context(ctx).
// Each sing-box instance owns its registry, so this never mutates global state.
func registerFallbackOutbound(ctx context.Context) {
	if registry, ok := service.FromContext[adapter.OutboundRegistry](ctx).(*outbound.Registry); ok && registry != nil {
		outbound.Register[FallbackOutboundOptions](registry, model.GroupProtocolFallback, NewFallbackOutbound)
	}
}

var _ adapter.Outbound = (*fallbackOutbound)(nil)

type fallbackOutbound struct {
	outbound.Adapter
	logger   log.ContextLogger
	members  []string
	cooldown time.Duration
	lookup   fallbackMemberLookup

	access    sync.Mutex
	downUntil map[string]time.Time
	now       func() time.Time
}

// NewFallbackOutbound creates a primary/backup group. Members are tried in
// order; a member that fails is marked down for cooldown_seconds and skipped
// until it expires. When every member is down, all are retried in order once
// per dial so the group can recover without waiting for a cooldown.
func NewFallbackOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options FallbackOutboundOptions) (adapter.Outbound, error) {
	lookup := service.FromContext[adapter.OutboundManager](ctx)
	if lookup == nil {
		return nil, E.New("fallback: missing outbound manager")
	}
	group, err := newFallbackOutbound(tag, options.Members, time.Duration(options.CooldownSeconds)*time.Second, lookup)
	if err != nil {
		return nil, err
	}
	group.logger = logger
	return group, nil
}

func newFallbackOutbound(tag string, members []string, cooldown time.Duration, lookup fallbackMemberLookup) (*fallbackOutbound, error) {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if tag == "" {
		return nil, E.New("fallback: missing tag")
	}
	if cooldown <= 0 {
		cooldown = model.DefaultFallbackCooldownSeconds * time.Second
	}
	normalized := make([]string, 0, len(members))
	seen := make(map[string]struct{}, len(members))
	for _, member := range members {
		member = strings.ToLower(strings.TrimSpace(member))
		if member == "" {
			continue
		}
		if member == tag {
			return nil, E.New("fallback: group must not reference itself: ", tag)
		}
		if _, duplicate := seen[member]; duplicate {
			continue
		}
		seen[member] = struct{}{}
		normalized = append(normalized, member)
	}
	if len(normalized) == 0 {
		return nil, E.New("fallback: missing members")
	}
	return &fallbackOutbound{
		Adapter:   outbound.NewAdapter(model.GroupProtocolFallback, tag, []string{N.NetworkTCP, N.NetworkUDP}, normalized),
		members:   normalized,
		cooldown:  cooldown,
		lookup:    lookup,
		downUntil: make(map[string]time.Time),
		now:       time.Now,
	}, nil
}

func (f *fallbackOutbound) DialContext(ctx context.Context, network string, destination metadata.Socksaddr) (net.Conn, error) {
	attempt := func(tag string) (net.Conn, error) {
		member, loaded := f.lookup.Outbound(tag)
		if !loaded || member == nil {
			return nil, E.New("fallback member not found: ", tag)
		}
		conn, err := member.DialContext(ctx, network, destination)
		if err != nil {
			return nil, E.Cause(err, "fallback member ", tag)
		}
		return conn, nil
	}

	var lastErr error
	attempted := 0
	for _, tag := range f.members {
		if f.isDown(tag) {
			continue
		}
		attempted++
		conn, err := attempt(tag)
		if err == nil {
			f.markUp(tag)
			return conn, nil
		}
		f.recordFailure(ctx, tag, err)
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
	}
	if attempted == 0 {
		// Every member was in cooldown. Try them all once, in order.
		for _, tag := range f.members {
			conn, err := attempt(tag)
			if err == nil {
				f.markUp(tag)
				return conn, nil
			}
			f.recordFailure(ctx, tag, err)
			lastErr = err
			if ctx.Err() != nil {
				return nil, err
			}
		}
	}
	if lastErr == nil {
		lastErr = E.New("fallback: no available members")
	}
	return nil, lastErr
}

func (f *fallbackOutbound) ListenPacket(ctx context.Context, destination metadata.Socksaddr) (net.PacketConn, error) {
	attempt := func(tag string) (net.PacketConn, error) {
		member, loaded := f.lookup.Outbound(tag)
		if !loaded || member == nil {
			return nil, E.New("fallback member not found: ", tag)
		}
		conn, err := member.ListenPacket(ctx, destination)
		if err != nil {
			return nil, E.Cause(err, "fallback member ", tag)
		}
		return conn, nil
	}

	var lastErr error
	attempted := 0
	for _, tag := range f.members {
		if f.isDown(tag) {
			continue
		}
		attempted++
		conn, err := attempt(tag)
		if err == nil {
			f.markUp(tag)
			return conn, nil
		}
		f.recordFailure(ctx, tag, err)
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
	}
	if attempted == 0 {
		for _, tag := range f.members {
			conn, err := attempt(tag)
			if err == nil {
				f.markUp(tag)
				return conn, nil
			}
			f.recordFailure(ctx, tag, err)
			lastErr = err
			if ctx.Err() != nil {
				return nil, err
			}
		}
	}
	if lastErr == nil {
		lastErr = E.New("fallback: no available members")
	}
	return nil, lastErr
}

// recordFailure marks a member down unless the dial failed because the caller
// cancelled: cancellation is not evidence that the member is unhealthy.
func (f *fallbackOutbound) recordFailure(ctx context.Context, tag string, err error) {
	if ctx.Err() != nil {
		return
	}
	f.access.Lock()
	f.downUntil[tag] = f.now().Add(f.cooldown)
	f.access.Unlock()
	if f.logger != nil {
		f.logger.Warn("fallback member ", tag, " is down for ", f.cooldown, ": ", err)
	}
}

func (f *fallbackOutbound) markUp(tag string) {
	f.access.Lock()
	delete(f.downUntil, tag)
	f.access.Unlock()
}

func (f *fallbackOutbound) isDown(tag string) bool {
	f.access.Lock()
	defer f.access.Unlock()
	until, ok := f.downUntil[tag]
	if !ok {
		return false
	}
	if !f.now().Before(until) {
		delete(f.downUntil, tag)
		return false
	}
	return true
}
