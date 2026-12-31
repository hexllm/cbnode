package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/panel"
)

type cadenceTestReply struct {
	body    string
	release <-chan struct{}
}

type cadenceTestPanel struct {
	start       time.Time
	replies     []cadenceTestReply
	discoveries atomic.Int32
	reports     atomic.Int32
}

func (p *cadenceTestPanel) GetMachineNodesContext(ctx context.Context) (*panel.MachineNodesResponse, error) {
	i := int(p.discoveries.Add(1)) - 1
	body := emptyInventory
	if i < len(p.replies) {
		reply := p.replies[i]
		if reply.release != nil {
			select {
			case <-reply.release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		body = reply.body
	}
	var resp panel.MachineNodesResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (*cadenceTestPanel) HandshakeContext(context.Context) (*panel.HandshakeResponse, error) {
	return &panel.HandshakeResponse{}, nil // no WS connection
}

func (*cadenceTestPanel) ForNode(int) *panel.Client {
	panic("cadence tests must not start a node service")
}

func (p *cadenceTestPanel) ReportMachineStatusContext(context.Context, float64, [2]uint64, [2]uint64, [2]uint64, float64, float64, string) error {
	p.reports.Add(1)
	return nil
}

func newCadenceTestMachine(replies ...cadenceTestReply) (*Orchestrator, *cadenceTestPanel) {
	p := &cadenceTestPanel{start: time.Now(), replies: replies}
	o := New(&config.Config{})
	o.client = p
	return o, p
}

func (p *cadenceTestPanel) advanceTo(at time.Duration) {
	time.Sleep(at - time.Since(p.start))
}

func (p *cadenceTestPanel) assertCalls(t *testing.T, discoveries, reports int) {
	t.Helper()
	synctest.Wait()
	if gotDiscoveries, gotReports := int(p.discoveries.Load()), int(p.reports.Load()); gotDiscoveries != discoveries || gotReports != reports {
		t.Fatalf("at %s: discovery calls=%d, status reports=%d, want %d/%d",
			time.Since(p.start), gotDiscoveries, gotReports, discoveries, reports)
	}
}

func (p *cadenceTestPanel) assertCallsAt(t *testing.T, at time.Duration, discoveries, reports int) {
	t.Helper()
	p.advanceTo(at)
	p.assertCalls(t, discoveries, reports)
}

const cadenceTestInitialInventory = `{"nodes":[],"base_config":{"push_interval":12,"pull_interval":32}}`

func TestOrchestratorRunUpdatesAcceptedMachineCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o, p := newCadenceTestMachine(
			cadenceTestReply{body: cadenceTestInitialInventory},
			cadenceTestReply{body: `{"nodes":[],"base_config":{"push_interval":10}}`},
			cadenceTestReply{body: `{"nodes":[],"base_config":{"push_interval":10,"pull_interval":32}}`},
			cadenceTestReply{body: emptyInventory},
			cadenceTestReply{body: `{"nodes":[],"base_config":null}`},
			cadenceTestReply{body: `{"nodes":[],"base_config":{"push_interval":null,"pull_interval":null}}`},
			cadenceTestReply{body: `{"nodes":[],"base_config":{"pull_interval":30}}`},
		)
		runInventoryTest(t, o)
		p.assertCalls(t, 1, 0)

		p.advanceTo(5 * time.Second)
		syncInventory(o) // push only: the next report moves from 12s to 15s
		p.assertCalls(t, 2, 0)
		p.assertCallsAt(t, 12*time.Second+time.Nanosecond, 2, 0)
		p.assertCallsAt(t, 15*time.Second-time.Nanosecond, 2, 0)
		p.assertCallsAt(t, 15*time.Second+time.Nanosecond, 2, 1)

		// Equal, omitted, and null values leave both ticker deadlines intact.
		for i, at := range []time.Duration{16, 17, 18, 19} {
			p.advanceTo(at * time.Second)
			syncInventory(o)
			p.assertCalls(t, 3+i, 1)
		}
		p.assertCallsAt(t, 25*time.Second-time.Nanosecond, 6, 1)
		p.assertCallsAt(t, 25*time.Second+time.Nanosecond, 6, 2)
		p.assertCallsAt(t, 32*time.Second-time.Nanosecond, 6, 2)
		p.assertCallsAt(t, 32*time.Second+time.Nanosecond, 7, 2)

		// The periodic reply at 32s changes only pull. Push is still due at 35s.
		p.assertCallsAt(t, 35*time.Second-time.Nanosecond, 7, 2)
		p.assertCallsAt(t, 35*time.Second+time.Nanosecond, 7, 3)
		p.assertCallsAt(t, 62*time.Second-time.Nanosecond, 7, 5)
		p.assertCallsAt(t, 62*time.Second+time.Nanosecond, 8, 5)
	})
}

func TestOrchestratorRunDefaultsMachineCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o, p := newCadenceTestMachine()
		runInventoryTest(t, o)
		p.assertCallsAt(t, 60*time.Second-time.Nanosecond, 1, 0)
		p.assertCallsAt(t, 60*time.Second+time.Nanosecond, 2, 1)
	})
}

func TestOrchestratorRunBoundsMachineCadence(t *testing.T) {
	for _, tc := range []struct {
		name          string
		initial       string
		changed       string
		sameEffective string
		interval      time.Duration
	}{
		{
			name:          "low values fall back to 60 seconds",
			initial:       cadenceTestInitialInventory,
			changed:       `{"nodes":[],"base_config":{"push_interval":0,"pull_interval":-5}}`,
			sameEffective: `{"nodes":[],"base_config":{"push_interval":9,"pull_interval":29}}`,
			interval:      60 * time.Second,
		},
		{
			name:          "cap before converting to duration",
			initial:       emptyInventory,
			changed:       fmt.Sprintf(`{"nodes":[],"base_config":{"push_interval":%d,"pull_interval":%d}}`, math.MaxInt, math.MaxInt),
			sameEffective: `{"nodes":[],"base_config":{"push_interval":86401,"pull_interval":86401}}`,
			interval:      86400 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o, p := newCadenceTestMachine(
					cadenceTestReply{body: tc.initial},
					cadenceTestReply{body: tc.changed},
					cadenceTestReply{body: tc.sameEffective},
				)
				runInventoryTest(t, o)
				p.assertCalls(t, 1, 0)

				const changeAt = 5 * time.Second
				p.advanceTo(changeAt)
				syncInventory(o)
				p.assertCalls(t, 2, 0)
				p.advanceTo(6 * time.Second)
				syncInventory(o)
				p.assertCalls(t, 3, 0)

				p.assertCallsAt(t, 60*time.Second+time.Nanosecond, 3, 0)
				due := changeAt + tc.interval
				p.assertCallsAt(t, due-time.Nanosecond, 3, 0)
				p.assertCallsAt(t, due+time.Nanosecond, 4, 1)
			})
		})
	}
}

func TestOrchestratorRunKeepsCadenceForRejectedInventory(t *testing.T) {
	for _, superseded := range []bool{true, false} {
		name := "decode error"
		if superseded {
			name = "superseded revision"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				replies := []cadenceTestReply{{body: cadenceTestInitialInventory}}
				if superseded {
					replies = append(replies, cadenceTestReply{
						body:    `{"nodes":[],"base_config":{"push_interval":18,"pull_interval":46}}`,
						release: release,
					}, cadenceTestReply{body: emptyInventory})
				} else {
					replies = append(replies, cadenceTestReply{body: `{"nodes":[],"base_config":{"push_interval":18,"pull_interval":"invalid"}}`})
				}
				o, p := newCadenceTestMachine(replies...)
				runInventoryTest(t, o)
				p.assertCalls(t, 1, 0)

				p.advanceTo(4 * time.Second)
				syncInventory(o)
				p.assertCalls(t, 2, 0)
				reads := 2
				if superseded {
					syncInventory(o)
					close(release)
					reads++
					p.assertCalls(t, reads, 0)
				}
				p.assertCallsAt(t, 12*time.Second-time.Nanosecond, reads, 0)
				p.assertCallsAt(t, 12*time.Second+time.Nanosecond, reads, 1)
				p.assertCallsAt(t, 32*time.Second-time.Nanosecond, reads, 2)
				p.assertCallsAt(t, 32*time.Second+time.Nanosecond, reads+1, 2)
			})
		})
	}
}

func TestOrchestratorRunKeepsCadenceWhenStoppingDuringApply(t *testing.T) {
	for _, how := range []string{"cancel context", "stop machine"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o, p := newCadenceTestMachine(
					cadenceTestReply{body: `{"nodes":[{"id":1,"type":"shadowsocks","name":"inert"}],"base_config":{"push_interval":12,"pull_interval":32}}`},
					cadenceTestReply{body: `{"nodes":[],"base_config":{"push_interval":18,"pull_interval":46}}`},
				)
				h, retired := publishInventoryTestNode(t, o, 1)
				finishNode := sync.OnceFunc(func() { close(h.done) })
				defer finishNode()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- o.Run(ctx) }()
				p.assertCalls(t, 1, 0)

				syncInventory(o)
				p.assertCalls(t, 2, 0)
				select {
				case <-retired:
				default:
					t.Fatal("inventory did not enter reconciliation before shutdown")
				}

				if how == "cancel context" {
					cancel()
				} else {
					go o.stopAll()
					synctest.Wait() // stopAll has marked the machine stopping and is waiting for the node.
				}
				finishNode()
				synctest.Wait()
				o.mu.RLock()
				push, pull := o.pushInterval, o.pullInterval
				o.mu.RUnlock()
				if push != 12*time.Second || pull != 32*time.Second {
					t.Fatalf("shutdown changed the cadence to push=%s pull=%s", push, pull)
				}
				cancel()
				if err := awaitMachine(t, done, "Run to exit"); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}
