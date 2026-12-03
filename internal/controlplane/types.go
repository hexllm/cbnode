package controlplane

import (
	"context"
	"time"

	"github.com/hexllm/cbnode/internal/model"
)

type EventType string

const (
	EventSyncConfig    EventType = "sync.config"
	EventSyncUsers     EventType = "sync.users"
	EventSyncUserDelta EventType = "sync.user.delta"
	EventSyncDevices   EventType = "sync.devices"
)

// SyncIntervals carries base_config scheduling hints for a logical node.
// A non-positive field does not override the last accepted interval.
type SyncIntervals struct {
	PushInterval int
	PullInterval int
}

type Event struct {
	Type        EventType
	Config      *model.NodeSpec
	Intervals   SyncIntervals
	Users       []model.UserSpec
	DeltaAction string
	DeltaUsers  []model.UserSpec

	DeviceUsers       map[int][]string
	DeviceReceivedAt  time.Time       `json:"-"`
	DeviceSessionDone <-chan struct{} `json:"-"`
}

type StatusChange struct {
	Connected bool
}

type APIMetrics struct {
	Success uint64
	Failure uint64
}

type Bootstrap struct {
	PushInterval int
	PullInterval int
	// ConfigPushInterval/ConfigPullInterval mirror NodeConfig.base_config and
	// are used as the third interval fallback when handshake settings are absent.
	ConfigPushInterval int
	ConfigPullInterval int
	Push               PushClient
	Config             *model.NodeSpec
	Users              []model.UserSpec
	AcceptConfig       func()
	AcceptUsers        func()
	Mailbox            *NodeMailbox
}

// A successful REST fetch yields a candidate, not applied state. Accept is
// called only after the service installs the corresponding representation.
type ConfigSnapshot struct {
	Spec      *model.NodeSpec
	Intervals SyncIntervals
	Accept    func()
}

type UserSnapshot struct {
	Users  []model.UserSpec // nil = unchanged (304); non-nil empty = revoke all
	Accept func()
}

type ReportPayload struct {
	Traffic  map[int][2]int64
	Alive    map[int][]string
	Online   map[int]int
	CPU      float64
	Mem      [2]uint64
	Swap     [2]uint64
	Disk     [2]uint64
	Metrics  map[string]interface{}
	ReportID string
}

type PushClient interface {
	Run(ctx context.Context)
	IsConnected() bool
	SendDeviceReport(devices map[int][]string) bool
}

type Source interface {
	Initial(ctx context.Context, statuses chan<- StatusChange) (Bootstrap, error)
	PollConfig(ctx context.Context) (ConfigSnapshot, error)
	PollUsers(ctx context.Context, full bool) (UserSnapshot, error)
	Metrics() APIMetrics
	SupportsPolling() bool
}

type Sink interface {
	Report(payload ReportPayload) error
	ReportDevices(push PushClient, devices map[int][]string) bool
	SupportsReporting() bool
}

type ControlPlane interface {
	Source
	Sink
}
