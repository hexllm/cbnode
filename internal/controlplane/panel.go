package controlplane

import (
	"fmt"

	"github.com/hexllm/cbnode/internal/config"
	"github.com/hexllm/cbnode/internal/model"
	"github.com/hexllm/cbnode/internal/panel"
)

func TranslateWSEvent(event panel.WSEvent, kcfg config.KernelConfig) (Event, error) {
	translated := Event{
		Type:              EventType(event.Type),
		DeltaAction:       event.DeltaAction,
		DeviceUsers:       event.DeviceUsers,
		DeviceReceivedAt:  event.DeviceReceivedAt,
		DeviceSessionDone: event.DeviceSessionDone,
	}
	if event.Config != nil {
		var err error
		translated.Config, err = model.NodeSpecFromPanelValidated(event.Config, kcfg)
		if err != nil {
			return Event{}, fmt.Errorf("translate node config: %w", err)
		}
		translated.Intervals = syncIntervalsFromPanel(event.Config.BaseConfig)
	}
	if event.Users != nil {
		translated.Users = model.UserSpecsFromPanel(event.Users)
	}
	if event.DeltaUsers != nil {
		translated.DeltaUsers = model.UserSpecsFromPanel(event.DeltaUsers)
	}
	return translated, nil
}

func syncIntervalsFromPanel(base panel.BaseConfig) SyncIntervals {
	return SyncIntervals{PushInterval: base.PushInterval, PullInterval: base.PullInterval}
}
