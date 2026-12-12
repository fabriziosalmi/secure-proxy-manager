package handlers

import (
	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/notify"
)

const (
	settingGroupWindow        = notify.SettingGroupWindow
	settingMaxPerHour         = notify.SettingMaxPerHour
	settingNotifyWAFBlock     = notify.SettingNotifyWAFBlock
	settingNotifyLoginFailure = notify.SettingNotifyLoginFailure
	settingNotifySystem       = notify.SettingNotifySystem
	settingNotifyTrajectory   = notify.SettingNotifyTrajectory
	settingMinLevel           = notify.SettingMinLevel

	maxGroupWindowMinutes = notify.MaxGroupWindowMinutes
	maxMaxPerHour         = notify.MaxMaxPerHour
)

var alertLevels = notify.AlertLevels

func parseBoundedInt(v string, lo, hi int) (int, bool) { return notify.ParseBoundedInt(v, lo, hi) }
