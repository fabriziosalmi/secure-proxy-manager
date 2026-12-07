package handlers

import (
	"database/sql"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/notify"
)

type delivery = notify.Delivery
type deliveryResult = notify.DeliveryResult

func settingsChanged() { notify.SettingsChanged() }

func loadNotificationSettings(db *sql.DB, encKey string) (map[string]string, bool) {
	return notify.LoadSettings(db, encKey)
}

func buildDeliveries(settings map[string]string, event map[string]any) []delivery {
	return notify.BuildDeliveries(settings, event)
}

func deliverEach(deliveries []delivery, tries int) []deliveryResult {
	return notify.DeliverEach(deliveries, tries)
}

func sendSecurityNotification(db *sql.DB, encKey string, event map[string]any) {
	notify.SendSecurityNotification(db, encKey, event)
}
