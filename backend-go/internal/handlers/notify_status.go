package handlers

import (
	"net/http"
	"time"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/notify"
)

type channelStatus = notify.ChannelStatus

// NotificationStatus answers GET /api/notifications/status: for each channel
// that was used since the backend started, when it last delivered, when and
// why it last failed, and whether its last attempt failed. Test alerts count:
// they are deliveries to the same endpoint.
func (h *SecurityHandlers) NotificationStatus(w http.ResponseWriter, r *http.Request) {
	since, channels := notify.DeliveryStatus()
	writeOK(w, map[string]any{"since": since.UTC().Format(time.RFC3339), "channels": channels})
}
