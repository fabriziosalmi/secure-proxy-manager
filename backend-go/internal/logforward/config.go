package logforward

import (
	"database/sql"
	"net"
	"regexp"
	"strconv"

	"github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/privacy"
)

const (
	SettingEnabled  = "log_forward_enabled"
	SettingHost     = "log_forward_host"
	SettingPort     = "log_forward_port"
	SettingProtocol = "log_forward_protocol"
	SettingFormat   = "log_forward_format"
	SettingEvents   = "log_forward_events"
	SettingAudit    = "log_forward_audit"
	SettingHostname = "log_forward_hostname"
)

var hostNameRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$`)

func validHost(v string) bool {
	if v == "" {
		return true
	}
	if net.ParseIP(v) != nil {
		return true
	}
	return len(v) <= 255 && hostNameRE.MatchString(v)
}

func validPort(v string) bool {
	p, err := strconv.Atoi(v)
	return err == nil && p >= 1 && p <= 65535
}

func validChoice(v string, choices ...string) bool {
	for _, c := range choices {
		if v == c {
			return true
		}
	}
	return false
}

// LoadConfig reads the log-forwarding settings from SQLite. Forwarding is on
// only when enabled and all settings validate; a hand-edited invalid row reads as off.
func LoadConfig(db *sql.DB) Config {
	v := map[string]string{}
	rows, err := db.Query(`SELECT setting_name, setting_value FROM settings WHERE setting_name LIKE 'log\_forward\_%' ESCAPE '\'`)
	if err != nil {
		return Config{}
	}
	for rows.Next() {
		var k, val string
		if rows.Scan(&k, &val) == nil {
			v[k] = val
		}
	}
	rows.Close()
	port, _ := strconv.Atoi(v[SettingPort])
	c := Config{
		Enabled:  v[SettingEnabled] == "true",
		Host:     v[SettingHost],
		Port:     port,
		Protocol: v[SettingProtocol],
		Format:   v[SettingFormat],
		Events:   v[SettingEvents],
		Audit:    v[SettingAudit] == "true",
		Hostname: v[SettingHostname],
		MaskIPs:  privacy.Enabled(db),
	}
	if !validHost(v[SettingHost]) ||
		!validPort(v[SettingPort]) ||
		!validChoice(v[SettingProtocol], ProtoUDP, ProtoTCP, ProtoTLS) ||
		!validChoice(v[SettingFormat], FormatRFC5424, FormatJSON) ||
		!validChoice(v[SettingEvents], EventsAll, EventsBlocked, EventsNone) ||
		c.Host == "" {
		c.Enabled = false
	}
	return c
}
