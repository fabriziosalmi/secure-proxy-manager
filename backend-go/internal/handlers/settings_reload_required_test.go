package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func saveData(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("save = %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.Data
}

func bulkSave(t *testing.T, h *SettingsHandlers, body map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	h.BulkUpdate(w, httptest.NewRequest("POST", "/api/settings", bytes.NewBuffer(b)))
	return w
}

// Measured on v3.45.4: PUT egress_default_deny true answered
// {"data":{},"status":"success"} and the proxy kept letting every
// destination through until POST /api/maintenance/reload-config. A save
// that carries such a setting now says the reload is still needed.
func TestASaveOfAProxySettingSaysAReloadIsRequired(t *testing.T) {
	db, _, cfg, cleanup := setupTestDB(t)
	defer cleanup()
	h := NewSettingsHandlers(db, cfg)

	data := saveData(t, putSetting(t, h, "egress_default_deny", "true"))
	if data["reload_required"] != true {
		t.Errorf("PUT egress_default_deny: reload_required = %v, want true (data %v)", data["reload_required"], data)
	}
	if got, _ := json.Marshal(data["reload_keys"]); string(got) != `["egress_default_deny"]` {
		t.Errorf("PUT egress_default_deny: reload_keys = %s", got)
	}

	data = saveData(t, bulkSave(t, h, map[string]string{"egress_default_deny": "false", "cache_size": "5000", "egress_provider_refresh_hours": "24"}))
	if data["reload_required"] != true {
		t.Errorf("bulk save: reload_required = %v, want true", data["reload_required"])
	}
	if got, _ := json.Marshal(data["reload_keys"]); string(got) != `["cache_size","egress_default_deny"]` {
		t.Errorf("bulk save: reload_keys = %s, want the reload keys only, sorted", got)
	}
}

// A save of settings the proxy does not need a reload for says nothing.
func TestASaveOfOtherSettingsDoesNotAskForAReload(t *testing.T) {
	db, _, cfg, cleanup := setupTestDB(t)
	defer cleanup()
	h := NewSettingsHandlers(db, cfg)
	for name, data := range map[string]map[string]any{
		"PUT":  saveData(t, putSetting(t, h, "egress_provider_refresh_hours", "24")),
		"bulk": saveData(t, bulkSave(t, h, map[string]string{"egress_provider_refresh_hours": "48"})),
	} {
		if _, ok := data["reload_required"]; ok {
			t.Errorf("%s of a non-reload setting: data = %v, want no reload_required", name, data)
		}
		if _, ok := data["reload_keys"]; ok {
			t.Errorf("%s of a non-reload setting: data = %v, want no reload_keys", name, data)
		}
	}
}

// The Settings page reloads after saving the keys settingsMeta.ts marks
// 'reload'; the API must flag the same keys, no more and no fewer.
func TestProxyReloadKeysAreTheOnesTheUIReloadsFor(t *testing.T) {
	src, err := os.ReadFile("../../../ui/src/lib/settingsMeta.ts")
	if err != nil {
		t.Fatal(err)
	}
	var ui []string
	for _, m := range regexp.MustCompile(`(?m)^\s+([a-z0-9_]+): 'reload',`).FindAllStringSubmatch(string(src), -1) {
		ui = append(ui, m[1])
	}
	var api []string
	for k := range proxyReloadKeys {
		api = append(api, k)
	}
	sort.Strings(ui)
	sort.Strings(api)
	if len(ui) == 0 {
		t.Fatal("no 'reload' key found in settingsMeta.ts: the pattern no longer matches it")
	}
	if strings.Join(ui, " ") != strings.Join(api, " ") {
		t.Errorf("proxyReloadKeys and the UI's reload keys differ\n api: %v\n  ui: %v", api, ui)
	}
}
