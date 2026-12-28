package handlers

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// Measured on v3.45.4: adding an entry already on the egress allowlist
// answered 400 {"code":"invalid_request","detail":"entry already in
// allowlist"}, the code a malformed entry gets, so a script that re-applies
// its allowlist could not tell the two apart without matching the text. It
// now answers like the other lists: 200 and data.already_listed, with the
// entry left as it was and no second row.
func TestAnEntryAlreadyOnTheEgressAllowlistIsAnsweredAsAlreadyListed(t *testing.T) {
	db, _, cfg, cleanup := setupTestDB(t)
	defer cleanup()
	h := NewBlacklistHandlers(db, cfg)
	add := func(body map[string]any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		h.AddDstAllow(w, httptest.NewRequest("POST", "/api/egress-allowlist", bytes.NewReader(b)))
		var resp map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return w.Code, resp
	}

	if code, resp := add(map[string]any{"entry": "example.com", "description": "first"}); code != 200 || resp["data"] != nil {
		t.Fatalf("first add = %d %v, want 200 without already_listed", code, resp)
	}
	for _, again := range []string{"example.com", "Example.COM", " example.com "} {
		code, resp := add(map[string]any{"entry": again, "description": "second"})
		data, _ := resp["data"].(map[string]any)
		if code != 200 || resp["status"] != "success" || data["already_listed"] != true {
			t.Errorf("add %q again = %d %v, want 200 with data.already_listed true", again, code, resp)
		}
		if resp["message"] != `"example.com" is already on the egress allowlist` {
			t.Errorf("add %q again: message %v", again, resp["message"])
		}
	}
	var n int
	var desc string
	_ = db.QueryRow("SELECT COUNT(*), MAX(description) FROM dst_allowlist WHERE entry = 'example.com'").Scan(&n, &desc)
	if n != 1 || desc != "first" {
		t.Errorf("rows = %d, description %q: want 1 row, left as it was", n, desc)
	}

	// A refusal is still a 400: only a duplicate changed.
	if code, _ := add(map[string]any{"entry": "not a domain"}); code != 400 {
		t.Errorf("malformed entry = %d, want 400", code)
	}
}
