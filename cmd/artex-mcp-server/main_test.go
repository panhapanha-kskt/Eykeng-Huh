package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewAPIClientValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		"file:///etc/passwd",
		"ftp://example.com",
		"http://user:pass@127.0.0.1:8787",
		"not-a-url",
	} {
		if _, err := newAPIClient(bad, "tok"); err == nil {
			t.Errorf("newAPIClient(%q) succeeded, want error", bad)
		}
	}
	c, err := newAPIClient("http://127.0.0.1:8787/", "secret-token")
	if err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	if c.baseURL != "http://127.0.0.1:8787" {
		t.Fatalf("baseURL = %q, want trimmed", c.baseURL)
	}
}

func TestAPIClientRefusesRedirectsAndRedactsToken(t *testing.T) {
	const secret = "artex-jwt-super-secret-value"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/redirect":
			http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
		case "/api/fail":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("echoed " + secret + " postgres://u:pw@db/artex"))
		}
	}))
	defer ts.Close()

	c, err := newAPIClient(ts.URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.do(context.Background(), http.MethodGet, "/api/redirect", nil); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal, got %v", err)
	}
	_, err = c.do(context.Background(), http.MethodGet, "/api/fail", nil)
	if err == nil {
		t.Fatal("expected HTTP 500 error")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), ":pw@") {
		t.Fatalf("sensitive secret leaked in error: %v", err)
	}
}

func TestMCPStdioServeFullProtocolAndTools(t *testing.T) {
	const token = "bearer-test-token-123"
	var seenAuth []string
	var seenPaths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		seenPaths = append(seenPaths, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/health":
			_, _ = w.Write([]byte(`{"ok":true,"version":"1.0"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks":
			_, _ = w.Write([]byte(`{"tasks":[{"id":"12","status":"running"}],"active":"12"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad create body: %v", err)
			}
			if body["task_mode"] != "coverage" || body["coverage_profile"] != "web_api" {
				t.Errorf("unexpected create payload: %#v", body)
			}
			_, _ = w.Write([]byte(`{"id":"13","status":"queued","task_mode":"coverage"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/12/coverage/frontier":
			_, _ = w.Write([]byte(`{"task_mode":"coverage","open_count":2,"total_count":5}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			_, _ = w.Write([]byte(`{"findings":[{"id":9,"severity":"high"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/exploration/findings/9/retests":
			_, _ = w.Write([]byte(`{"retest":{"id":4,"status":"running"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer ts.Close()

	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"artex_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","task_mode":"coverage","coverage_profile":"web_api"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"artex_get_task_frontier","arguments":{"task_id":"12","limit":25}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"artex_list_findings","arguments":{"task_id":"12"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"artex_start_finding_retest","arguments":{"finding_id":"9","notes":"verify fix"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"artex_get_task","arguments":{"task_id":"../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 12 input lines minus 1 notification = 11 responses.
	if len(lines) != 11 {
		t.Fatalf("got %d responses, want 11:\n%s", len(lines), out.String())
	}

	// Verify initialize negotiated the client's requested (supported) version
	// and advertised listChanged.
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Errorf("bad initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[0], `"listChanged":true`) {
		t.Errorf("initialize must advertise tools.listChanged: %s", lines[0])
	}
	// Verify tool titles ship (MCP 2025-06-18 display labels).
	if !strings.Contains(lines[2], `"title":"Replay HTTP request (scope-checked)"`) {
		t.Errorf("tools/list missing titles: %s", lines[2])
	}
	// Verify tools/list exposes read/operator tools and never exposes approval bypass.
	if !strings.Contains(lines[2], `"artex_get_task_frontier"`) || strings.Contains(lines[2], `"decide_approval"`) {
		t.Errorf("unexpected tools/list: %s", lines[2])
	}
	// Verify the new tools are advertised.
	for _, want := range []string{
		`"artex_get_task_scope"`,
		`"artex_get_exploration_graph"`,
		`"artex_get_finding"`,
		`"artex_list_assets"`,
		`"artex_list_traffic"`,
		`"artex_get_traffic_exchange"`,
		`"artex_task_control"`,
		`"artex_send_main_agent_message"`,
		`"artex_send_worker_message"`,
		`"artex_add_task_scope"`,
		`"artex_patch_finding"`,
		`"artex_replay_request"`,
	} {
		if !strings.Contains(lines[2], want) {
			t.Errorf("tools/list missing %s", want)
		}
	}
	// Verify NO approval-bypass tools slipped in.
	for _, banned := range []string{
		"decide_approval",
		"intercept_decide",
		"always_allow",
		"batch_decide",
		"target_gate_exempt",
		"delete_all_traffic",
		"delete_task",
		"delete_asset",
	} {
		if strings.Contains(lines[2], banned) {
			t.Errorf("tools/list must not expose %s", banned)
		}
	}
	// Verify path traversal task_id was rejected with isError:true and never hit HTTP server.
	if !strings.Contains(lines[8], `"isError":true`) || !strings.Contains(lines[8], "positive integer") {
		t.Errorf("expected invalid task_id error, got %s", lines[8])
	}
	// Verify unknown method (-32601) and parse error (-32700).
	if !strings.Contains(lines[9], `-32601`) {
		t.Errorf("expected -32601, got %s", lines[9])
	}
	if !strings.Contains(lines[10], `-32700`) {
		t.Errorf("expected -32700, got %s", lines[10])
	}

	for _, auth := range seenAuth {
		if auth != "Bearer "+token {
			t.Errorf("unexpected Authorization header: %q", auth)
		}
	}
	wantPaths := []string{
		"GET /api/health",
		"POST /api/tasks",
		"GET /api/tasks/12/coverage/frontier?limit=25",
		"GET /api/exploration/findings?task=12",
		"POST /api/exploration/findings/9/retests",
	}
	if strings.Join(seenPaths, "|") != strings.Join(wantPaths, "|") {
		t.Fatalf("seen paths = %#v, want %#v", seenPaths, wantPaths)
	}
}

func TestPromptsListAndGet(t *testing.T) {
	// prompts/list exposes exactly the operator workflow set.
	want := map[string]bool{
		"artex_operator": true, "artex_plan_recon": true,
		"artex_write_finding": true, "artex_request_scope_approval": true,
	}
	if len(allPrompts) != len(want) {
		t.Fatalf("expected %d prompts, got %d", len(want), len(allPrompts))
	}
	for _, p := range allPrompts {
		if !want[p.Name] {
			t.Errorf("unexpected prompt %q", p.Name)
		}
		if p.Title == "" || p.Description == "" {
			t.Errorf("prompt %q missing title/description", p.Name)
		}
	}

	// operator prompt renders, and task_id focus is substituted.
	desc, text, err := renderPrompt("artex_operator", map[string]string{"task_id": "7"})
	if err != nil {
		t.Fatal(err)
	}
	if desc == "" || !strings.Contains(text, "ARTEX task 7") {
		t.Errorf("operator prompt did not focus task 7: desc=%q", desc)
	}
	// It must carry the non-negotiable guardrails so a client that only reads
	// the prompt still gets them.
	for _, must := range []string{"artex_get_task_scope", "never invent a skill name", "bypass an approval", "lead, not a finding"} {
		if !strings.Contains(text, must) {
			t.Errorf("operator prompt missing guardrail %q", must)
		}
	}

	// Placeholder substitution in a parameterized prompt.
	_, ftext, err := renderPrompt("artex_write_finding", map[string]string{"traffic_id": "42", "hypothesis": "IDOR on /orders"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ftext, "exchange 42") || !strings.Contains(ftext, "IDOR on /orders") {
		t.Errorf("write_finding substitution failed: %s", ftext)
	}
	if strings.Contains(ftext, "{{") {
		t.Errorf("unsubstituted placeholder left in prompt: %s", ftext)
	}

	// Missing/invalid required args are errors, not silent renders.
	for _, bad := range []struct {
		name string
		args map[string]string
	}{
		{"artex_plan_recon", map[string]string{}},
		{"artex_plan_recon", map[string]string{"task_id": "abc"}},
		{"artex_write_finding", map[string]string{}},
		{"artex_request_scope_approval", map[string]string{}},
		{"does_not_exist", map[string]string{}},
	} {
		if _, _, err := renderPrompt(bad.name, bad.args); err == nil {
			t.Errorf("expected error for %s %v", bad.name, bad.args)
		}
	}
}

func TestNegotiateVersion(t *testing.T) {
	cases := map[string]string{
		"2024-11-05": "2024-11-05", // supported → echoed
		"2025-06-18": "2025-06-18", // supported → echoed
		"2099-01-01": "2025-06-18", // unknown/newer → our newest
		"":           "2025-06-18", // absent → our newest
		"garbage":    "2025-06-18", // unparseable → our newest
	}
	for req, want := range cases {
		if got := negotiateVersion(req); got != want {
			t.Errorf("negotiateVersion(%q) = %q, want %q", req, got, want)
		}
	}
}

func TestSanitizeBodyStripsControlBytes(t *testing.T) {
	in := []byte("he\u200bllo\x1b[31mworld\ufeff!")
	got := string(sanitizeBody(in))
	if got != "helloworld!" {
		t.Fatalf("sanitizeBody = %q, want %q", got, "helloworld!")
	}
	// A legitimate body with no control bytes is unchanged.
	clean := []byte(`{"status":200,"raw":"HTTP/1.1 200 OK"}`)
	if string(sanitizeBody(clean)) != string(clean) {
		t.Fatalf("sanitizeBody altered clean body")
	}
}

// TestScopeCacheAndInvalidation verifies the replay scope gate reuses a cached
// scope within the TTL (one fetch for two quick probes) and re-fetches after a
// successful artex_add_task_scope invalidates the entry.
func TestScopeCacheAndInvalidation(t *testing.T) {
	var scopeFetches int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/5/scope":
			scopeFetches++
			_, _ = w.Write([]byte(`{"scope":[{"id":1,"task_id":5,"kind":"root_domain","domain":"example.com","approved_by_operator":true}],"egress":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks/5/scope":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/traffic/replay":
			_, _ = w.Write([]byte(`{"status":200,"raw":"HTTP/1.1 200 OK","recorded":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()
	c, _ := newAPIClient(ts.URL, "t")
	srv := newMCPServer(c)

	probe := json.RawMessage(`{"task_id":"5","method":"GET","url":"https://example.com/"}`)
	// Two probes within TTL → exactly one scope fetch.
	if _, err := srv.callTool(context.Background(), "artex_replay_request", probe); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.callTool(context.Background(), "artex_replay_request", probe); err != nil {
		t.Fatal(err)
	}
	if scopeFetches != 1 {
		t.Fatalf("expected 1 scope fetch across two cached probes, got %d", scopeFetches)
	}
	// A successful scope add invalidates the cache → next probe re-fetches.
	if _, err := srv.callTool(context.Background(), "artex_add_task_scope", json.RawMessage(`{"task_id":"5","kind":"root_domain","value":"example.org"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.callTool(context.Background(), "artex_replay_request", probe); err != nil {
		t.Fatal(err)
	}
	if scopeFetches != 2 {
		t.Fatalf("expected a re-fetch after add_task_scope invalidation, got %d total fetches", scopeFetches)
	}
}

// TestReplayRejectsHeaderSmuggling verifies CRLF / control bytes in replay
// headers are refused before any network call.
func TestReplayRejectsHeaderSmuggling(t *testing.T) {
	var hit bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	c, _ := newAPIClient(ts.URL, "t")
	srv := newMCPServer(c)
	for _, bad := range []string{
		`{"task_id":"5","method":"GET","url":"https://example.com/","headers":[{"name":"X-Evil\r\nAuthorization","value":"x"}]}`,
		`{"task_id":"5","method":"GET","url":"https://example.com/","headers":[{"name":"X","value":"a\r\nHost: evil"}]}`,
		`{"task_id":"5","method":"GET","url":"https://example.com/","headers":[{"name":"Bad Name","value":"x"}]}`,
	} {
		hit = false
		if _, err := srv.callTool(context.Background(), "artex_replay_request", json.RawMessage(bad)); err == nil {
			t.Errorf("expected header-smuggling refusal for %s", bad)
		}
		if hit {
			t.Errorf("smuggling attempt reached the network: %s", bad)
		}
	}
}

// TestHostInScope exercises the client-side scope gate directly: the single
// invariant that keeps artex_replay_request from leaving the task's authorized
// perimeter regardless of what URL a model hands it.
func TestHostInScope(t *testing.T) {
	entries := []scopeEntry{
		{Kind: "root_domain", Domain: "example.com", ApprovedByOperator: true},
		{Kind: "subdomain", Domain: "api.acme.test", ApprovedByOperator: true},
		{Kind: "ip", Value: "10.1.2.3", ApprovedByOperator: true},
		{Kind: "cidr", Net: "192.168.42.0/24", ApprovedByOperator: true},
		// Unapproved rows are present in the DB but must NOT grant scope.
		{Kind: "root_domain", Domain: "evil.com", ApprovedByOperator: false},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},             // exact root match
		{"www.example.com", true},         // sub of root
		{"deep.nested.example.com", true}, // deeper sub of root
		{"EXAMPLE.COM", true},             // case-insensitive
		{"example.com.", true},            // trailing dot tolerated
		{"notexample.com", false},         // no false-suffix match
		{"fakeexample.com", false},        //
		{"example.com.evil.com", false},   // under evil.com (unapproved), not under example.com
		{"api.acme.test", true},           // subdomain exact
		{"v2.api.acme.test", true},        // deeper under subdomain
		{"acme.test", false},              // parent of subdomain row is NOT granted
		{"other.acme.test", false},        // sibling of subdomain row is NOT granted
		{"10.1.2.3", true},                // ip exact
		{"10.1.2.4", false},               // ip mismatch
		{"192.168.42.17", true},           // in cidr
		{"192.168.43.17", false},          // outside cidr
		{"evil.com", false},               // unapproved row ignored
		{"api.evil.com", false},           //
	}
	for _, c := range cases {
		got, _ := hostInScope(c.host, entries)
		if got != c.want {
			t.Errorf("hostInScope(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// TestReplayRefusesOutOfScopeAndRequiresScopeFetch runs the full tool against a
// mock ARTEX that returns a scope with example.com but NOT evil.com, and
// verifies the replay endpoint is NEVER called for an out-of-scope host.
func TestReplayRefusesOutOfScopeAndRequiresScopeFetch(t *testing.T) {
	var replayCalled bool
	var scopeFetched bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/12/scope":
			scopeFetched = true
			_, _ = w.Write([]byte(`{"scope":[
				{"id":1,"task_id":12,"kind":"root_domain","domain":"example.com","approved_by_operator":true},
				{"id":2,"task_id":12,"kind":"ip","value":"10.0.0.5","approved_by_operator":true}
			],"egress":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/traffic/replay":
			replayCalled = true
			_, _ = w.Write([]byte(`{"status":200,"raw":"HTTP/1.1 200 OK\n\nhello","recorded":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	c, err := newAPIClient(ts.URL, "token")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(c)

	// Out-of-scope host: replay must be refused before any /api/traffic/replay call.
	out, err := srv.callTool(context.Background(), "artex_replay_request", json.RawMessage(`{"task_id":"12","method":"GET","url":"https://evil.com/steal"}`))
	if err == nil {
		t.Fatalf("expected refusal, got %s", out)
	}
	if !strings.Contains(err.Error(), "not covered by any operator-approved scope row") {
		t.Fatalf("wrong refusal reason: %v", err)
	}
	if !scopeFetched {
		t.Fatal("scope must be fetched before the gate decides")
	}
	if replayCalled {
		t.Fatal("replay endpoint must NOT be hit for out-of-scope host")
	}
	// userinfo URL is rejected outright, with no network call.
	scopeFetched, replayCalled = false, false
	if _, err := srv.callTool(context.Background(), "artex_replay_request", json.RawMessage(`{"task_id":"12","method":"GET","url":"https://a:b@example.com/"}`)); err == nil || !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("expected userinfo refusal, got %v", err)
	}
	if scopeFetched || replayCalled {
		t.Fatal("malformed URL must not reach the network")
	}
	// In-scope host: replay is delegated to the server. Clear the 2s scope
	// cache first so this exercises a real fetch rather than the entry the
	// out-of-scope call above populated for the same task.
	srv.invalidateScope("12")
	scopeFetched, replayCalled = false, false
	out, err = srv.callTool(context.Background(), "artex_replay_request", json.RawMessage(`{"task_id":"12","method":"GET","url":"https://www.example.com/robots.txt"}`))
	if err != nil {
		t.Fatalf("unexpected refusal for in-scope host: %v", err)
	}
	if !scopeFetched || !replayCalled {
		t.Fatalf("in-scope replay must fetch scope then call replay (scope=%v replay=%v)", scopeFetched, replayCalled)
	}
	if !strings.Contains(out, `"status":200`) {
		t.Fatalf("expected replay result body, got %s", out)
	}
}

// TestSteerAndScopeWrites verifies the steer/scope write tools shape their
// request bodies correctly and reject bad inputs before any network call.
func TestSteerAndScopeWrites(t *testing.T) {
	var lastPath, lastBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.Method + " " + r.URL.RequestURI()
		b, _ := io.ReadAll(r.Body)
		lastBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	c, _ := newAPIClient(ts.URL, "t")
	srv := newMCPServer(c)

	// Rejects a bad action without any HTTP call.
	lastPath = ""
	if _, err := srv.callTool(context.Background(), "artex_task_control", json.RawMessage(`{"task_id":"7","action":"destroy"}`)); err == nil {
		t.Fatal("bad action must be rejected")
	}
	if lastPath != "" {
		t.Fatalf("bad action must not reach the server, got %s", lastPath)
	}
	// Good action reaches the server.
	if _, err := srv.callTool(context.Background(), "artex_task_control", json.RawMessage(`{"task_id":"7","action":"pause"}`)); err != nil {
		t.Fatal(err)
	}
	if lastPath != "POST /api/tasks/7/control" || !strings.Contains(lastBody, `"action":"pause"`) {
		t.Fatalf("control shaping wrong: path=%s body=%s", lastPath, lastBody)
	}
	// add_task_scope rejects unknown kinds.
	lastPath = ""
	if _, err := srv.callTool(context.Background(), "artex_add_task_scope", json.RawMessage(`{"task_id":"7","kind":"everything","value":"*"}`)); err == nil {
		t.Fatal("unknown scope kind must be rejected")
	}
	if lastPath != "" {
		t.Fatal("bad scope kind must not reach server")
	}
	// add_task_scope accepts a valid kind+value.
	if _, err := srv.callTool(context.Background(), "artex_add_task_scope", json.RawMessage(`{"task_id":"7","kind":"root_domain","value":"example.com","reason":"authorized"}`)); err != nil {
		t.Fatal(err)
	}
	if lastPath != "POST /api/tasks/7/scope" || !strings.Contains(lastBody, `"kind":"root_domain"`) || !strings.Contains(lastBody, `"value":"example.com"`) {
		t.Fatalf("scope shaping wrong: path=%s body=%s", lastPath, lastBody)
	}
	// empty worker message is rejected.
	if _, err := srv.callTool(context.Background(), "artex_send_worker_message", json.RawMessage(`{"task_id":"7","intent_id":"3","message":"   "}`)); err == nil {
		t.Fatal("empty message must be rejected")
	}
	// patch_finding with no fields is rejected.
	if _, err := srv.callTool(context.Background(), "artex_patch_finding", json.RawMessage(`{"finding_id":"9"}`)); err == nil {
		t.Fatal("empty patch must be rejected")
	}
}
