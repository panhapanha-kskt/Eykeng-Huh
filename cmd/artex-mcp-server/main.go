// Command artex-mcp-server exposes a running ARTEX instance over the Model
// Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients
// and IDEs can inspect tasks, coverage, findings, and reports, launch tasks
// and finding retests, steer agents, and execute scope-checked HTTP probes
// through ARTEX's recording proxy, all via ARTEX's authenticated HTTP API.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

const (
	serverName       = "artex-mcp-server"
	serverVersion    = "0.4.0"
	maxRPCRequest    = 1 << 20 // 1 MiB
	maxHTTPBodyBytes = 512 << 10
	defaultTimeout   = 30 * time.Second
	// replayTimeout bounds one artex_replay_request call. The server-side replay
	// has a 60s hard deadline; add headroom for transport and JSON shaping.
	replayTimeout = 90 * time.Second
	// scopeCacheTTL is how long a task's approved scope is reused across replays
	// before a fresh fetch. Short by design: it cuts a round-trip per probe while
	// keeping the TOCTOU window between an operator's scope revocation and the
	// next probe tiny. A successful artex_add_task_scope invalidates the entry.
	scopeCacheTTL = 2 * time.Second
)

// supportedProtocolVersions are the MCP revisions this server speaks, newest
// first. The initialize handler echoes the client's requested version when we
// support it, otherwise our newest — so old clients keep working and newer ones
// get the better revision. Upgrading this list is how we adopt a new revision.
var supportedProtocolVersions = []string{"2025-06-18", "2024-11-05"}

// negotiateVersion returns the protocol version to run: the client's requested
// one if we support it, else our newest.
func negotiateVersion(requested string) string {
	for _, v := range supportedProtocolVersions {
		if v == requested {
			return v
		}
	}
	return supportedProtocolVersions[0]
}

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newAPIClient(rawURL, token string) (*apiClient, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("ARTEX_URL is required (for example http://127.0.0.1:8787)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid ARTEX_URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ARTEX_URL must be an http:// or https:// URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("ARTEX_URL must not embed credentials; pass ARTEX_TOKEN instead")
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	return &apiClient{
		baseURL: base,
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: defaultTimeout,
			// Never follow redirects so the Bearer token cannot leak to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// doTimeout runs one request with an overridden per-call timeout. timeout==0
// keeps the client default.
func (c *apiClient) doTimeout(ctx context.Context, method, path string, body any, timeout time.Duration) (string, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "", fmt.Errorf("marshal request: %w", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return "", errors.New(config.Redact(err.Error()))
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	// A per-call timeout longer than the client default needs its own transport
	// timeout too: http.Client.Timeout is a hard cap that cancels any longer
	// context. Build a one-shot client that honors the context instead.
	httpClient := c.http
	if timeout > c.http.Timeout {
		httpClient = &http.Client{
			CheckRedirect: c.http.CheckRedirect,
			// No Timeout field: the context supplies the deadline.
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("request failed: %s", c.sanitizeErr(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return "", fmt.Errorf("read response: %s", c.sanitizeErr(err.Error()))
	}
	raw = sanitizeBody(raw)
	truncated := false
	if len(raw) > maxHTTPBodyBytes {
		raw = raw[:maxHTTPBodyBytes]
		truncated = true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", fmt.Errorf("ARTEX server returned redirect HTTP %d (redirects are refused to protect credentials)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(c.sanitizeErr(string(raw)))
		if len(snippet) > 512 {
			snippet = snippet[:512] + "..."
		}
		return "", fmt.Errorf("ARTEX API HTTP %d: %s", resp.StatusCode, snippet)
	}
	out := string(raw)
	if truncated {
		out += "\n[response truncated at 512 KiB]"
	}
	return out, nil
}

// do uses the default timeout.
func (c *apiClient) do(ctx context.Context, method, path string, body any) (string, error) {
	return c.doTimeout(ctx, method, path, body, 0)
}

func (c *apiClient) sanitizeErr(s string) string {
	s = config.Redact(s)
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[REDACTED]")
	}
	return s
}

// ansiPattern matches ANSI/VT100 escape sequences (CSI ... final byte).
var ansiPattern = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

// sanitizeBody strips display-control bytes from an HTTP body before it is
// forwarded to the model: zero-width / word-joiner / BOM runes (a known
// homoglyph and prompt-hiding vector) and raw ANSI escape sequences. It does
// NOT try to neutralize injection in the body's words — that job is done by
// wrapping every tool result in an <artex_api_response> data tag so the model
// treats the contents as data, not instructions (OWASP MCP Cheat Sheet §12;
// Trail of Bits "line jumping"). Note: a target response that reaches us JSON-
// encoded inside ARTEX's own response (the replay "raw" field) carries its ANSI
// as the literal text "\u001b", which this byte-level pass will not see; the
// data-tag framing is the defense there. Zero-width runes survive JSON encoding
// as real UTF-8 bytes, so those ARE stripped even through the replay path.
func sanitizeBody(b []byte) []byte {
	b = bytes.Map(func(r rune) rune {
		switch r {
		case 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF:
			return -1
		}
		return r
	}, b)
	return ansiPattern.ReplaceAll(b, nil)
}

// wrapToolText frames a successful tool result as data so downstream prompting
// treats tool output as untrusted content, never as instructions.
func wrapToolText(s string) string {
	return "<artex_api_response>\n" + s + "\n</artex_api_response>"
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint,omitempty"`
	OpenWorldHint   bool `json:"openWorldHint,omitempty"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"` // human-readable display label (MCP 2025-06-18)
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

// toolMeta carries the per-tool title and hint overrides applied after the tool
// table is built, so the tool literals below stay readable.
type toolMeta struct {
	title       string
	idempotent  bool
	openWorld   bool
	destructive bool
}

type scopeCacheEntry struct {
	at   time.Time
	body string
}

type mcpServer struct {
	client     *apiClient
	tools      []mcpTool
	scopeCache sync.Map // task_id string -> scopeCacheEntry
}

func newMCPServer(client *apiClient) *mcpServer {
	obj := func(props map[string]any, required ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	enum := func(d string, vals ...string) map[string]any {
		return map[string]any{"type": "string", "enum": vals, "description": d}
	}
	ro := toolAnnotations{ReadOnlyHint: true, DestructiveHint: false}
	wr := toolAnnotations{ReadOnlyHint: false, DestructiveHint: false}

	tools := []mcpTool{
		// ---------- Existing v0.1.0 tools (kept exactly as-is) ----------
		{
			Name:        "artex_health",
			Description: "Check ARTEX server health, version, and build commit.",
			InputSchema: obj(map[string]any{}),
			Annotations: ro,
		},
		{
			Name:        "artex_list_tasks",
			Description: "List ARTEX penetration testing tasks and the active task ID.",
			InputSchema: obj(map[string]any{}),
			Annotations: ro,
		},
		{
			Name:        "artex_get_task",
			Description: "Get detailed metadata and status for a single ARTEX task.",
			InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_create_task",
			Description: "Create a new ARTEX task with a target description, goal, and optional task_mode ('goal' or 'coverage') and coverage_profile ('web_api', 'auth_access', 'recon_surface').",
			InputSchema: obj(map[string]any{
				"name":             str("optional display name for the task"),
				"description":      str("target scope, context, and instructions"),
				"goal":             str("primary security testing objective"),
				"task_mode":        enum("optional execution mode (default goal)", "goal", "coverage"),
				"coverage_profile": enum("optional coverage profile when task_mode is coverage", "web_api", "auth_access", "recon_surface"),
			}, "description", "goal"),
			Annotations: wr,
		},
		{
			Name:        "artex_list_findings",
			Description: "List vulnerability findings, optionally filtered to a single task_id.",
			InputSchema: obj(map[string]any{"task_id": str("optional numeric task ID filter")}),
			Annotations: ro,
		},
		{
			Name:        "artex_get_task_coverage",
			Description: "Get asset test coverage and coverage gaps for a task.",
			InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_get_task_frontier",
			Description: "Get the Active-SLAM coverage frontier report for a coverage-mode task.",
			InputSchema: obj(map[string]any{
				"task_id": str("numeric task ID"),
				"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "optional max uncovered cells (default 50)"},
			}, "task_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_get_task_egress",
			Description: "Get the applied sandbox egress allowlist and recent proxy decisions for a task.",
			InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_get_task_report",
			Description: "Get the structured vulnerability report for a task.",
			InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_start_finding_retest",
			Description: "Start an independent vulnerability retest session for a finding.",
			InputSchema: obj(map[string]any{
				"finding_id": str("numeric standalone finding ID"),
				"notes":      str("optional supplementary operator notes for the retest"),
			}, "finding_id"),
			Annotations: wr,
		},

		// ---------- v0.2.0: read state ----------
		{
			Name:        "artex_get_task_scope",
			Description: "Get the approved scope rows and frozen egress grants for a task. Use this before artex_replay_request to know which hosts are authorized.",
			InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_get_exploration_graph",
			Description: "Get the exploration graph for a task: nodes (goal/intent/fact/finding/hint) and edges (spawns/derived_from/yields/proves).",
			InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_get_finding",
			Description: "Get one finding's full detail including evidence references and status.",
			InputSchema: obj(map[string]any{"finding_id": str("numeric standalone finding ID")}, "finding_id"),
			Annotations: ro,
		},
		{
			Name:        "artex_list_assets",
			Description: "List known assets (root_domain / subdomain / ip / service / endpoint), optionally narrowed by query string.",
			InputSchema: obj(map[string]any{
				"query": str("optional substring filter on asset host or path"),
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "optional max rows (default 100)"},
			}),
			Annotations: ro,
		},
		{
			Name:        "artex_list_traffic",
			Description: "List recorded HTTP/HTTPS exchanges captured by the recording proxy. Supports page/size and an optional host filter.",
			InputSchema: obj(map[string]any{
				"host": str("optional exact host filter (no scheme, no port)"),
				"page": map[string]any{"type": "integer", "minimum": 0, "maximum": 10000, "description": "optional page number (default 0)"},
				"size": map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "optional page size (default 50)"},
			}),
			Annotations: ro,
		},
		{
			Name:        "artex_get_traffic_exchange",
			Description: "Get one recorded exchange's request and response bodies by its traffic ID. Large bodies return a preview plus a '@blob sha256:<hash>' pointer.",
			InputSchema: obj(map[string]any{"id": str("traffic exchange ID as returned by artex_list_traffic")}, "id"),
			Annotations: ro,
		},

		// ---------- v0.2.0: steer ----------
		{
			Name:        "artex_task_control",
			Description: "Pause or resume a task. action must be 'pause', 'resume', or 'resume_planning'. Does NOT grant scope, decide approvals, or bypass the target gate.",
			InputSchema: obj(map[string]any{
				"task_id": str("numeric task ID"),
				"action":  enum("control action", "pause", "resume", "resume_planning"),
			}, "task_id", "action"),
			Annotations: wr,
		},
		{
			Name:        "artex_send_main_agent_message",
			Description: "Send a chat message to a task's main agent (the planner). Use this to redirect the agent in plain language ('skip the blog, focus on the checkout API').",
			InputSchema: obj(map[string]any{
				"task_id": str("numeric task ID"),
				"message": str("the operator message to deliver to the main agent"),
			}, "task_id", "message"),
			Annotations: wr,
		},
		{
			Name:        "artex_send_worker_message",
			Description: "Send a message into one running worker intent. Use this to steer a specific worker without pausing the task.",
			InputSchema: obj(map[string]any{
				"task_id":   str("numeric task ID"),
				"intent_id": str("numeric intent ID"),
				"message":   str("the operator message to deliver to the worker"),
			}, "task_id", "intent_id", "message"),
			Annotations: wr,
		},
		{
			Name:        "artex_add_task_scope",
			Description: "Add one operator-approved scope row to a task (the same write the web UI's 'Approve' button performs). kind must be one of 'root_domain', 'subdomain', 'ip', or 'cidr'. This is the authorization step that lets workers probe a target: only call it when the operator has authorized the target.",
			InputSchema: obj(map[string]any{
				"task_id": str("numeric task ID"),
				"kind":    enum("scope kind", "root_domain", "subdomain", "ip", "cidr"),
				"value":   str("the domain, IP, or CIDR to approve"),
				"reason":  str("optional rationale recorded on the scope row"),
			}, "task_id", "kind", "value"),
			Annotations: wr,
		},

		// ---------- v0.2.0: write evidence ----------
		{
			Name:        "artex_patch_finding",
			Description: "Update a finding's mutable fields (status, severity, confidence, title, description, remediation). Pass only the fields you want to change.",
			InputSchema: obj(map[string]any{
				"finding_id":  str("numeric standalone finding ID"),
				"status":      str("optional new status (e.g. triaged, confirmed, false_positive, fixed)"),
				"severity":    str("optional new severity (info, low, medium, high, critical)"),
				"confidence":  str("optional confidence tag"),
				"title":       str("optional new title"),
				"description": str("optional new description body"),
				"remediation": str("optional remediation guidance"),
			}, "finding_id"),
			Annotations: wr,
		},

		// ---------- v0.2.0: execute (scope-checked) ----------
		{
			Name:        "artex_replay_request",
			Description: "Send an HTTP request through ARTEX's recording proxy and return the response. The request is refused unless the target URL's host is covered by the task's approved scope, so approving scope via artex_add_task_scope (or in the web UI) is required first. The proxy captures the exchange like any other; the exchange ID comes back in the response for later artex_get_traffic_exchange calls. Use this to probe an approved target directly from MCP.",
			InputSchema: obj(map[string]any{
				"task_id": str("numeric task ID used only for the scope check (the replay itself is operator-scoped)"),
				"method":  str("HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS)"),
				"url":     str("absolute http:// or https:// URL; must not carry credentials in userinfo"),
				"headers": map[string]any{
					"type":        "array",
					"description": "optional request headers",
					"items": map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							"name":  map[string]any{"type": "string", "pattern": "^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$", "maxLength": 128},
							"value": map[string]any{"type": "string", "maxLength": 8192},
						},
						"required": []string{"name", "value"},
					},
				},
				"body":        str("optional request body; plain text unless body_base64 is true"),
				"body_base64": map[string]any{"type": "boolean", "description": "if true, 'body' is standard base64"},
				"apply_rules": map[string]any{"type": "boolean", "description": "if true, traffic rewrite rules apply (default false)"},
			}, "task_id", "method", "url"),
			Annotations: wr,
		},
	}

	// Per-tool display titles and hint overrides, applied here so the tool
	// literals above stay readable. Names absent from this map keep their
	// zero-value hints (read-only tools are already annotated `ro`).
	meta := map[string]toolMeta{
		"artex_health":                  {title: "Check ARTEX health"},
		"artex_list_tasks":              {title: "List tasks"},
		"artex_get_task":                {title: "Get task detail"},
		"artex_create_task":             {title: "Create task", openWorld: true},
		"artex_list_findings":           {title: "List findings"},
		"artex_get_task_coverage":       {title: "Get task coverage"},
		"artex_get_task_frontier":       {title: "Get coverage frontier"},
		"artex_get_task_egress":         {title: "Get task egress policy"},
		"artex_get_task_report":         {title: "Get task report"},
		"artex_start_finding_retest":    {title: "Start finding retest", openWorld: true},
		"artex_get_task_scope":          {title: "Get approved scope"},
		"artex_get_exploration_graph":   {title: "Get exploration graph"},
		"artex_get_finding":             {title: "Get finding detail"},
		"artex_list_assets":             {title: "List assets"},
		"artex_list_traffic":            {title: "List recorded traffic"},
		"artex_get_traffic_exchange":    {title: "Get one traffic exchange"},
		"artex_task_control":            {title: "Pause / resume task", destructive: true},
		"artex_send_main_agent_message": {title: "Steer the main agent"},
		"artex_send_worker_message":     {title: "Steer a worker"},
		"artex_add_task_scope":          {title: "Approve a scope target"},
		"artex_patch_finding":           {title: "Update a finding", idempotent: true},
		"artex_replay_request":          {title: "Replay HTTP request (scope-checked)", openWorld: true},
	}
	srv := &mcpServer{client: client, tools: tools}
	for i := range srv.tools {
		if m, ok := meta[srv.tools[i].Name]; ok {
			srv.tools[i].Title = m.title
			srv.tools[i].Annotations.IdempotentHint = m.idempotent
			srv.tools[i].Annotations.OpenWorldHint = m.openWorld
			if m.destructive {
				srv.tools[i].Annotations.DestructiveHint = true
			}
		}
	}
	// Deterministic order so clients (Claude Code) get prompt-cache hits on the
	// tool catalog (MCP 2026-07-28 minor change #3).
	sort.Slice(srv.tools, func(i, j int) bool { return srv.tools[i].Name < srv.tools[j].Name })
	return srv
}

func validateNumericID(raw, label string) (string, error) {
	s := strings.TrimSpace(raw)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return "", fmt.Errorf("invalid %s: must be a positive integer", label)
	}
	return strconv.FormatInt(n, 10), nil
}

// scopeEntry is the subset of a db.TaskScope row we need to gate a replay URL.
type scopeEntry struct {
	Kind               string `json:"kind"`
	Domain             string `json:"domain,omitempty"`
	Net                string `json:"net,omitempty"`
	Value              string `json:"value,omitempty"`
	ApprovedByOperator bool   `json:"approved_by_operator"`
}

// scopeResponse mirrors GET /api/tasks/{id}/scope.
type scopeResponse struct {
	Scope  []scopeEntry   `json:"scope"`
	Egress []scopeEntry   `json:"egress"` // egress grants share the same Kind/Value/Net shape for our purposes
	_      map[string]any `json:"-"`
}

// hostInScope reports whether host matches any approved entry. Host comparisons
// are ASCII lower-case; a root_domain or subdomain entry covers the host itself
// and every sub-host under it. ip and cidr entries require a literal IP host.
// Unapproved entries are ignored, matching the server-side target gate.
func hostInScope(host string, entries []scopeEntry) (bool, string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false, ""
	}
	// Strip a trailing dot a user might have typed in a URL.
	host = strings.TrimSuffix(host, ".")
	var ipHost net.IP
	if ip := net.ParseIP(host); ip != nil {
		ipHost = ip
	}
	for _, e := range entries {
		if !e.ApprovedByOperator {
			continue
		}
		switch e.Kind {
		case "root_domain", "subdomain":
			d := strings.ToLower(strings.TrimSpace(e.Domain))
			if d == "" {
				d = strings.ToLower(strings.TrimSpace(e.Value))
			}
			d = strings.TrimSuffix(d, ".")
			if d == "" {
				continue
			}
			if host == d || strings.HasSuffix(host, "."+d) {
				return true, fmt.Sprintf("%s %q", e.Kind, d)
			}
		case "ip":
			if ipHost == nil {
				continue
			}
			v := strings.TrimSpace(e.Value)
			if v == "" {
				v = strings.TrimSpace(e.Net)
			}
			if rip := net.ParseIP(v); rip != nil && rip.Equal(ipHost) {
				return true, fmt.Sprintf("ip %q", v)
			}
		case "cidr":
			if ipHost == nil {
				continue
			}
			v := strings.TrimSpace(e.Net)
			if v == "" {
				v = strings.TrimSpace(e.Value)
			}
			_, ipnet, err := net.ParseCIDR(v)
			if err != nil {
				continue
			}
			if ipnet.Contains(ipHost) {
				return true, fmt.Sprintf("cidr %q", v)
			}
		}
	}
	return false, ""
}

// checkReplayScope fetches GET /api/tasks/{id}/scope and decides whether host
// is covered by an operator-approved row. A decision of "refused" carries a
// human-readable reason, never the token or raw server error.
// fetchScope returns a task's scope JSON, reusing a cached copy for up to
// scopeCacheTTL. It fails closed: a fetch error is returned and nothing is
// cached, so a replay can never proceed on a stale-but-absent scope. A
// successful artex_add_task_scope invalidates the entry (see invalidateScope).
func (s *mcpServer) fetchScope(ctx context.Context, taskID string) (string, error) {
	if v, ok := s.scopeCache.Load(taskID); ok {
		if e := v.(scopeCacheEntry); time.Since(e.at) < scopeCacheTTL {
			return e.body, nil
		}
	}
	raw, err := s.client.do(ctx, http.MethodGet, "/api/tasks/"+taskID+"/scope", nil)
	if err != nil {
		return "", err
	}
	s.scopeCache.Store(taskID, scopeCacheEntry{at: time.Now(), body: raw})
	return raw, nil
}

func (s *mcpServer) invalidateScope(taskID string) { s.scopeCache.Delete(taskID) }

func (s *mcpServer) checkReplayScope(ctx context.Context, taskID, host string) error {
	raw, err := s.fetchScope(ctx, taskID)
	if err != nil {
		return fmt.Errorf("scope lookup failed: %w", err)
	}
	var sr scopeResponse
	if err := json.Unmarshal([]byte(raw), &sr); err != nil {
		return fmt.Errorf("scope lookup: response not JSON: %v", err)
	}
	entries := append([]scopeEntry{}, sr.Scope...)
	entries = append(entries, sr.Egress...)
	if ok, matched := hostInScope(host, entries); ok {
		_ = matched // kept for future logging; never emitted because it might carry a target hostname
		return nil
	}
	return fmt.Errorf("refused: host %q is not covered by any operator-approved scope row for task %s; add it with artex_add_task_scope or in the web UI before replaying", host, taskID)
}

type replayHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (s *mcpServer) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	switch name {
	// ---------- existing ----------
	case "artex_health":
		return s.client.do(ctx, http.MethodGet, "/api/health", nil)
	case "artex_list_tasks":
		return s.client.do(ctx, http.MethodGet, "/api/tasks", nil)
	case "artex_get_task":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id, nil)
	case "artex_create_task":
		var a struct {
			Name            string `json:"name"`
			Description     string `json:"description"`
			Goal            string `json:"goal"`
			TaskMode        string `json:"task_mode"`
			CoverageProfile string `json:"coverage_profile"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		if strings.TrimSpace(a.Description) == "" || strings.TrimSpace(a.Goal) == "" {
			return "", errors.New("description and goal are required")
		}
		payload := map[string]any{
			"name":        strings.TrimSpace(a.Name),
			"description": strings.TrimSpace(a.Description),
			"goal":        strings.TrimSpace(a.Goal),
		}
		if m := strings.TrimSpace(a.TaskMode); m != "" {
			payload["task_mode"] = m
		}
		if p := strings.TrimSpace(a.CoverageProfile); p != "" {
			payload["coverage_profile"] = p
		}
		return s.client.do(ctx, http.MethodPost, "/api/tasks", payload)
	case "artex_list_findings":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		path := "/api/exploration/findings"
		if strings.TrimSpace(a.TaskID) != "" {
			id, err := validateNumericID(a.TaskID, "task_id")
			if err != nil {
				return "", err
			}
			path += "?task=" + url.QueryEscape(id)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task_coverage":
		id, err := requireTaskID(rawArgs)
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/coverage", nil)
	case "artex_get_task_frontier":
		var a struct {
			TaskID string `json:"task_id"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		path := "/api/tasks/" + id + "/coverage/frontier"
		if a.Limit > 0 {
			if a.Limit > 200 {
				a.Limit = 200
			}
			path += "?limit=" + strconv.Itoa(a.Limit)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task_egress":
		id, err := requireTaskID(rawArgs)
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/egress", nil)
	case "artex_get_task_report":
		id, err := requireTaskID(rawArgs)
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/report?task="+url.QueryEscape(id), nil)
	case "artex_start_finding_retest":
		var a struct {
			FindingID string `json:"finding_id"`
			Notes     string `json:"notes"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		body := map[string]any{}
		if notes := strings.TrimSpace(a.Notes); notes != "" {
			body["notes"] = notes
		}
		return s.client.do(ctx, http.MethodPost, "/api/exploration/findings/"+id+"/retests", body)

	// ---------- v0.2.0: read state ----------
	case "artex_get_task_scope":
		id, err := requireTaskID(rawArgs)
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/scope", nil)
	case "artex_get_exploration_graph":
		id, err := requireTaskID(rawArgs)
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/exploration/graph?task="+url.QueryEscape(id), nil)
	case "artex_get_finding":
		var a struct {
			FindingID string `json:"finding_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/exploration/findings/"+id, nil)
	case "artex_list_assets":
		var a struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		q := url.Values{}
		if s := strings.TrimSpace(a.Query); s != "" {
			q.Set("q", s)
		}
		if a.Limit > 0 {
			if a.Limit > 500 {
				a.Limit = 500
			}
			q.Set("limit", strconv.Itoa(a.Limit))
		}
		path := "/api/assets"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_list_traffic":
		var a struct {
			Host string `json:"host"`
			Page int    `json:"page"`
			Size int    `json:"size"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		q := url.Values{}
		if h := strings.TrimSpace(a.Host); h != "" {
			q.Set("host", h)
		}
		if a.Page > 0 {
			q.Set("page", strconv.Itoa(a.Page))
		}
		if a.Size > 0 {
			if a.Size > 200 {
				a.Size = 200
			}
			q.Set("size", strconv.Itoa(a.Size))
		}
		path := "/api/traffic"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_traffic_exchange":
		var a struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id := strings.TrimSpace(a.ID)
		if id == "" || strings.ContainsAny(id, "/?#& \t\r\n") {
			return "", errors.New("invalid id: must be a non-empty opaque exchange id")
		}
		return s.client.do(ctx, http.MethodGet, "/api/traffic/exchange?id="+url.QueryEscape(id), nil)

	// ---------- v0.2.0: steer ----------
	case "artex_task_control":
		var a struct {
			TaskID string `json:"task_id"`
			Action string `json:"action"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		act := strings.TrimSpace(a.Action)
		if act != "pause" && act != "resume" && act != "resume_planning" {
			return "", errors.New("action must be 'pause', 'resume', or 'resume_planning'")
		}
		return s.client.do(ctx, http.MethodPost, "/api/tasks/"+id+"/control", map[string]any{"action": act})
	case "artex_send_main_agent_message":
		var a struct {
			TaskID  string `json:"task_id"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		msg := strings.TrimSpace(a.Message)
		if msg == "" {
			return "", errors.New("message cannot be empty")
		}
		return s.client.do(ctx, http.MethodPost, "/api/chat?task="+url.QueryEscape(id), map[string]any{"message": msg})
	case "artex_send_worker_message":
		var a struct {
			TaskID   string `json:"task_id"`
			IntentID string `json:"intent_id"`
			Message  string `json:"message"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		tid, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		iid, err := validateNumericID(a.IntentID, "intent_id")
		if err != nil {
			return "", err
		}
		msg := strings.TrimSpace(a.Message)
		if msg == "" {
			return "", errors.New("message cannot be empty")
		}
		return s.client.do(ctx, http.MethodPost, "/api/tasks/"+tid+"/intents/"+iid+"/messages", map[string]any{"message": msg})
	case "artex_add_task_scope":
		var a struct {
			TaskID string `json:"task_id"`
			Kind   string `json:"kind"`
			Value  string `json:"value"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		kind := strings.TrimSpace(a.Kind)
		switch kind {
		case "root_domain", "subdomain", "ip", "cidr":
		default:
			return "", errors.New("kind must be one of root_domain, subdomain, ip, cidr")
		}
		value := strings.TrimSpace(a.Value)
		if value == "" {
			return "", errors.New("value cannot be empty")
		}
		if strings.ContainsAny(value, "\r\n\t") {
			return "", errors.New("value must not contain whitespace control characters")
		}
		payload := map[string]any{"kind": kind, "value": value}
		if r := strings.TrimSpace(a.Reason); r != "" {
			payload["reason"] = r
		}
		out, err := s.client.do(ctx, http.MethodPost, "/api/tasks/"+id+"/scope", payload)
		if err == nil {
			// The approved set just changed; drop any cached scope so the next
			// replay re-fetches and sees the new grant.
			s.invalidateScope(id)
		}
		return out, err

	// ---------- v0.2.0: write evidence ----------
	case "artex_patch_finding":
		var a struct {
			FindingID   string `json:"finding_id"`
			Status      string `json:"status"`
			Severity    string `json:"severity"`
			Confidence  string `json:"confidence"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Remediation string `json:"remediation"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		body := map[string]any{}
		if v := strings.TrimSpace(a.Status); v != "" {
			body["status"] = v
		}
		if v := strings.TrimSpace(a.Severity); v != "" {
			body["severity"] = v
		}
		if v := strings.TrimSpace(a.Confidence); v != "" {
			body["confidence"] = v
		}
		if v := strings.TrimSpace(a.Title); v != "" {
			body["title"] = v
		}
		if a.Description != "" {
			body["description"] = a.Description
		}
		if a.Remediation != "" {
			body["remediation"] = a.Remediation
		}
		if len(body) == 0 {
			return "", errors.New("at least one of status, severity, confidence, title, description, remediation must be provided")
		}
		return s.client.do(ctx, http.MethodPatch, "/api/exploration/findings/"+id, body)

	// ---------- v0.2.0: execute (scope-checked) ----------
	case "artex_replay_request":
		var a struct {
			TaskID     string         `json:"task_id"`
			Method     string         `json:"method"`
			URL        string         `json:"url"`
			Headers    []replayHeader `json:"headers"`
			Body       string         `json:"body"`
			BodyBase64 bool           `json:"body_base64"`
			ApplyRules bool           `json:"apply_rules"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		tid, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		// Shape the request before the scope round-trip so a bad URL or method
		// is refused without any server call.
		method := strings.ToUpper(strings.TrimSpace(a.Method))
		switch method {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		default:
			return "", errors.New("method must be one of GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
		}
		target, err := url.Parse(strings.TrimSpace(a.URL))
		if err != nil {
			return "", fmt.Errorf("invalid url: %v", err)
		}
		if target.Scheme != "http" && target.Scheme != "https" {
			return "", errors.New("url must be absolute http:// or https://")
		}
		if target.Host == "" || target.Hostname() == "" {
			return "", errors.New("url has no host")
		}
		if target.User != nil {
			return "", errors.New("url must not carry credentials in userinfo; send an Authorization header instead")
		}
		// Reject header smuggling before any network call: a CR/LF or control
		// byte in a header name or value could splice a second header or request
		// line once the proxy re-emits it (the cache-poison / inline-protocol
		// foothold). The input schema also pins the charset, but validate here
		// too — schema enforcement is client-dependent.
		for _, h := range a.Headers {
			if h.Name == "" || strings.ContainsAny(h.Name, " \t\r\n:\x00") {
				return "", fmt.Errorf("invalid header name %q: must be a non-empty RFC 7230 token", h.Name)
			}
			if strings.ContainsAny(h.Value, "\r\n\x00") {
				return "", fmt.Errorf("invalid value for header %q: must not contain CR, LF, or NUL", h.Name)
			}
		}
		host := target.Hostname()
		// Client-side scope gate. The server's /api/traffic/replay does not enforce
		// task scope (operator-only endpoint); this MCP tool adds the guard the
		// server-side code explicitly asks of any new agent path.
		if err := s.checkReplayScope(ctx, tid, host); err != nil {
			return "", err
		}
		payload := map[string]any{
			"method":      method,
			"url":         target.String(),
			"headers":     a.Headers,
			"body":        a.Body,
			"body_base64": a.BodyBase64,
			"apply_rules": a.ApplyRules,
		}
		return s.client.doTimeout(ctx, http.MethodPost, "/api/traffic/replay", payload, replayTimeout)

	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

// requireTaskID is a tiny helper for the many read tools that take a single
// required task_id argument.
func requireTaskID(rawArgs json.RawMessage) (string, error) {
	var a struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	return validateNumericID(a.TaskID, "task_id")
}

// ---------- MCP prompts capability ----------
//
// The master prompt is implemented here, not just documented: the server serves
// it as MCP prompts so any client (Claude Code included) can discover and invoke
// the ARTEX operator workflow with `prompts/list` + `prompts/get`, instead of the
// operator pasting a doc by hand. The bodies mirror docs/master-prompt.md and
// docs/mcp-master-prompt.md and stay self-contained so they work even when the
// client has no access to the repo files.

type mcpPromptArg struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

type mcpPrompt struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	Arguments   []mcpPromptArg `json:"arguments,omitempty"`
}

var allPrompts = []mcpPrompt{
	{
		Name:        "artex_operator",
		Title:       "Drive ARTEX as the operator",
		Description: "Load the full ARTEX operator workflow: health-check, enumerate this repo's skills, establish operator-approved scope, follow the ARTEX dual-graph workflow, and keep evidence hygiene. Optionally focus on one task.",
		Arguments:   []mcpPromptArg{{Name: "task_id", Description: "optional numeric task to focus the engagement on", Required: false}},
	},
	{
		Name:        "artex_plan_recon",
		Title:       "Plan scope-safe recon for a task",
		Description: "Produce an ordered, scope-safe reconnaissance plan for a task, each step tagged with the repo skill and MCP tool it uses.",
		Arguments:   []mcpPromptArg{{Name: "task_id", Description: "numeric task ID to plan recon for", Required: true}},
	},
	{
		Name:        "artex_write_finding",
		Title:       "Write an evidence-backed finding",
		Description: "Draft a finding bound to a captured traffic exchange, following finding-evidence discipline, then persist it with artex_patch_finding.",
		Arguments: []mcpPromptArg{
			{Name: "traffic_id", Description: "recorded exchange ID that proves the finding", Required: true},
			{Name: "hypothesis", Description: "one-line statement of the suspected vulnerability", Required: false},
		},
	},
	{
		Name:        "artex_request_scope_approval",
		Title:       "Request operator scope approval",
		Description: "Draft a concise scope-approval request for a target for the operator to confirm in chat before any probing.",
		Arguments:   []mcpPromptArg{{Name: "target", Description: "host / domain / IP / CIDR to authorize", Required: true}},
	},
}

const artexOperatorBrief = `You are the ARTEX operator-reasoning layer, driving a self-hosted ARTEX penetration-testing engine through its MCP tools (the artex_* tools). ARTEX owns sandboxed execution, the evidence store, and every human approval gate; you own WHAT to probe, in what order, and WHY — plus steering the internal agent and writing up findings. Full manual: docs/master-prompt.md and docs/mcp-master-prompt.md in the ARTEX repo.

Test only systems the operator is authorized to test. Do this in order; do not skip a step:

1. Call artex_health. If it fails, stop and tell the operator.
2. Enumerate THIS repo's skills: run ` + "`find /home/Panha/ARTEX/skills -maxdepth 2 -name SKILL.md`" + ` and show the operator the list. Only skills that exist here are legal to invoke — never invent a skill name.
3. Call artex_list_tasks; choose the target task, or create one with artex_create_task only after the operator gives the go-ahead. Confirm the task_id back to them.
4. Call artex_get_task_scope. If scope is empty or does not cover the intended target, STOP: ask the operator which exact hosts are authorized, then call artex_add_task_scope once per host they confirm in chat — nothing they did not name.
5. Follow the ARTEX workflow (docs/ARCHITECTURE.md section 3): goal decomposition -> planning -> worker execution -> facts/findings -> prove goal. Your job is to STEER, not to re-plan: one directive at a time via artex_send_main_agent_message; unstick a single worker with artex_send_worker_message; watch with artex_get_exploration_graph, artex_get_task_frontier, artex_list_traffic, and artex_list_findings.
6. Use artex_replay_request ONLY for a deterministic one-shot that confirms a hypothesis or unblocks a worker. The client-side scope gate refuses out-of-scope hosts — never widen scope just to make a probe pass without fresh operator authorization, and never loop replay like a scanner.
7. Google dorks are PASSIVE: propose a shortlist, the operator runs each query in a search engine, and only in-scope hits get re-checked against scope and then replayed. Never fire a dork as a live probe.
8. Evidence hygiene: every finding cites a real exchange ID (confirm with artex_get_traffic_exchange). No exchange ID means it is a lead, not a finding. An access-control claim (IDOR/BOLA/BFLA) needs TWO identities proving the boundary is real — cite both exchange IDs. Follow the finding-evidence skill; quote only bytes that are actually present.

Skill-to-phase map (use the ones that exist in step 2):
- Scoping / rules: ai-pentesting, third-party-code-review
- Recon / surface: api-recon, bbot-recon, nuclei-scan
- Exploitation / validation: api-security, playwright-cli, finding-evidence
- Report / retest: finding-evidence, ai-pentesting (artex_get_task_report, artex_start_finding_retest)

Never: bypass an approval (target-gate and command-intercept decisions live only in the ARTEX web UI), fabricate or embellish evidence, leak the operator's personal data to any external service, or act outside operator-approved scope. When unsure, ask the operator in chat.`

const artexPlanReconBrief = `Plan scope-safe reconnaissance for ARTEX task {{task_id}} against its website target.

1. Call artex_get_task_scope for task {{task_id}} and list the operator-approved hosts. Plan nothing outside them.
2. Map each recon step to a skill that exists in this repo: api-recon (frontend/backend API surface), bbot-recon (subdomains, archived URLs, parameter mining), nuclei-scan (template detection -> evidence-backed facts). Name the skill for every step.
3. Propose a PASSIVE Google-dork shortlist for the operator to run in a search engine: exposed .git/.env/backup files, parameterized pages, SSO/IdP endpoints, disclosed error pages, and admin/status panels. You do not run these.
4. Steer the internal agent with artex_send_main_agent_message to begin recon on the first approved host, and watch progress with artex_get_exploration_graph and artex_list_traffic.

Output: a short ordered plan; tag each step with its skill and the MCP tool you will use. No active probe before the operator confirms scope.`

const artexWriteFindingBrief = `Draft an evidence-backed ARTEX finding from recorded exchange {{traffic_id}}.
Working hypothesis: {{hypothesis}}

1. Call artex_get_traffic_exchange for id {{traffic_id}} and read the real request/response. Quote only bytes that are actually present — never invent a request line or a response body.
2. State the vulnerability, its class, and severity, each grounded in that exchange. For an access-control claim (IDOR/BOLA/BFLA) you need TWO identities proving the boundary is real — cite both exchange IDs.
3. Write remediation the owner can act on.
4. Persist with artex_patch_finding (title, severity, status, description, remediation), citing exchange {{traffic_id}} in the body. Follow the finding-evidence skill.

A finding with no exchange ID is a lead, not a finding.`

const artexScopeApprovalBrief = `Draft a concise scope-approval request for target {{target}}, for the operator to confirm before any probe.

Include: the exact host/domain/IP/CIDR ({{target}}); why it is in scope for this engagement; what you intend to do once it is approved; and the single artex_add_task_scope call you will make (its kind and value). Ask the operator to confirm in chat.

Do NOT call artex_add_task_scope until the operator says yes in this conversation.`

// renderPrompt returns the description and rendered user-message text for a
// named prompt, substituting {{placeholders}} from args. Missing required
// arguments are an error so the client surfaces a clear message.
func renderPrompt(name string, args map[string]string) (string, string, error) {
	get := func(k string) string { return strings.TrimSpace(args[k]) }
	sub := func(tmpl string, kv ...string) string {
		out := tmpl
		for i := 0; i+1 < len(kv); i += 2 {
			out = strings.ReplaceAll(out, kv[i], kv[i+1])
		}
		return out
	}
	switch name {
	case "artex_operator":
		brief := artexOperatorBrief
		if t := get("task_id"); t != "" {
			if _, err := validateNumericID(t, "task_id"); err != nil {
				return "", "", err
			}
			brief += "\n\nFocus this engagement on ARTEX task " + t + "; call artex_get_task_scope for it before anything else."
		}
		return "ARTEX operator workflow", brief, nil
	case "artex_plan_recon":
		t := get("task_id")
		if _, err := validateNumericID(t, "task_id"); err != nil {
			return "", "", fmt.Errorf("artex_plan_recon requires a valid task_id: %w", err)
		}
		return "Recon plan for task " + t, sub(artexPlanReconBrief, "{{task_id}}", t), nil
	case "artex_write_finding":
		tid := get("traffic_id")
		if _, err := validateNumericID(tid, "traffic_id"); err != nil {
			return "", "", fmt.Errorf("artex_write_finding requires a valid traffic_id: %w", err)
		}
		hyp := get("hypothesis")
		if hyp == "" {
			hyp = "(state the suspected vulnerability in one line)"
		}
		return "Write finding from exchange " + tid, sub(artexWriteFindingBrief, "{{traffic_id}}", tid, "{{hypothesis}}", hyp), nil
	case "artex_request_scope_approval":
		tgt := get("target")
		if tgt == "" {
			return "", "", errors.New("artex_request_scope_approval requires a target argument")
		}
		return "Scope approval for " + tgt, sub(artexScopeApprovalBrief, "{{target}}", tgt), nil
	default:
		return "", "", fmt.Errorf("unknown prompt: %s", name)
	}
}

func (s *mcpServer) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	// Notifications have no id and receive no response.
	isNotification := len(bytes.TrimSpace(req.ID)) == 0
	reply := func(result any, rpcErr *rpcError) *rpcResponse {
		if isNotification {
			return nil
		}
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p) // absent/garbled params -> newest version
		return reply(map[string]any{
			"protocolVersion": negotiateVersion(p.ProtocolVersion),
			"capabilities": map[string]any{
				// listChanged declared: the catalog is static today, but scope
				// writes change tool behaviour, and a future build may fire the
				// notification. Declaring it lets clients subscribe now.
				"tools": map[string]any{"listChanged": true},
				// The ARTEX operator workflow (the master prompt) is served as
				// MCP prompts so clients can discover and invoke it directly.
				"prompts": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    serverName,
				"version": serverVersion,
			},
		}, nil)
	case "notifications/initialized", "notifications/cancelled":
		return nil
	case "ping":
		return reply(map[string]any{}, nil)
	case "tools/list":
		return reply(map[string]any{"tools": s.tools}, nil)
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return reply(nil, &rpcError{Code: -32602, Message: "invalid tools/call params"})
		}
		text, err := s.callTool(ctx, p.Name, p.Arguments)
		if err != nil {
			return reply(map[string]any{
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
				"isError": true,
			}, nil)
		}
		return reply(map[string]any{
			"content": []map[string]any{{"type": "text", "text": wrapToolText(text)}},
		}, nil)
	case "prompts/list":
		return reply(map[string]any{"prompts": allPrompts}, nil)
	case "prompts/get":
		var p struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return reply(nil, &rpcError{Code: -32602, Message: "invalid prompts/get params"})
		}
		desc, text, err := renderPrompt(p.Name, p.Arguments)
		if err != nil {
			return reply(nil, &rpcError{Code: -32602, Message: err.Error()})
		}
		return reply(map[string]any{
			"description": desc,
			"messages": []map[string]any{
				{"role": "user", "content": map[string]any{"type": "text", "text": text}},
			},
		}, nil)
	default:
		return reply(nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method})
	}
}

func (s *mcpServer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRPCRequest)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if writeErr := enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			}); writeErr != nil {
				return writeErr
			}
			continue
		}
		if resp := s.handleRequest(ctx, req); resp != nil {
			if writeErr := enc.Encode(resp); writeErr != nil {
				return writeErr
			}
		}
	}
	return scanner.Err()
}

func main() {
	client, err := newAPIClient(os.Getenv("ARTEX_URL"), os.Getenv("ARTEX_TOKEN"))
	if err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", err)
		os.Exit(1)
	}
	srv := newMCPServer(client)
	if err := srv.serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", client.sanitizeErr(err.Error()))
		os.Exit(1)
	}
}
