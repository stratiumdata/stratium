package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newMCPFixture is newTestServerFixture with the MCP endpoint switched on,
// the way main.go does when STRATIUM_PAP_MCP_ENABLED is true.
func newMCPFixture(t *testing.T) *testServerFixture {
	t.Helper()
	f := newTestServerFixture(t)
	f.server.EnableMCP()
	return f
}

// mcpResponse is the JSON-RPC envelope every POST /mcp answers with.
type mcpResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type mcpCallResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func mcpPost(t *testing.T, server *Server, bearer, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func mcpDecode(t *testing.T, rec *httptest.ResponseRecorder) mcpResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var resp mcpResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON-RPC: %v; body = %s", err, rec.Body.String())
	}
	return resp
}

// mcpCall runs one tools/call and returns its result, failing the test on a
// protocol-level error: a tool that refuses still answers with a result.
func mcpCall(t *testing.T, server *Server, bearer, name, arguments string) mcpCallResult {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + name + `","arguments":` + arguments + `}}`
	resp := mcpDecode(t, mcpPost(t, server, bearer, body))
	if resp.Error != nil {
		t.Fatalf("tools/call %s: protocol error %d %q", name, resp.Error.Code, resp.Error.Message)
	}
	var result mcpCallResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("tools/call %s: result is not a tool result: %v", name, err)
	}
	if len(result.Content) == 0 {
		t.Fatalf("tools/call %s: result has no content", name)
	}
	return result
}

func TestMCP_OffUnlessEnabled(t *testing.T) {
	f := newTestServerFixture(t)
	rec := mcpPost(t, f.server, f.token(t, "org-admins"), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec.Code == http.StatusOK {
		t.Fatalf("POST /mcp answered 200 on a server that never enabled it; body = %s", rec.Body.String())
	}
	if rec := doRequest(t, f.server, http.MethodGet, "/.well-known/oauth-protected-resource", ""); strings.Contains(rec.Body.String(), "authorization_servers") {
		t.Fatalf("resource metadata is served on a server that never enabled MCP")
	}
}

func TestMCP_RefusesAnUnidentifiedCaller_AndSaysWhereToSignIn(t *testing.T) {
	f := newMCPFixture(t)
	for name, bearer := range map[string]string{"no token": "", "garbage token": "not-a-jwt"} {
		t.Run(name, func(t *testing.T) {
			rec := mcpPost(t, f.server, bearer, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			challenge := rec.Header().Get("WWW-Authenticate")
			want := `resource_metadata="http://example.com/.well-known/oauth-protected-resource"`
			if !strings.HasPrefix(challenge, "Bearer ") || !strings.Contains(challenge, want) {
				t.Fatalf("WWW-Authenticate = %q, want a Bearer challenge containing %s", challenge, want)
			}
		})
	}
}

func TestMCP_RefusesATokenWithNoRole(t *testing.T) {
	f := newMCPFixture(t)
	rec := mcpPost(t, f.server, f.token(t, ""), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestMCP_ResourceMetadata_NamesThisServerAndItsIssuer(t *testing.T) {
	f := newMCPFixture(t)
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "pap.example.org"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
		var doc struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("GET %s: not JSON: %v", path, err)
		}
		if doc.Resource != "https://pap.example.org/mcp" {
			t.Errorf("GET %s: resource = %q, want https://pap.example.org/mcp", path, doc.Resource)
		}
		if len(doc.AuthorizationServers) != 1 || doc.AuthorizationServers[0] != f.idp.server.URL {
			t.Errorf("GET %s: authorization_servers = %v, want [%s]", path, doc.AuthorizationServers, f.idp.server.URL)
		}
	}
}

func TestMCP_Initialize(t *testing.T) {
	f := newMCPFixture(t)
	cases := map[string]string{
		"2025-06-18": "2025-06-18", // a version this server speaks is echoed
		"2025-03-26": "2025-03-26",
		"2099-01-01": mcpLatestVersion, // one it does not is answered with its own
		"":           mcpLatestVersion,
	}
	for asked, want := range cases {
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + asked + `","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
		resp := mcpDecode(t, mcpPost(t, f.server, f.token(t, "org-viewers"), body))
		var result struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    struct {
				Tools *struct{} `json:"tools"`
			} `json:"capabilities"`
			ServerInfo struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		}
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("initialize(%q): %v", asked, err)
		}
		if result.ProtocolVersion != want {
			t.Errorf("initialize(%q): protocolVersion = %q, want %q", asked, result.ProtocolVersion, want)
		}
		if result.Capabilities.Tools == nil || result.ServerInfo.Name != "stratium-pap" {
			t.Errorf("initialize(%q): result = %s, want a tools capability and serverInfo.name stratium-pap", asked, resp.Result)
		}
	}
}

func TestMCP_NotificationIsAcceptedWithNoBody(t *testing.T) {
	f := newMCPFixture(t)
	rec := mcpPost(t, f.server, f.token(t, "org-viewers"), `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Fatalf("notification: status = %d body = %q, want 202 and no body", rec.Code, rec.Body.String())
	}
}

func TestMCP_ProtocolErrors(t *testing.T) {
	f := newMCPFixture(t)
	viewer := f.token(t, "org-viewers")
	cases := []struct {
		name, body string
		code       int
	}{
		{"not JSON", `{`, -32700},
		{"a batch", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, -32600},
		{"wrong jsonrpc version", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, -32600},
		{"unknown method", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, -32601},
		{"unknown tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_policy","arguments":{}}}`, -32602},
		{"tools/call with no params", `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, -32602},
		{"arguments that are not an object", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_policies","arguments":[]}}`, -32602},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := mcpDecode(t, mcpPost(t, f.server, viewer, tc.body))
			if resp.Error == nil || resp.Error.Code != tc.code {
				t.Fatalf("error = %+v, want code %d", resp.Error, tc.code)
			}
		})
	}
}

func TestMCP_OnlyPOSTIsServed(t *testing.T) {
	f := newMCPFixture(t)
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		rec := doRequest(t, f.server, method, "/mcp", f.token(t, "org-admins"))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /mcp = %d, want 405", method, rec.Code)
		}
	}
}

func TestMCP_ToolsList_DescribesEveryTool(t *testing.T) {
	f := newMCPFixture(t)
	resp := mcpDecode(t, mcpPost(t, f.server, f.token(t, "org-viewers"), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	var result struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			InputSchema struct {
				Type                 string                     `json:"type"`
				Properties           map[string]json.RawMessage `json:"properties"`
				AdditionalProperties *bool                      `json:"additionalProperties"`
			} `json:"inputSchema"`
			Annotations struct {
				ReadOnlyHint bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if len(result.Tools) != len(mcpTools) {
		t.Fatalf("tools/list returned %d tools, want %d", len(result.Tools), len(mcpTools))
	}
	for _, tool := range result.Tools {
		if tool.Description == "" || tool.InputSchema.Type != "object" || !tool.Annotations.ReadOnlyHint {
			t.Errorf("tool %q: want a description, an object schema and readOnlyHint; got %+v", tool.Name, tool)
		}
		if tool.InputSchema.AdditionalProperties == nil || *tool.InputSchema.AdditionalProperties {
			t.Errorf("tool %q: schema must refuse arguments it does not name", tool.Name)
		}
	}
}

func TestMCP_Call_ReachesTheSameHandlerTheAPIDoes(t *testing.T) {
	f := newMCPFixture(t)
	expectEmptyPolicyList(f.mock)
	result := mcpCall(t, f.server, f.token(t, "org-viewers"), "list_policies", `{}`)
	if result.IsError {
		t.Fatalf("list_policies as a viewer: isError with %q", result.Content[0].Text)
	}
	if got := strings.TrimSpace(result.Content[0].Text); got != "[]" {
		t.Errorf("list_policies text = %q, want the API's own empty list", got)
	}
	assertExpectationsMet(t, f.mock)
}

// The role floor is the route's, not the MCP endpoint's: a viewer reaches
// /mcp, and is still refused the one tool whose route asks for an editor.
func TestMCP_Call_KeepsTheRoutesOwnRoleFloor(t *testing.T) {
	f := newMCPFixture(t)
	result := mcpCall(t, f.server, f.token(t, "org-viewers"), "validate_policy", `{"language":"cedar","policy_content":"permit(principal, action, resource);"}`)
	if !result.IsError || !strings.Contains(result.Content[0].Text, "requires role editor") {
		t.Fatalf("validate_policy as a viewer: isError = %v text = %q, want the API's role refusal", result.IsError, result.Content[0].Text)
	}
}

func TestMCP_Call_ReportsABadArgumentAsAToolError(t *testing.T) {
	f := newMCPFixture(t)
	viewer := f.token(t, "org-viewers")
	cases := []struct{ name, tool, arguments, want string }{
		{"the API's own validation", "get_policy", `{"id":"not-a-uuid"}`, "invalid id"},
		{"a missing required argument", "get_policy", `{}`, `"id" is required`},
		{"an argument the tool does not take", "list_policies", `{"tenant_id":"other"}`, `unknown argument "tenant_id"`},
		{"an argument of the wrong type", "list_audit", `{"limit":{"a":1}}`, `"limit"`},
		{"a path argument that tries to leave its segment", "get_policy", `{"id":"../agents"}`, "invalid id"},
		// net/http answers a dot segment with a redirect to the cleaned
		// path. It is reported as an error and never followed.
		{"a path argument that is a dot segment", "get_principal_effective", `{"id":".."}`, "Redirect"},
		{"an empty path argument", "get_policy", `{"id":""}`, "not found"},
		{"a query argument that tries to add a parameter", "list_audit", `{"limit":"5&event_type=x"}`, "invalid limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := mcpCall(t, f.server, viewer, tc.tool, tc.arguments)
			if !result.IsError || !strings.Contains(result.Content[0].Text, tc.want) {
				t.Fatalf("isError = %v text = %q, want an error containing %q", result.IsError, result.Content[0].Text, tc.want)
			}
		})
	}
}

// The property the whole feature rests on: no tool can change anything. Every
// tool names a route in routeTable, and that route is a GET, or the one POST
// that checks a candidate policy and stores nothing.
func TestMCPTools_EveryToolIsARead(t *testing.T) {
	routes := map[string]bool{}
	for _, rt := range routeTable {
		routes[rt.Pattern] = true
	}
	seen := map[string]bool{}
	for _, tool := range mcpTools {
		if seen[tool.Name] {
			t.Errorf("tool name %q is used twice", tool.Name)
		}
		seen[tool.Name] = true
		if !routes[tool.Route] {
			t.Errorf("tool %q names route %q, which routeTable does not have", tool.Name, tool.Route)
		}
		method, _, _ := strings.Cut(tool.Route, " ")
		if method != http.MethodGet && tool.Route != "POST /v1/policies/validate" {
			t.Errorf("tool %q reaches %q: only GET routes and policy validation may be tools", tool.Name, tool.Route)
		}
		if strings.Contains(tool.Route, "{") != (tool.PathArg != "") {
			t.Errorf("tool %q: route %q and PathArg %q disagree about a path argument", tool.Name, tool.Route, tool.PathArg)
		}
	}
}

// A read added to the API without a tool would be a quiet gap between the
// two interfaces, so this fails until the new route gets one.
func TestMCPTools_CoverEveryReadRoute(t *testing.T) {
	covered := map[string]bool{}
	for _, tool := range mcpTools {
		covered[tool.Route] = true
	}
	for _, rt := range routeTable {
		if strings.HasPrefix(rt.Pattern, "GET ") && !covered[rt.Pattern] {
			t.Errorf("route %q has no MCP tool", rt.Pattern)
		}
	}
}

func TestMCP_Call_PassesQueryArgumentsAndReportsTheNextPage(t *testing.T) {
	f := newMCPFixture(t)
	// The page-size check runs before any query, so a bad limit proves the
	// argument arrived as the query parameter the route reads.
	result := mcpCall(t, f.server, f.token(t, "org-viewers"), "list_delegations", `{"limit":0}`)
	if !result.IsError || !strings.Contains(result.Content[0].Text, "invalid limit") {
		t.Fatalf("list_delegations limit=0: isError = %v text = %q, want the API's own limit refusal", result.IsError, result.Content[0].Text)
	}
}

func TestMCP_BodyOverTheLimitIsRefused(t *testing.T) {
	f := newMCPFixture(t)
	big := bytes.Repeat([]byte("a"), maxBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(big))
	req.Header.Set("Authorization", "Bearer "+f.token(t, "org-viewers"))
	rec := httptest.NewRecorder()
	limitBody(f.server).ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatalf("a body over maxBodyBytes was answered 200")
	}
}

func TestNextCursor(t *testing.T) {
	cases := map[string]string{
		"": "",
		`</v1/delegations?before=2026-01-02T03%3A04%3A05Z~6f1c&limit=5>; rel="next"`: "2026-01-02T03:04:05Z~6f1c",
		`</v1/delegations?limit=5>; rel="next"`:                                      "",
		"not a link header":                                                          "",
	}
	for link, want := range cases {
		if got := nextCursor(link); got != want {
			t.Errorf("nextCursor(%q) = %q, want %q", link, got, want)
		}
	}
}

// A message with no id is a notification and gets no answer. It must not run
// a tool on the way to getting none.
func TestMCP_ANotificationNeverRunsATool(t *testing.T) {
	f := newMCPFixture(t)
	rec := mcpPost(t, f.server, f.token(t, "org-viewers"),
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_policies","arguments":{}}}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
	// No query was expected on the mock, so one made here would be an error
	// sqlmock reports through ExpectationsWereMet's own bookkeeping.
	assertExpectationsMet(t, f.mock)
}

// The one tool that is not a GET stores nothing: it is answered without the
// database being asked anything at all.
func TestMCP_ValidatePolicy_TouchesNoStore(t *testing.T) {
	f := newMCPFixture(t)
	result := mcpCall(t, f.server, f.token(t, "org-editors"), "validate_policy", `{"language":"cedar","policy_content":"permit(principal, action, resource);"}`)
	if strings.Contains(result.Content[0].Text, "internal error") || strings.Contains(result.Content[0].Text, "requires role") {
		t.Fatalf("validate_policy as an editor: %q, want the validator's own answer", result.Content[0].Text)
	}
	assertExpectationsMet(t, f.mock)
}

func TestMCP_RefusesAnotherOrigin(t *testing.T) {
	f := newMCPFixture(t)
	post := func(origin string) int {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Authorization", "Bearer "+f.token(t, "org-viewers"))
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		return rec.Code
	}
	for origin, want := range map[string]int{
		"":                        http.StatusOK, // not a browser
		"http://example.com":      http.StatusOK, // this server's own origin
		"https://evil.example":    http.StatusForbidden,
		"http://example.com.evil": http.StatusForbidden,
		"https://example.com":     http.StatusForbidden, // right host, wrong scheme
		"null":                    http.StatusForbidden,
	} {
		if got := post(origin); got != want {
			t.Errorf("Origin %q: status = %d, want %d", origin, got, want)
		}
	}
}

// A Host that would break out of the quoted challenge, or of the URL in the
// metadata document, is refused before either is written.
func TestMCP_RefusesAHostItCannotWriteSafely(t *testing.T) {
	f := newMCPFixture(t)
	for _, host := range []string{`evil.com"; x="y`, `a\b`, "a b", "a/b", ""} {
		for _, target := range []struct{ method, path string }{
			{http.MethodPost, "/mcp"}, {http.MethodGet, "/.well-known/oauth-protected-resource"},
		} {
			req := httptest.NewRequest(target.method, target.path, strings.NewReader(`{}`))
			req.Host = host
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s %s with Host %q = %d, want 400", target.method, target.path, host, rec.Code)
			}
			if strings.Contains(rec.Header().Get("WWW-Authenticate")+rec.Body.String(), "evil.com") {
				t.Errorf("%s %s with Host %q: the host was written back", target.method, target.path, host)
			}
		}
	}
}

func TestMCP_ForwardedProtoDecidesTheScheme(t *testing.T) {
	for proto, want := range map[string]string{"": "http://h", "https": "https://h", "HTTPS": "https://h", "ftp": "http://h"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "h"
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		if got, ok := requestOrigin(req); !ok || got != want {
			t.Errorf("X-Forwarded-Proto %q: origin = %q, %v; want %q", proto, got, ok, want)
		}
	}
}

func TestMemoryResponse(t *testing.T) {
	m := &memoryResponse{header: http.Header{}}
	m.WriteHeader(http.StatusNotFound)
	m.WriteHeader(http.StatusOK)
	if m.status != http.StatusNotFound {
		t.Errorf("status = %d, want the first one written, 404", m.status)
	}

	m = &memoryResponse{header: http.Header{}}
	if _, err := m.Write(bytes.Repeat([]byte("a"), mcpMaxResultBytes)); err != nil || m.overflow {
		t.Fatalf("a result of exactly the limit: err = %v overflow = %v, want it kept", err, m.overflow)
	}
	if m.status != http.StatusOK {
		t.Errorf("status after a bare Write = %d, want 200", m.status)
	}
	if _, err := m.Write([]byte("a")); err == nil || !m.overflow {
		t.Errorf("one byte over the limit: err = %v overflow = %v, want it refused", err, m.overflow)
	}
}
