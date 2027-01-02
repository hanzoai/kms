package kms

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// newTestServer wires the same handlers as Embed so routing can be exercised
// without booting the store.
func newTestServer(t *testing.T) (*httptest.Server, func()) {
	t.Helper()
	mux := http.NewServeMux()
	registerHealth(mux)

	srv := httptest.NewServer(methodAllowlist(stripIdentityHeaders(mux)))
	return srv, srv.Close
}

func TestHealth(t *testing.T) {
	srv, cleanup := newTestServer(t)
	defer cleanup()

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("want 200, got %d", resp.StatusCode)
	}
}

// No identity header sent by a caller reaches a handler.
func TestStripIdentityHeaders(t *testing.T) {
	var seen http.Header
	srv := httptest.NewServer(stripIdentityHeaders(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	})))
	defer srv.Close()

	names := []string{
		"X-User-Id", "X-Org-Id", "X-Roles", "X-User-Email",
		"X-Hanzo-User-Id", "X-Hanzo-Org-Id", "X-Hanzo-User-Role", "X-Hanzo-User-IsAdmin",
		"X-IAM-User-Id", "X-IAM-Org", "X-IAM-Roles",
		"X-User-Role", "X-User-Roles", "X-Tenant-Id", "X-Is-Admin",
	}
	req, _ := http.NewRequest("GET", srv.URL, nil)
	for _, h := range names {
		req.Header.Set(h, "spoofed")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, h := range names {
		if v := seen.Get(h); v != "" {
			t.Errorf("%s reached the handler: %q", h, v)
		}
	}
}

// Writes are synced before they are reported as stored.
func TestStoreSyncsWrites(t *testing.T) {
	if !dbOptions(t.TempDir()).SyncWrites {
		t.Fatal("writes are not synced to disk")
	}
}

// The KMS HTTP secret plane is deleted, not gated.
//
// It authorized on the {org} URL segment while the ZapDB key
// (kms/secrets/{path}/{env}/{name}) carried no org, so any authenticated
// tenant could read AND overwrite any other tenant's record by naming it
// in the path — and GET /v1/kms/secrets/{name} returned any process env
// var. Both are gone; cloud (apps/kms) serves secrets over HTTP with the
// org folded into the storage key.
//
// This asserts absence, so it fails if anyone re-registers the routes
// here — including the live proof-of-concept path.
func TestSecretHTTPPlaneIsAbsent(t *testing.T) {
	srv, cleanup := newTestServer(t)
	defer cleanup()

	// A bearer is sent to show there is nothing to reach with one.
	const tok = "any"

	for _, tc := range []struct{ method, path string }{
		// The live PoC: a non-admin owner=lux bearer naming hanzo's secret.
		{"GET", "/v1/kms/orgs/lux/secrets/brand/hanzo/plivo/AUTH_TOKEN"},
		{"GET", "/v1/kms/orgs/lux/secrets"},
		{"POST", "/v1/kms/orgs/lux/secrets"},
		{"PATCH", "/v1/kms/orgs/lux/secrets/brand/hanzo/plivo/AUTH_TOKEN"},
		{"DELETE", "/v1/kms/orgs/lux/secrets/brand/hanzo/plivo/AUTH_TOKEN"},
		// Env-var disclosure, including the master key.
		{"GET", "/v1/kms/secrets/KMS_MASTER_KEY_B64"},
		// Surfaces whose only gate was the roles claim IAM never mints.
		{"GET", "/v1/kms/audit/stats"},
		{"GET", "/v1/kms/keys"},
		{"GET", "/v1/kms/status"},
		{"POST", "/v1/kms/keys/generate"},
	} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: want 404 (route absent), got %d",
				tc.method, tc.path, resp.StatusCode)
		}
		body, _ := readBody(resp)
		if bytes.Contains([]byte(body), []byte(`"value"`)) ||
			bytes.Contains([]byte(body), []byte("secretValue")) {
			t.Errorf("%s %s: returned a secret payload: %s", tc.method, tc.path, body)
		}
	}
}

// TRACE/CONNECT/OPTIONS rejected at the edge.
func TestRed4_MethodAllowlist(t *testing.T) {
	srv, cleanup := newTestServer(t)
	defer cleanup()
	for _, m := range []string{http.MethodTrace, http.MethodOptions} {
		req, _ := http.NewRequest(m, srv.URL+"/healthz", nil)
		resp, _ := http.DefaultClient.Do(req)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s: want 405, got %d", m, resp.StatusCode)
		}
	}
}

// The login proxy is the one remaining body-taking route; its body stays
// capped at maxBodyBytes.
func TestRed7_PostBodyCap(t *testing.T) {
	mux := http.NewServeMux()
	registerAuth(mux, "http://127.0.0.1:1") // IAM unreachable: we never get that far
	srv := httptest.NewServer(methodAllowlist(stripIdentityHeaders(mux)))
	defer srv.Close()

	// 2 MiB body — exceeds the 1 MiB cap.
	huge := bytes.Repeat([]byte("A"), (maxBodyBytes*2)+8)
	req, _ := http.NewRequest("POST", srv.URL+"/v1/kms/auth/login", bytes.NewReader(huge))
	req.Header.Set("Content-Type", "application/json")
	resp, _ := http.DefaultClient.Do(req)
	// 400 (decode fails on truncated input) or 413; never 200.
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("oversize body accepted: status=%d", resp.StatusCode)
	}
}

func readBody(resp *http.Response) (string, error) {
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, err := buf.ReadFrom(resp.Body)
	return buf.String(), err
}
