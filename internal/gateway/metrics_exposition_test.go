package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestGatewayMetricsExposition(t *testing.T) {
	var specs []TenantSpec
	for _, alias := range []string{"tenant-a", "tenant-b"} {
		specs = append(specs, TenantSpec{
			TenantID: alias, CredentialSHA256: CredentialSHA256(alias),
			Models: []string{"test-model"}, MaxRequestBytes: 65536, MaxOutputTokens: 16,
			RequestRateLimit: 100, RateWindowMS: 1000, MaxConcurrent: 4,
		})
	}
	tenants, err := NewTenantRegistry(specs, testCacheSaltSecret(t))
	if err != nil {
		t.Fatal(err)
	}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/metrics":
			_, _ = io.WriteString(w, "vllm:num_requests_running 1\nvllm:num_requests_waiting 0\nvllm:kv_cache_usage_perc 0.25\n")
		default:
			payload, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, contentEvent)
			w.(http.Flusher).Flush()
			if strings.Contains(string(payload), "cancel fixture") {
				<-r.Context().Done()
				return
			}
			_, _ = io.WriteString(w, finishEvent+usageEvent+doneEvent)
		}
	})
	gateway, server := newTestGatewayWithPolicies(t, DefaultConfig(), nil, tenants, upstream, upstream)
	collector, err := NewBackendMetricsCollector(gateway.registry.Backends(), server.Client(), time.Second, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	collector.Poll(context.Background())
	gateway.metrics.backendMetrics = collector

	for _, test := range []struct {
		tenant, prompt string
		cancel         bool
	}{
		{"tenant-a", "complete fixture", false},
		{"tenant-b", "cancel fixture", true},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		body := fmt.Sprintf(`{"model":"test-model","messages":[{"role":"user","content":%q}],"stream":true}`, test.prompt)
		request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body)).WithContext(ctx)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+test.tenant)
		recorder := httptest.NewRecorder()
		var writer http.ResponseWriter = recorder
		if test.cancel {
			writer = cancelAfterContent{recorder, cancel}
		}
		gateway.Handler().ServeHTTP(writer, request)
		cancel()
		if recorder.Code != http.StatusOK || strings.Contains(recorder.Body.String(), doneEvent) == test.cancel {
			t.Fatalf("unexpected response for %s: %d %s", test.tenant, recorder.Code, recorder.Body)
		}
	}

	response, err := server.Client().Get(server.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("metrics request failed: %d %v", response.StatusCode, err)
	}
	scrape := string(raw)
	for _, sample := range []string{
		`inference_gateway_first_content_seconds_count{tenant="tenant-a",outcome="completed",policy="round_robin"} 1`,
		`inference_gateway_first_content_seconds_count{tenant="tenant-b",outcome="client_cancelled",policy="round_robin"} 1`,
		`inference_gateway_backend_requests_running{backend_id="backend-0"} 1`,
		`inference_gateway_backend_requests_running{backend_id="backend-1"} 1`,
	} {
		if !strings.Contains(scrape, sample+"\n") {
			t.Fatalf("missing scrape sample %s", sample)
		}
	}
	assertMetricFamilyOrder(t, scrape)
	t.Run("promtool", func(t *testing.T) {
		path := os.Getenv("GATEWAY_PROMTOOL")
		if path == "" {
			t.Skip("set GATEWAY_PROMTOOL to the binary from scripts/promtool_pin.py")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		version, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
		if err != nil || !strings.Contains(string(version), "version 3.13.0 ") {
			t.Fatalf("expected pinned promtool v3.13.0: %v %s", err, version)
		}
		command := exec.CommandContext(ctx, path, "check", "metrics")
		command.Stdin = strings.NewReader(scrape)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("promtool refused /metrics: %v\n%s", err, output)
		}
	})
}

func assertMetricFamilyOrder(t *testing.T, scrape string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(scrape), "\n")
	seen := map[string]bool{}
	var name, kind string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		fields := strings.Fields(line)
		if strings.HasPrefix(line, "# HELP ") {
			name = fields[2]
			if seen[name] || i+1 >= len(lines) {
				t.Fatalf("duplicate or incomplete metric metadata: %s", name)
			}
			seen[name] = true
			i++
			typeLine := strings.Fields(lines[i])
			if len(typeLine) != 4 || typeLine[0] != "#" || typeLine[1] != "TYPE" || typeLine[2] != name {
				t.Fatalf("missing immediate TYPE metadata for %s", name)
			}
			kind = typeLine[3]
			continue
		}
		sample, _, _ := strings.Cut(fields[0], "{")
		if sample == name {
			continue
		}
		if kind == "histogram" && (sample == name+"_bucket" || sample == name+"_sum" || sample == name+"_count") {
			continue
		}
		t.Fatalf("sample %s outside its family, following %s metadata", sample, name)
	}
}
