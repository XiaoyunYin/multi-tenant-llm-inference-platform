package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func latencyTestTiming(first, total time.Duration) requestTiming {
	start := time.Unix(100, 0)
	return requestTiming{started: start, firstContent: start.Add(first), terminal: start.Add(total)}
}

func TestLatencyBucketsAndSLOBoundaries(t *testing.T) {
	metrics := newRequestLatencies([]string{"tenant-test"})
	metrics.record("tenant-test", terminalCompleted, RoutingPolicyRoundRobin, latencyTestTiming(time.Second, 15*time.Second))
	metrics.record("tenant-test", terminalCompleted, RoutingPolicyRoundRobin, latencyTestTiming(time.Second+time.Nanosecond, 15*time.Second))
	metrics.record("tenant-test", terminalCompleted, RoutingPolicyRoundRobin, latencyTestTiming(time.Second, 15*time.Second+time.Nanosecond))
	var scrape strings.Builder
	metrics.write(&scrape)
	labels := `tenant="tenant-test",outcome="completed",policy="round_robin"`
	for _, want := range []string{
		fmt.Sprintf(`%s_bucket{%s,le="1"} 2`, firstContentMetric, labels),
		fmt.Sprintf(`%s_bucket{%s,le="15"} 2`, requestDurationMetric, labels),
		fmt.Sprintf(`%s_bucket{%s,le="+Inf"} 3`, requestDurationMetric, labels),
		fmt.Sprintf(`%s_count{%s} 3`, firstContentMetric, labels),
		fmt.Sprintf(`%s{%s} 1`, sloMetMetric, labels),
	} {
		if !strings.Contains(scrape.String(), want+"\n") {
			t.Errorf("missing sample %s", want)
		}
	}
}

func TestLatencyLabelsHaveFiniteCardinality(t *testing.T) {
	aliases := make([]string, 100)
	for i := range aliases {
		aliases[i] = fmt.Sprintf("tenant-%03d", i)
	}
	metrics := newRequestLatencies(aliases)
	policies := append(append([]RoutingPolicy{}, routingPolicies[:]...), RoutingPolicyNone, RoutingPolicy("arbitrary"))
	timing := latencyTestTiming(time.Millisecond, 2*time.Millisecond)
	for _, alias := range append(aliases, "not-configured") {
		for outcome := terminalCause(0); outcome <= terminalCauseCount; outcome++ {
			for _, policy := range policies {
				metrics.record(alias, outcome, policy, timing)
			}
		}
	}
	expected := (latencyTenantLimit + 2) * int(terminalCauseCount) * (len(routingPolicies) + 1)
	if len(metrics.series) != expected {
		t.Fatalf("got %d series combinations, want %d", len(metrics.series), expected)
	}
	var scrape strings.Builder
	metrics.write(&scrape)
	if strings.Contains(scrape.String(), "not-configured") || strings.Contains(scrape.String(), "arbitrary") ||
		!strings.Contains(scrape.String(), `tenant="__overflow__"`) || !strings.Contains(scrape.String(), `tenant="__unknown__"`) {
		t.Fatal("metric labels escaped the configured aliases and fixed buckets")
	}
}

type cancelAfterContent struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (r cancelAfterContent) Flush() {
	r.ResponseRecorder.Flush()
	if strings.Contains(r.Body.String(), `"content":"hello"`) {
		r.cancel()
	}
}

func TestGatewayLatencyTelemetry(t *testing.T) {
	for _, scenario := range []struct {
		name, outcome, tenant, policy string
		wantContent, wantSLO          bool
		status                        int
	}{
		{"success", "completed", "tenant-test", "round_robin", true, true, 200},
		{"slow_success", "completed", "tenant-test", "round_robin", true, false, 200},
		{"cancel", "client_cancelled", "tenant-test", "round_robin", true, false, 200},
		{"rejected", "rejected", "__unknown__", "none", false, false, 401},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health" {
					w.WriteHeader(http.StatusOK)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, roleEvent)
				w.(http.Flusher).Flush()
				if scenario.name == "slow_success" {
					time.Sleep(firstContentSLO + 25*time.Millisecond)
				}
				_, _ = io.WriteString(w, contentEvent)
				w.(http.Flusher).Flush()
				if scenario.name == "cancel" {
					<-r.Context().Done()
					return
				}
				_, _ = io.WriteString(w, finishEvent+usageEvent+doneEvent)
			})
			gateway, _ := newTestGateway(t, DefaultConfig(), upstream)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(
				`{"model":"test-model","messages":[{"role":"user","content":"hello"}],"stream":true}`,
			)).WithContext(ctx)
			request.Header.Set("Content-Type", "application/json")
			if scenario.name != "rejected" {
				request.Header.Set("Authorization", "Bearer "+testCredential)
			}
			recorder := httptest.NewRecorder()
			var writer http.ResponseWriter = recorder
			if scenario.name == "cancel" {
				writer = cancelAfterContent{recorder, cancel}
			}
			gateway.Handler().ServeHTTP(writer, request)
			if recorder.Code != scenario.status || strings.Contains(recorder.Body.String(), doneEvent) != (scenario.outcome == "completed") {
				t.Fatalf("unexpected terminal response: status=%d body=%s", recorder.Code, recorder.Body)
			}
			scrape := httptest.NewRecorder()
			gateway.Handler().ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			labels := fmt.Sprintf("tenant=%q,outcome=%q,policy=%q", scenario.tenant, scenario.outcome, scenario.policy)
			if !strings.Contains(scrape.Body.String(), fmt.Sprintf("%s_count{%s} 1\n", requestDurationMetric, labels)) ||
				strings.Contains(scrape.Body.String(), fmt.Sprintf("%s_count{%s} 1\n", firstContentMetric, labels)) != scenario.wantContent {
				t.Fatalf("wrong latency observations for %s", labels)
			}
			if !strings.Contains(scrape.Body.String(), fmt.Sprintf("%s{%s} %d\n", sloMetMetric, labels, boolMetric(scenario.wantSLO))) {
				t.Fatalf("wrong SLO count for %s", labels)
			}
		})
	}
}
