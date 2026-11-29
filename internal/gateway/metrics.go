package gateway

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"multi-tenant-llm-inference-platform/internal/admission"
)

var routingTokenizeDurationBounds = [...]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5}
var routingLookupDurationBounds = [...]float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1}

type Metrics struct {
	tenantCounters             tenantCounters
	latency                    *requestLatencies
	requests                   atomic.Uint64
	active                     atomic.Int64
	completed                  atomic.Uint64
	failed                     atomic.Uint64
	partial                    atomic.Uint64
	rejected                   atomic.Uint64
	cancelled                  atomic.Uint64
	timeouts                   atomic.Uint64
	tenantRateLimited          atomic.Uint64
	tenantConcurrencyLimited   atomic.Uint64
	systemCapacityLimited      atomic.Uint64
	admissionUnavailable       atomic.Uint64
	releaseFailures            atomic.Uint64
	discoveryUnknown           atomic.Uint64
	discoveryUnknownAfterAdmit atomic.Uint64
	capacityReportsExpired     atomic.Uint64
	backendChangedAfterAdmit   atomic.Uint64
	terminals                  [terminalCauseCount]atomic.Uint64
	routingDecisions           [len(routingPolicies)][len(fallbackReasons)]atomic.Uint64
	routingLookupCount         atomic.Uint64
	routingLookupNanos         atomic.Uint64
	routingLookupBuckets       [len(routingLookupDurationBounds)]atomic.Uint64
	routingTokenizeCount       atomic.Uint64
	routingTokenizeFailures    atomic.Uint64
	routingTokenizeNanos       atomic.Uint64
	routingTokenizeBuckets     [len(routingTokenizeDurationBounds)]atomic.Uint64
	routingTokenizeMu          sync.RWMutex
	routingTokenizeAttempts    map[string]*atomic.Uint64
	routingTokenizeBackends    []string
	backendMetrics             *BackendMetricsCollector
}

type RoutingDecisionMetric struct {
	Policy         RoutingPolicy
	FallbackReason FallbackReason
	Count          uint64
}

type RoutingTokenizeAttemptMetric struct {
	BackendID string
	Count     uint64
}

type MetricsSnapshot struct {
	Requests                   uint64
	Active                     int64
	Completed                  uint64
	Failed                     uint64
	Partial                    uint64
	Rejected                   uint64
	Cancelled                  uint64
	Timeouts                   uint64
	TenantRateLimited          uint64
	TenantConcurrencyLimited   uint64
	SystemCapacityLimited      uint64
	AdmissionUnavailable       uint64
	ReleaseFailures            uint64
	DiscoveryUnknown           uint64
	DiscoveryUnknownAfterAdmit uint64
	CapacityReportsExpired     uint64
	BackendChangedAfterAdmit   uint64
	Terminals                  map[string]uint64
	RoutingDecisions           []RoutingDecisionMetric
	RoutingLookupCount         uint64
	RoutingLookupSeconds       float64
	RoutingLookupBuckets       [len(routingLookupDurationBounds)]uint64
	RoutingTokenizeCount       uint64
	RoutingTokenizeFailures    uint64
	RoutingTokenizeSeconds     float64
	RoutingTokenizeBuckets     [len(routingTokenizeDurationBounds)]uint64
	RoutingTokenizeAttempts    []RoutingTokenizeAttemptMetric
}

func (m *Metrics) Snapshot() MetricsSnapshot {
	snapshot := MetricsSnapshot{
		Requests:                   m.requests.Load(),
		Active:                     m.active.Load(),
		Completed:                  m.completed.Load(),
		Failed:                     m.failed.Load(),
		Partial:                    m.partial.Load(),
		Rejected:                   m.rejected.Load(),
		Cancelled:                  m.cancelled.Load(),
		Timeouts:                   m.timeouts.Load(),
		TenantRateLimited:          m.tenantRateLimited.Load(),
		TenantConcurrencyLimited:   m.tenantConcurrencyLimited.Load(),
		SystemCapacityLimited:      m.systemCapacityLimited.Load(),
		AdmissionUnavailable:       m.admissionUnavailable.Load(),
		ReleaseFailures:            m.releaseFailures.Load(),
		DiscoveryUnknown:           m.discoveryUnknown.Load(),
		DiscoveryUnknownAfterAdmit: m.discoveryUnknownAfterAdmit.Load(),
		CapacityReportsExpired:     m.capacityReportsExpired.Load(),
		BackendChangedAfterAdmit:   m.backendChangedAfterAdmit.Load(),
		RoutingTokenizeCount:       m.routingTokenizeCount.Load(),
		RoutingTokenizeFailures:    m.routingTokenizeFailures.Load(),
		RoutingTokenizeSeconds:     float64(m.routingTokenizeNanos.Load()) / float64(time.Second),
		Terminals:                  make(map[string]uint64, terminalCauseCount),
		RoutingDecisions:           make([]RoutingDecisionMetric, 0, len(routingPolicies)*len(fallbackReasons)),
		RoutingTokenizeAttempts:    make([]RoutingTokenizeAttemptMetric, 0, len(m.routingTokenizeBackends)),
		RoutingLookupCount:         m.routingLookupCount.Load(),
		RoutingLookupSeconds:       float64(m.routingLookupNanos.Load()) / float64(time.Second),
	}
	m.routingTokenizeMu.RLock()
	for _, backendID := range m.routingTokenizeBackends {
		snapshot.RoutingTokenizeAttempts = append(snapshot.RoutingTokenizeAttempts, RoutingTokenizeAttemptMetric{
			BackendID: backendID, Count: m.routingTokenizeAttempts[backendID].Load(),
		})
	}
	m.routingTokenizeMu.RUnlock()
	for cause := terminalCause(0); cause < terminalCauseCount; cause++ {
		snapshot.Terminals[cause.String()] = m.terminals[cause].Load()
	}
	for index := range routingTokenizeDurationBounds {
		snapshot.RoutingTokenizeBuckets[index] = m.routingTokenizeBuckets[index].Load()
	}
	for index := range routingLookupDurationBounds {
		snapshot.RoutingLookupBuckets[index] = m.routingLookupBuckets[index].Load()
	}
	for policyIndex, policy := range routingPolicies {
		for reasonIndex, reason := range fallbackReasons {
			if count := m.routingDecisions[policyIndex][reasonIndex].Load(); count > 0 {
				snapshot.RoutingDecisions = append(snapshot.RoutingDecisions, RoutingDecisionMetric{
					Policy: policy, FallbackReason: reason, Count: count,
				})
			}
		}
	}
	return snapshot
}

// registerRoutingTokenizeBackends fixes the metric label set to the configured
// backend inventory; requests cannot create new per-replica time series.
func (m *Metrics) registerRoutingTokenizeBackends(backendIDs []string) {
	m.routingTokenizeMu.Lock()
	defer m.routingTokenizeMu.Unlock()
	if m.routingTokenizeAttempts == nil {
		m.routingTokenizeAttempts = make(map[string]*atomic.Uint64, len(backendIDs))
	}
	for _, backendID := range backendIDs {
		if _, exists := m.routingTokenizeAttempts[backendID]; exists {
			continue
		}
		m.routingTokenizeAttempts[backendID] = &atomic.Uint64{}
		m.routingTokenizeBackends = append(m.routingTokenizeBackends, backendID)
	}
	sort.Strings(m.routingTokenizeBackends)
}

func (m *Metrics) recordRoutingTokenizeAttempts(backendIDs []string) {
	for _, backendID := range backendIDs {
		if counter, exists := m.routingTokenizeAttempts[backendID]; exists {
			counter.Add(1)
		}
	}
}

func (m *Metrics) recordRoutingTokenizeDuration(duration time.Duration, failed bool) {
	if duration < 0 {
		duration = 0
	}
	seconds := duration.Seconds()
	m.routingTokenizeCount.Add(1)
	m.routingTokenizeNanos.Add(uint64(duration))
	if failed {
		m.routingTokenizeFailures.Add(1)
	}
	for index, bound := range routingTokenizeDurationBounds {
		if seconds <= bound {
			m.routingTokenizeBuckets[index].Add(1)
		}
	}
}

func (m *Metrics) recordRoutingLookupDuration(duration time.Duration) {
	if duration < 0 {
		duration = 0
	}
	seconds := duration.Seconds()
	m.routingLookupCount.Add(1)
	m.routingLookupNanos.Add(uint64(duration))
	for index, bound := range routingLookupDurationBounds {
		if seconds <= bound {
			m.routingLookupBuckets[index].Add(1)
		}
	}
}

func (m *Metrics) recordRoutingDecision(decision BackendDecision) {
	if decision.Backend == nil {
		return
	}
	policyIndex, policyOK := routingPolicyIndex(decision.Policy)
	reasonIndex, reasonOK := fallbackReasonIndex(decision.FallbackReason)
	if policyOK && reasonOK {
		m.routingDecisions[policyIndex][reasonIndex].Add(1)
	}
}

func (m *Metrics) recordAdmissionDenial(decision admission.Decision) {
	switch decision {
	case admission.TenantRateLimited:
		m.tenantRateLimited.Add(1)
	case admission.TenantConcurrencyLimited:
		m.tenantConcurrencyLimited.Add(1)
	case admission.SystemCapacityLimited:
		m.systemCapacityLimited.Add(1)
	case admission.CapacityReportsExpired:
		m.capacityReportsExpired.Add(1)
	}
}

func (m *Metrics) recordTerminal(cause terminalCause) {
	if cause >= 0 && cause < terminalCauseCount {
		m.terminals[cause].Add(1)
	}
}

func writeMetricHeader(out io.Writer, name, metricType, help string) {
	fmt.Fprintf(out, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, metricType)
}

func (m *Metrics) ServeHTTP(response http.ResponseWriter, _ *http.Request) {
	snapshot := m.Snapshot()
	response.Header().Set("Content-Type", "text/plain; version=0.0.4")
	m.tenantCounters.write(response)
	if m.latency != nil {
		m.latency.write(response)
	}
	for _, item := range []struct {
		name, kind, help string
		value            any
	}{
		{"inference_gateway_requests_total", "counter", "Requests that acquired execution ownership.", snapshot.Requests},
		{"inference_gateway_active_requests", "gauge", "Requests currently owned by this gateway process.", snapshot.Active},
		{"inference_gateway_completed_total", "counter", "Requests that completed with a valid terminal stream.", snapshot.Completed},
		{"inference_gateway_failed_total", "counter", "Requests that failed before or after stream commitment.", snapshot.Failed},
		{"inference_gateway_partial_streams_total", "counter", "Committed streams that did not complete.", snapshot.Partial},
		{"inference_gateway_rejected_total", "counter", "Requests rejected before backend execution.", snapshot.Rejected},
		{"inference_gateway_cancelled_total", "counter", "Requests cancelled by the client.", snapshot.Cancelled},
		{"inference_gateway_timeouts_total", "counter", "Requests terminated by a gateway timeout.", snapshot.Timeouts},
		{"inference_gateway_tenant_rate_limited_total", "counter", "Requests denied by tenant rate policy.", snapshot.TenantRateLimited},
		{"inference_gateway_tenant_concurrency_limited_total", "counter", "Requests denied by tenant concurrency policy.", snapshot.TenantConcurrencyLimited},
		{"inference_gateway_system_capacity_limited_total", "counter", "Requests denied by the shared admission bound.", snapshot.SystemCapacityLimited},
		{"inference_gateway_discovery_unknown_total", "counter", "Requests refused before admission because discovery is unknown.", snapshot.DiscoveryUnknown},
		{"inference_gateway_discovery_unknown_after_admit_total", "counter", "Admitted requests refused after discovery becomes unknown; rate remains charged.", snapshot.DiscoveryUnknownAfterAdmit},
		{"inference_gateway_capacity_reports_expired_total", "counter", "Requests refused because every shared capacity report has expired.", snapshot.CapacityReportsExpired},
		{"inference_gateway_backend_membership_changed_after_admit_total", "counter", "Admitted requests refused because backend membership changed.", snapshot.BackendChangedAfterAdmit},
		{"inference_gateway_admission_unavailable_total", "counter", "Requests denied because admission state was unavailable.", snapshot.AdmissionUnavailable},
		{"inference_gateway_release_failures_total", "counter", "Reservation releases that exhausted bounded retries.", snapshot.ReleaseFailures},
	} {
		writeMetricHeader(response, item.name, item.kind, item.help)
		fmt.Fprintln(response, item.name, item.value)
	}
	writeMetricHeader(response, "inference_gateway_terminal_total", "counter", "Request terminals by mutually exclusive cause.")
	for cause := terminalCause(0); cause < terminalCauseCount; cause++ {
		fmt.Fprintf(response, "inference_gateway_terminal_total{cause=%q} %d\n", cause.String(), snapshot.Terminals[cause.String()])
	}
	writeMetricHeader(response, "inference_gateway_routing_decisions_total", "counter", "Backend selections by effective routing policy and load-fallback reason.")
	for _, decision := range snapshot.RoutingDecisions {
		fmt.Fprintf(response, "inference_gateway_routing_decisions_total{policy=%q,fallback_reason=%q} %d\n",
			decision.Policy, decision.FallbackReason, decision.Count)
	}
	writeMetricHeader(response, "inference_gateway_routing_tokenize_duration_seconds", "histogram", "Time spent obtaining routing tokens from pinned vLLM replicas.")
	for index, bound := range routingTokenizeDurationBounds {
		fmt.Fprintf(response, "inference_gateway_routing_tokenize_duration_seconds_bucket{le=%q} %d\n", fmt.Sprintf("%g", bound), snapshot.RoutingTokenizeBuckets[index])
	}
	fmt.Fprintf(response, "inference_gateway_routing_tokenize_duration_seconds_bucket{le=\"+Inf\"} %d\n", snapshot.RoutingTokenizeCount)
	fmt.Fprintf(response, "inference_gateway_routing_tokenize_duration_seconds_sum %.9g\n", snapshot.RoutingTokenizeSeconds)
	fmt.Fprintf(response, "inference_gateway_routing_tokenize_duration_seconds_count %d\n", snapshot.RoutingTokenizeCount)
	writeMetricHeader(response, "inference_gateway_routing_tokenize_failures_total", "counter", "Routing-token calls that failed and used least-loaded fallback.")
	fmt.Fprintf(response, "inference_gateway_routing_tokenize_failures_total %d\n", snapshot.RoutingTokenizeFailures)
	writeMetricHeader(response, "inference_gateway_routing_lookup_duration_seconds", "histogram", "Time spent in the backend-selection boundary, excluding model tokenization.")
	for index, bound := range routingLookupDurationBounds {
		fmt.Fprintf(response, "inference_gateway_routing_lookup_duration_seconds_bucket{le=%q} %d\n", fmt.Sprintf("%g", bound), snapshot.RoutingLookupBuckets[index])
	}
	fmt.Fprintf(response, "inference_gateway_routing_lookup_duration_seconds_bucket{le=\"+Inf\"} %d\n", snapshot.RoutingLookupCount)
	fmt.Fprintf(response, "inference_gateway_routing_lookup_duration_seconds_sum %.9g\n", snapshot.RoutingLookupSeconds)
	fmt.Fprintf(response, "inference_gateway_routing_lookup_duration_seconds_count %d\n", snapshot.RoutingLookupCount)
	writeMetricHeader(response, "inference_gateway_routing_tokenize_requests_total", "counter", "Routing-token endpoint attempts by configured backend replica.")
	for _, attempt := range snapshot.RoutingTokenizeAttempts {
		fmt.Fprintf(response, "inference_gateway_routing_tokenize_requests_total{backend_id=%q} %d\n", attempt.BackendID, attempt.Count)
	}
	var backends []BackendMetricsSnapshot
	if m.backendMetrics != nil {
		backends = m.backendMetrics.Snapshots(time.Now())
	}
	writeBackendMetrics(response, backends)
}

func writeBackendMetrics(out io.Writer, backends []BackendMetricsSnapshot) {
	for _, family := range []struct {
		name, kind, help, format string
		requiresSample           bool
		value                    func(BackendMetricsSnapshot) any
	}{
		{"inference_gateway_backend_metrics_up", "gauge", "Whether the most recent backend metrics scrape succeeded.", "%d", false, func(b BackendMetricsSnapshot) any { return boolMetric(b.Up) }},
		{"inference_gateway_backend_metrics_fresh", "gauge", "Whether a successful backend sample is within the configured maximum age.", "%d", false, func(b BackendMetricsSnapshot) any { return boolMetric(b.Fresh) }},
		{"inference_gateway_backend_metrics_scrape_duration_seconds", "gauge", "Duration of the most recent backend metrics scrape.", "%.9g", false, func(b BackendMetricsSnapshot) any { return b.ScrapeDuration.Seconds() }},
		{"inference_gateway_backend_metrics_scrape_errors_total", "counter", "Failed or invalid backend metrics scrapes.", "%d", false, func(b BackendMetricsSnapshot) any { return b.ScrapeErrors }},
		{"inference_gateway_backend_metrics_sample_age_seconds", "gauge", "Age of the most recent valid backend metrics sample.", "%.9g", true, func(b BackendMetricsSnapshot) any { return b.SampleAge.Seconds() }},
		{"inference_gateway_backend_requests_running", "gauge", "vLLM requests in model execution batches.", "%.9g", true, func(b BackendMetricsSnapshot) any { return b.Running }},
		{"inference_gateway_backend_requests_waiting", "gauge", "vLLM requests waiting to be processed.", "%.9g", true, func(b BackendMetricsSnapshot) any { return b.Waiting }},
		{"inference_gateway_backend_kv_cache_usage_ratio", "gauge", "Fraction of vLLM KV-cache blocks in use.", "%.9g", true, func(b BackendMetricsSnapshot) any { return b.KVUsage }},
	} {
		writeMetricHeader(out, family.name, family.kind, family.help)
		for _, backend := range backends {
			if !family.requiresSample || backend.HasSample {
				fmt.Fprintf(out, "%s{backend_id=%q} %s\n", family.name, backend.BackendID, fmt.Sprintf(family.format, family.value(backend)))
			}
		}
	}
}

func boolMetric(value bool) int {
	if value {
		return 1
	}
	return 0
}
