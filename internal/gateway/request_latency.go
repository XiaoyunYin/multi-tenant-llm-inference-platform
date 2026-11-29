package gateway

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

const (
	firstContentSLO       = time.Second
	completionSLO         = 15 * time.Second
	latencyTenantLimit    = 32
	overflowMetricTenant  = "__overflow__"
	firstContentMetric    = "inference_gateway_first_content_seconds"
	requestDurationMetric = "inference_gateway_request_duration_seconds"
	sloMetMetric          = "inference_gateway_request_slo_met_total"
)

var latencyBounds = [...]time.Duration{
	5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond,
	50 * time.Millisecond, 100 * time.Millisecond, 250 * time.Millisecond,
	500 * time.Millisecond, firstContentSLO, 2500 * time.Millisecond,
	5 * time.Second, 10 * time.Second, completionSLO, 30 * time.Second, time.Minute,
}

type requestTiming struct {
	started, firstContent, terminal time.Time
}

// Capture the return boundary before closing the upstream or settling admission.
func (t *requestTiming) finish() {
	if t.terminal.IsZero() {
		t.terminal = time.Now()
	}
}

type latencyLabels struct {
	tenant  string
	outcome terminalCause
	policy  RoutingPolicy
}

func (key latencyLabels) text() string {
	return fmt.Sprintf("tenant=%q,outcome=%q,policy=%q", key.tenant, key.outcome.String(), key.policy)
}

type latencyHistogram struct {
	bins  [len(latencyBounds)]uint64
	count uint64
	sum   float64
}

func (h *latencyHistogram) observe(duration time.Duration) {
	for i, bound := range latencyBounds {
		if duration <= bound {
			h.bins[i]++
			break
		}
	}
	h.count++
	h.sum += duration.Seconds()
}

func (h latencyHistogram) write(out io.Writer, name, labels string) {
	var cumulative uint64
	for i, bound := range latencyBounds {
		cumulative += h.bins[i]
		fmt.Fprintf(out, "%s_bucket{%s,le=%q} %d\n", name, labels, fmt.Sprint(bound.Seconds()), cumulative)
	}
	fmt.Fprintf(out, "%s_bucket{%s,le=\"+Inf\"} %d\n", name, labels, h.count)
	fmt.Fprintf(out, "%s_count{%s} %d\n", name, labels, h.count)
	fmt.Fprintf(out, "%s_sum{%s} %.9g\n", name, labels, h.sum)
}

type latencySeries struct {
	first, duration latencyHistogram
	sloMet          uint64
}

type requestLatencies struct {
	tenantLabels map[string]string
	mu           sync.Mutex
	series       map[latencyLabels]*latencySeries
}

func newRequestLatencies(sortedAliases []string) *requestLatencies {
	m := &requestLatencies{
		tenantLabels: make(map[string]string, len(sortedAliases)),
		series:       make(map[latencyLabels]*latencySeries),
	}
	var named int
	for _, alias := range sortedAliases {
		if alias == unknownMetricTenant {
			continue
		}
		if named < latencyTenantLimit {
			m.tenantLabels[alias] = alias
			named++
		} else {
			m.tenantLabels[alias] = overflowMetricTenant
		}
	}
	return m
}

func (m *requestLatencies) record(tenant string, outcome terminalCause, policy RoutingPolicy, timing requestTiming) {
	label := m.tenantLabels[tenant]
	if label == "" {
		label = unknownMetricTenant
	}
	if outcome >= terminalCauseCount {
		outcome = terminalInternalError
	}
	if _, known := routingPolicyIndex(policy); !known {
		policy = RoutingPolicyNone
	}
	key := latencyLabels{label, outcome, policy}
	total := timing.terminal.Sub(timing.started)
	m.mu.Lock()
	defer m.mu.Unlock()
	series := m.series[key]
	if series == nil {
		series = &latencySeries{}
		m.series[key] = series
	}
	series.duration.observe(total)
	if !timing.firstContent.IsZero() {
		first := timing.firstContent.Sub(timing.started)
		series.first.observe(first)
		if outcome == terminalCompleted && first <= firstContentSLO && total <= completionSLO {
			series.sloMet++
		}
	}
}

func (m *requestLatencies) write(out io.Writer) {
	m.mu.Lock()
	snapshot := make(map[latencyLabels]latencySeries, len(m.series))
	for key, series := range m.series {
		snapshot[key] = *series
	}
	m.mu.Unlock()
	keys := make([]latencyLabels, 0, len(snapshot))
	for key := range snapshot {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.tenant != b.tenant {
			return a.tenant < b.tenant
		}
		if a.outcome != b.outcome {
			return a.outcome < b.outcome
		}
		return a.policy < b.policy
	})
	writeMetricHeader(out, firstContentMetric, "histogram", "Time from chat handler entry to the first nonempty content flush.")
	for _, key := range keys {
		series := snapshot[key]
		if series.first.count > 0 {
			series.first.write(out, firstContentMetric, key.text())
		}
	}
	writeMetricHeader(out, requestDurationMetric, "histogram", "Time from chat handler entry to the terminal event, before cleanup.")
	for _, key := range keys {
		snapshot[key].duration.write(out, requestDurationMetric, key.text())
	}
	writeMetricHeader(out, sloMetMetric, "counter", "Requests completed with content within 1 second and completion within 15 seconds of handler entry.")
	for _, key := range keys {
		fmt.Fprintf(out, "%s{%s} %d\n", sloMetMetric, key.text(), snapshot[key].sloMet)
	}
}
