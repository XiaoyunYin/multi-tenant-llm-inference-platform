// Command gateway runs the HTTP inference gateway.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"multi-tenant-llm-inference-platform/internal/admission"
	"multi-tenant-llm-inference-platform/internal/diagnostics"
	"multi-tenant-llm-inference-platform/internal/gateway"
	"multi-tenant-llm-inference-platform/internal/telemetry"

	redis "github.com/redis/go-redis/v9"
)

const defaultBackends = "fake-backend-a=http://127.0.0.1:8001,fake-backend-b=http://127.0.0.1:8002"

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "--usage" {
		os.Exit(runGateway(false, os.Args[2:]))
	}
	check := len(os.Args) == 2 && os.Args[1] == "--check-config"
	if len(os.Args) > 1 && !check {
		fmt.Fprintln(os.Stderr, "usage: gateway [--check-config | --usage <export|retire|correct> ...]")
		os.Exit(2)
	}
	os.Exit(runWithMode(check))
}

func run() int { return runWithMode(false) }

// Configuration checking follows the launch parser/constructors, without starting
// listeners, health pollers, metrics collectors, or contacting Redis/backends.
func runWithMode(checkConfig bool) int {
	return runGateway(checkConfig, nil)
}

func runGateway(checkConfig bool, usageArgs []string) int {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	shutdownTelemetry, err := telemetry.ConfigureTracing(context.Background(), "inference-gateway")
	if err != nil {
		logger.Error("cannot configure tracing", "error", err)
		return 2
	}
	defer func() {
		shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownTelemetry(shutdownContext); err != nil {
			logger.Error("cannot flush tracing", "error", err)
		}
	}()
	address := envOrDefault("GATEWAY_HTTP_ADDR", ":8080")
	profileAddress := os.Getenv("GATEWAY_PPROF_ADDR")
	if err := diagnostics.ValidateAddress(profileAddress); err != nil {
		logger.Error("invalid profiling address", "error", err)
		return 2
	}
	if _, err := net.ResolveTCPAddr("tcp", address); err != nil {
		logger.Error("invalid listen address", "error", err)
		return 2
	}
	backends, discoveryConfig, err := backendConfiguration()
	if err != nil {
		logger.Error("invalid backend configuration", "error", err)
		return 2
	}
	router, err := routerForPolicy(envOrDefault("GATEWAY_ROUTING_POLICY", string(gateway.RoutingPolicyRoundRobin)))
	if err != nil {
		logger.Error("invalid routing policy", "error", err)
		return 2
	}
	tenantConfigPath := envOrDefault("TENANT_CONFIG_PATH", "deploy/local/tenants.json")
	cacheSaltSecretPath := envOrDefault("CACHE_SALT_SECRET_FILE", "deploy/local/cache-salt.secret")
	cacheSaltSecretFile, err := os.Open(cacheSaltSecretPath)
	if err != nil {
		logger.Error("cannot open cache-salt secret", "path", cacheSaltSecretPath, "error", err)
		return 2
	}
	cacheSaltSecret, secretErr := gateway.LoadCacheSaltSecret(cacheSaltSecretFile)
	secretCloseErr := cacheSaltSecretFile.Close()
	if secretErr != nil || secretCloseErr != nil {
		logger.Error("cannot load cache-salt secret", "path", cacheSaltSecretPath, "error", errors.Join(secretErr, secretCloseErr))
		return 2
	}
	shutdownGrace, err := envDuration("GATEWAY_SHUTDOWN_GRACE", 2*time.Minute)
	if err != nil {
		logger.Error("invalid shutdown grace", "error", err)
		return 2
	}
	shutdownHardStop, err := envDuration("GATEWAY_SHUTDOWN_HARD_STOP", 10*time.Second)
	if err != nil {
		logger.Error("invalid shutdown hard stop", "error", err)
		return 2
	}
	metricsInterval, err := envDuration("BACKEND_METRICS_INTERVAL", 500*time.Millisecond)
	if err != nil {
		logger.Error("invalid backend metrics interval", "error", err)
		return 2
	}
	metricsMaxAge, err := envDuration("BACKEND_METRICS_MAX_AGE", 2*metricsInterval)
	if err != nil {
		logger.Error("invalid backend metrics maximum age", "error", err)
		return 2
	}
	if metricsMaxAge < metricsInterval {
		logger.Error("invalid backend metrics maximum age", "error", errors.New("maximum age must be at least one collection interval"))
		return 2
	}
	globalCapacity, err := envPositiveInt64("ADMISSION_GLOBAL_CAPACITY", 64)
	if err != nil {
		logger.Error("invalid global admission capacity", "error", err)
		return 2
	}
	dynamicCapacity, gatewayID, err := dynamicCapacityConfiguration()
	if err != nil {
		logger.Error("invalid dynamic admission configuration", "error", err)
		return 2
	}
	leaseDuration, err := envDuration("ADMISSION_LEASE", 3*time.Minute)
	if err != nil {
		logger.Error("invalid admission lease", "error", err)
		return 2
	}
	tombstoneTTL, err := envDuration("ADMISSION_TOMBSTONE_TTL", 5*time.Minute)
	if err != nil {
		logger.Error("invalid admission tombstone TTL", "error", err)
		return 2
	}
	gatewayConfig := gatewayConfigForCapacityMode(dynamicCapacity)
	gatewayConfig.MaxConcurrent, err = envPositiveInt("GATEWAY_MAX_CONCURRENT", gatewayConfig.MaxConcurrent)
	if err != nil {
		logger.Error("invalid gateway concurrency", "error", err)
		return 2
	}
	gatewayConfig.TotalTimeout, err = envDuration("GATEWAY_TOTAL_TIMEOUT", gatewayConfig.TotalTimeout)
	if err != nil {
		logger.Error("invalid total request timeout", "error", err)
		return 2
	}
	gatewayConfig.FirstItemTimeout, err = envDuration("GATEWAY_FIRST_ITEM_TIMEOUT", gatewayConfig.FirstItemTimeout)
	if err != nil || gatewayConfig.FirstItemTimeout >= gatewayConfig.TotalTimeout {
		logger.Error("first item timeout must be positive and below total timeout", "error", err)
		return 2
	}
	gatewayConfig.AdmissionTimeout, err = envDuration("GATEWAY_ADMISSION_TIMEOUT", gatewayConfig.AdmissionTimeout)
	if err != nil {
		logger.Error("invalid admission timeout", "error", err)
		return 2
	}
	gatewayConfig.ReleaseTimeout, err = envDuration("GATEWAY_RELEASE_TIMEOUT", gatewayConfig.ReleaseTimeout)
	if err != nil {
		logger.Error("invalid release timeout", "error", err)
		return 2
	}
	gatewayConfig.RoutingTokenizeTimeout, err = envDuration("GATEWAY_ROUTING_TOKENIZE_TIMEOUT", gatewayConfig.RoutingTokenizeTimeout)
	if err != nil {
		logger.Error("invalid routing tokenization timeout", "error", err)
		return 2
	}
	if leaseDuration <= gatewayConfig.TotalTimeout+shutdownHardStop+gatewayConfig.ReleaseTimeout {
		logger.Error("admission lease must exceed total execution, shutdown hard stop, and release timeout")
		return 2
	}

	var coordinator admission.Coordinator
	var redisClient *redis.Client
	admissionMode := envOrDefault("ADMISSION_MODE", "redis")
	meterMode := envOrDefault("ADMISSION_METERING_MODE", "off")
	if meterMode != "off" && (meterMode != "on" || admissionMode != "redis") {
		logger.Error("ADMISSION_METERING_MODE must be off or on with Redis admission")
		return 2
	}
	tokenMode := envOrDefault("ADMISSION_TOKEN_LIMITS_MODE", "off")
	if tokenMode != "off" && (tokenMode != "on" || meterMode != "on") {
		logger.Error("ADMISSION_TOKEN_LIMITS_MODE must be off or on with durable Redis metering")
		return 2
	}
	if usageArgs != nil && meterMode != "on" {
		logger.Error("usage maintenance requires metered Redis")
		return 2
	}
	authMode := envOrDefault("TENANT_AUTH_MODE", "static")
	if authMode != "static" && (authMode != "managed" || admissionMode != "redis") {
		logger.Error("TENANT_AUTH_MODE must be static or managed with Redis admission")
		return 2
	}
	switch admissionMode {
	case "redis":
		redisClient = redis.NewClient(&redis.Options{
			Addr: envOrDefault("REDIS_ADDR", "127.0.0.1:6379"), Protocol: 2,
			MaxRetries: -1, DialTimeout: 2 * time.Second,
			ReadTimeout: gatewayConfig.AdmissionTimeout, WriteTimeout: gatewayConfig.AdmissionTimeout,
			ContextTimeoutEnabled: true,
		})
		if !checkConfig {
			pingContext, cancelPing := context.WithTimeout(context.Background(), 2*time.Second)
			pingErr := redisClient.Ping(pingContext).Err()
			if pingErr == nil && meterMode == "on" {
				pingErr = admission.CheckUsageDurability(pingContext, redisClient)
			}
			cancelPing()
			if pingErr != nil {
				logger.Error("admission coordinator is unavailable", "error", pingErr)
				_ = redisClient.Close()
				return 2
			}
		}
		coordinator, err = admission.NewRedisCoordinator(redisClient, admission.RedisConfig{
			Metering:           meterMode == "on",
			TokenLimits:        tokenMode == "on",
			ManagedCredentials: authMode == "managed",
			MeasurementCapture: os.Getenv("GATEWAY_MEASUREMENT_PATH") != "",
			Namespace:          envOrDefault("ADMISSION_NAMESPACE", "mti:local:v1"),
			GlobalCapacity:     globalCapacity, LeaseDuration: leaseDuration, TombstoneTTL: tombstoneTTL,
			UsageExecutionWindow: min(leaseDuration, gatewayConfig.TotalTimeout+gatewayConfig.AdmissionTimeout),
			DynamicCapacity:      dynamicCapacity,
		})
	case "memory-test":
		if dynamicCapacity != nil {
			logger.Error("dynamic capacity requires Redis admission")
			return 2
		}
		if os.Getenv("ALLOW_UNSAFE_TEST_ADMISSION") != "true" {
			logger.Error("memory admission requires ALLOW_UNSAFE_TEST_ADMISSION=true")
			return 2
		}
		coordinator, err = admission.NewMemoryCoordinator(globalCapacity)
		logger.Warn("using process-local test admission; multi-gateway limits are not enforced")
	default:
		err = fmt.Errorf("ADMISSION_MODE must be redis or memory-test, got %q", admissionMode)
	}
	if err != nil {
		logger.Error("cannot create admission coordinator", "error", err)
		if redisClient != nil {
			_ = redisClient.Close()
		}
		return 2
	}
	if redisClient != nil {
		defer redisClient.Close()
	}
	if usageArgs != nil {
		return runUsageCommand(coordinator.(*admission.RedisCoordinator), usageArgs)
	}

	tenantConfig, err := os.Open(tenantConfigPath)
	if err != nil {
		logger.Error("cannot open tenant configuration", "path", tenantConfigPath, "error", err)
		return 2
	}
	loadTenants := gateway.LoadTenantRegistry
	if authMode == "managed" {
		store := gateway.NewCredentialStore(redisClient, coordinator.(*admission.RedisCoordinator))
		loadTenants = func(reader io.Reader, salt gateway.CacheSaltSecret) (*gateway.TenantRegistry, error) {
			return gateway.LoadManagedTenantRegistry(reader, salt, store)
		}
	}
	tenants, tenantErr := loadTenants(tenantConfig, cacheSaltSecret)
	closeErr := tenantConfig.Close()
	if tenantErr != nil || closeErr != nil {
		logger.Error("cannot load tenant configuration", "path", tenantConfigPath, "error", errors.Join(tenantErr, closeErr))
		return 2
	}
	transport := &http.Transport{
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		MaxConnsPerHost:       64,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	defer transport.CloseIdleConnections()
	upstreamClient := &http.Client{Transport: transport}
	healthClient := &http.Client{Timeout: time.Second, Transport: transport.Clone()}
	metricsClient := &http.Client{Timeout: metricsInterval, Transport: transport.Clone()}
	var registry *gateway.Registry
	if discoveryConfig == nil {
		registry, err = gateway.NewRegistry(backends, healthClient, 500*time.Millisecond)
	} else {
		registry, err = gateway.NewDiscoveryRegistry(healthClient, 250*time.Millisecond)
	}
	if err != nil {
		logger.Error("cannot create backend registry", "error", err)
		return 2
	}
	registry.SetHealthLogger(logger)
	var measurement *gateway.MeasurementRecorder
	if path := os.Getenv("GATEWAY_MEASUREMENT_PATH"); path != "" && !checkConfig {
		boot := os.Getenv("POD_UID")
		if boot == "" {
			logger.Error("measurement requires POD_UID")
			return 2
		}
		measurement, err = gateway.OpenMeasurementRecorder(path, boot)
		if err != nil {
			logger.Error("cannot open measurement capture", "error", err)
			return 2
		}
		registry.SetMeasurementRecorder(measurement)
		defer measurement.Close()
		// Record the values actually resolved by this process, including defaults.
		// This secured raw event is not a gateway admission acknowledgement.
		if dynamicCapacity != nil && admissionMode == "redis" {
			measurement.Record("admission_config", map[string]any{
				"redis_addr":      envOrDefault("REDIS_ADDR", "127.0.0.1:6379"),
				"namespace":       envOrDefault("ADMISSION_NAMESPACE", "mti:local:v1"),
				"global_capacity": globalCapacity, "lease_ms": leaseDuration.Milliseconds(),
				"tombstone_ms": tombstoneTTL.Milliseconds(), "running": dynamicCapacity.Running,
				"waiting": dynamicCapacity.Waiting, "ttl_ms": dynamicCapacity.ReportTTL.Milliseconds(),
				"hold_ms": dynamicCapacity.HoldDown.Milliseconds(), "capture": true,
				"lease_ns": int64(leaseDuration), "tombstone_ns": int64(tombstoneTTL),
				"ttl_ns": int64(dynamicCapacity.ReportTTL), "hold_ns": int64(dynamicCapacity.HoldDown),
				"gateway_id": gatewayID,
			})
		}
	}
	logger.Info("backend health timing", "check_timeout", gateway.HealthCheckTimeout, "report_timeout", gateway.CapacityReportTimeout, "freshness_window", registry.HealthFreshnessWindow())
	if dynamicCapacity != nil {
		reporter := coordinator.(*admission.RedisCoordinator)
		registry.SetCapacityReporter(func(ctx context.Context, n int64, known bool) error {
			reportCtx, cancel := context.WithTimeout(ctx, gatewayConfig.AdmissionTimeout)
			defer cancel()
			err := reporter.ReportHealthy(reportCtx, gatewayID, n, known)
			fields := map[string]any{"n": n, "report_known": known, "report_success": err == nil}
			if err != nil {
				fields["error"] = err.Error()
			}
			measurement.Record("report_result", fields)
			if err != nil {
				logger.Warn("capacity report unavailable", "error", err)
			}
			return err
		})
	}
	if discoveryConfig != nil && !checkConfig {
		discovery, discoveryErr := gateway.NewInClusterDiscovery(*discoveryConfig, registry, logger)
		if discoveryErr != nil {
			logger.Error("cannot configure backend discovery", "error", discoveryErr)
			return 2
		}
		_ = discovery.Poll(context.Background())
		discovery.Start(context.Background())
		defer discovery.Close()
	}
	if !checkConfig {
		registry.Poll(context.Background())
		registry.Start(context.Background())
	}
	defer registry.Close()
	var backendMetrics *gateway.BackendMetricsCollector
	if discoveryConfig == nil {
		backendMetrics, err = gateway.NewBackendMetricsCollector(backends, metricsClient, metricsInterval, metricsMaxAge)
	} else {
		backendMetrics, err = gateway.NewDiscoveryMetricsCollector(registry, metricsClient, metricsInterval, metricsMaxAge)
	}
	if err != nil {
		logger.Error("cannot create backend metrics collector", "error", err)
		return 2
	}
	if !checkConfig {
		backendMetrics.Start(context.Background())
	}
	defer backendMetrics.Close()

	serviceOptions := []gateway.Option{
		gateway.WithTenantRegistry(tenants), gateway.WithAdmissionCoordinator(coordinator),
		gateway.WithBackendMetricsCollector(backendMetrics), gateway.WithRouter(router),
	}
	var routingSeed *int64
	if value, present := os.LookupEnv("GATEWAY_ROUTING_SEED"); present {
		seed, parseErr := strconv.ParseInt(value, 10, 64)
		if parseErr != nil {
			logger.Error("invalid routing seed", "error", parseErr)
			return 2
		}
		routingSeed = &seed
		serviceOptions = append(serviceOptions, gateway.WithRoutingSeed(seed))
	}
	if discoveryConfig != nil {
		serviceOptions = append(serviceOptions, gateway.WithRoutingEvents())
	}
	if hashRouter, ok := router.(*gateway.HashAffinityRouter); ok {
		tokenizer, tokenizerErr := gateway.NewVLLMRoutingKeyTokenizer(upstreamClient, gatewayConfig.RoutingTokenizeTimeout, hashRouter.MaxTokenIDs())
		if tokenizerErr != nil {
			logger.Error("cannot create vLLM routing tokenizer", "error", tokenizerErr)
			return 2
		}
		serviceOptions = append(serviceOptions, gateway.WithRoutingKeyTokenizer(tokenizer))
	}
	if meterMode == "on" {
		serviceOptions = append(serviceOptions, gateway.WithUsagePins(
			os.Getenv("ADMISSION_METERING_MODEL_PIN"),
			os.Getenv("ADMISSION_METERING_ENGINE_PIN"),
			os.Getenv("ADMISSION_METERING_TOKENIZER_PIN"),
		))
	}
	service, err := gateway.New(gatewayConfig, registry, upstreamClient, logger, serviceOptions...)
	if err != nil {
		logger.Error("cannot create gateway", "error", err)
		return 2
	}
	if checkConfig {
		logger.Info("gateway configuration valid", "backends", len(backends))
		return 0
	}
	if meterMode == "on" {
		stop, err := startUsageSweep(coordinator.(*admission.RedisCoordinator), logger)
		if err != nil {
			logger.Error("cannot prepare metering recovery")
			return 1
		}
		defer stop()
	}
	service.SetMeasurementRecorder(measurement)
	profiler, _, err := diagnostics.Start(profileAddress)
	if err != nil {
		logger.Error("cannot start loopback profiler", "error", err)
		return 1
	}
	if profiler != nil {
		defer profiler.Close()
	}
	server := &http.Server{
		Addr:              address,
		Handler:           service.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- server.ListenAndServe() }()
	admissionConfiguration := map[string]any{
		"mode":                        admissionMode,
		"allow_unsafe_test_admission": os.Getenv("ALLOW_UNSAFE_TEST_ADMISSION") == "true",
		"global_capacity":             globalCapacity,
		"gateway_max_concurrent":      gatewayConfig.MaxConcurrent,
		"tenants":                     tenants.AdmissionLimits(),
	}
	if dynamicCapacity != nil {
		admissionConfiguration["capacity_mode"] = "dynamic"
		admissionConfiguration["dynamic_capacity"] = dynamicCapacity
		admissionConfiguration["gateway_id"] = gatewayID
	}
	logger.Info("gateway started", "address", address, "backends", len(backends), "pid", os.Getpid(),
		"routing_policy", router.PolicyName(), "routing_seed", routingSeed,
		"first_item_timeout_seconds", gatewayConfig.FirstItemTimeout.Seconds(),
		"total_timeout_seconds", gatewayConfig.TotalTimeout.Seconds(),
		"admission_configuration", admissionConfiguration)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case received := <-signals:
		logger.Info("gateway draining", "signal", received.String())
	case serveErr := <-serverErrors:
		if !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("gateway server failed", "error", serveErr)
			return 1
		}
		return 0
	}

	service.SetDraining(true)
	serverShutdown := make(chan error, 1)
	go func() { serverShutdown <- server.Shutdown(context.Background()) }()
	result, shutdownErr := service.Shutdown(shutdownGrace, shutdownHardStop)
	if shutdownErr != nil {
		logger.Error("gateway hard-stop bound exceeded", "error", shutdownErr)
		_ = server.Close()
		<-serverShutdown
		return 1
	}
	if discoveryConfig != nil {
		logger.Info("last stream drained", "grace_expired", result.GraceExpired)
	}
	if err := <-serverShutdown; err != nil {
		logger.Error("gateway listener shutdown failed", "error", err)
		return 1
	}
	if result.GraceExpired {
		logger.Warn("gateway grace expired; active requests were cancelled")
	}
	logger.Info("gateway stopped")
	return 0
}

func gatewayConfigForCapacityMode(dynamicCapacity *admission.DynamicCapacityConfig) gateway.Config {
	config := gateway.DefaultConfig()
	config.LogAdmissionTiming = os.Getenv("GATEWAY_LOG_ADMISSION_TIMING") == "true"
	config.StreamingObservations = os.Getenv("GATEWAY_INF060_OBSERVATIONS") == "true"
	config.FixedModeTerminalCodes = dynamicCapacity == nil
	return config
}

func dynamicCapacityConfiguration() (*admission.DynamicCapacityConfig, string, error) {
	mode := envOrDefault("ADMISSION_CAPACITY_MODE", "fixed")
	if mode == "fixed" {
		return nil, "", nil
	}
	if mode != "dynamic" {
		return nil, "", errors.New("ADMISSION_CAPACITY_MODE must be fixed or dynamic")
	}
	id := os.Getenv("ADMISSION_GATEWAY_ID")
	if !admission.ValidGatewayID(id) {
		return nil, "", errors.New("valid unique ADMISSION_GATEWAY_ID is required")
	}
	// No deployment defaults: slice 4 must preregister each input explicitly.
	for _, key := range []string{"ADMISSION_RUNNING", "ADMISSION_WAITING", "ADMISSION_REPORT_TTL", "ADMISSION_HOLD_DOWN"} {
		if os.Getenv(key) == "" {
			return nil, "", fmt.Errorf("%s is required for dynamic capacity", key)
		}
	}
	r, err := envPositiveInt64("ADMISSION_RUNNING", 0)
	if err != nil {
		return nil, "", err
	}
	w, err := envPositiveInt64("ADMISSION_WAITING", 0)
	if err != nil {
		return nil, "", err
	}
	ttl, err := envDuration("ADMISSION_REPORT_TTL", 0)
	if err != nil {
		return nil, "", err
	}
	hold, err := envDuration("ADMISSION_HOLD_DOWN", 0)
	if err != nil {
		return nil, "", err
	}
	return &admission.DynamicCapacityConfig{Running: r, Waiting: w, ReportTTL: ttl, HoldDown: hold}, id, nil
}

// Discovery variables have no effect unless explicitly opted in. In particular,
// the static parser and offline check-config path remain the Stage C defaults.
func backendConfiguration() ([]*gateway.Backend, *gateway.DiscoveryConfig, error) {
	if os.Getenv("BACKEND_DISCOVERY") == "" || os.Getenv("BACKEND_DISCOVERY") == "static" {
		backends, err := parseBackends(envOrDefault("BACKENDS", defaultBackends))
		return backends, nil, err
	}
	if os.Getenv("BACKEND_DISCOVERY") != "endpointslices" {
		return nil, nil, errors.New("BACKEND_DISCOVERY must be static or endpointslices")
	}
	interval, err := envDuration("BACKEND_DISCOVERY_INTERVAL", 250*time.Millisecond)
	if err != nil {
		return nil, nil, err
	}
	config := &gateway.DiscoveryConfig{Namespace: os.Getenv("BACKEND_DISCOVERY_NAMESPACE"), Service: os.Getenv("BACKEND_DISCOVERY_SERVICE"), Interval: interval}
	if err := config.Validate(); err != nil {
		return nil, nil, err
	}
	return nil, config, nil
}

func parseBackends(raw string) ([]*gateway.Backend, error) {
	entries := strings.Split(raw, ",")
	backends := make([]*gateway.Backend, 0, len(entries))
	for _, entry := range entries {
		parts := strings.SplitN(strings.TrimSpace(entry), "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("backend %q must use id[@generation]=url", entry)
		}
		identity := strings.SplitN(strings.TrimSpace(parts[0]), "@", 2)
		var backend *gateway.Backend
		var err error
		if len(identity) == 2 {
			backend, err = gateway.NewBackend(strings.TrimSpace(identity[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(identity[1]))
		} else {
			backend, err = gateway.NewBackend(strings.TrimSpace(identity[0]), strings.TrimSpace(parts[1]))
		}
		if err != nil {
			return nil, fmt.Errorf("backend %q: %w", entry, err)
		}
		backends = append(backends, backend)
	}
	return backends, nil
}

func routerForPolicy(policy string) (gateway.Router, error) {
	switch strings.TrimSpace(policy) {
	case string(gateway.RoutingPolicyRoundRobin):
		return gateway.NewRoundRobinRouter(), nil
	case string(gateway.RoutingPolicyLeastLoaded):
		return gateway.NewLeastLoadedRouter(), nil
	case string(gateway.RoutingPolicyHashAffinity):
		config, err := hashAffinityConfigFromEnvironment()
		if err != nil {
			return nil, err
		}
		return gateway.NewHashAffinityRouter(config)
	default:
		return nil, fmt.Errorf("GATEWAY_ROUTING_POLICY must be %q, %q, or %q, got %q", gateway.RoutingPolicyRoundRobin, gateway.RoutingPolicyLeastLoaded, gateway.RoutingPolicyHashAffinity, policy)
	}
}

func hashAffinityConfigFromEnvironment() (gateway.HashAffinityConfig, error) {
	config := gateway.HashAffinityConfig{EscapeMargin: 2}
	var err error
	config.BlockSize, err = envPositiveInt("GATEWAY_HASH_AFFINITY_BLOCK_SIZE", 16)
	if err != nil {
		return gateway.HashAffinityConfig{}, err
	}
	config.MaxBlocks, err = envPositiveInt("GATEWAY_HASH_AFFINITY_MAX_BLOCKS", 16)
	if err != nil {
		return gateway.HashAffinityConfig{}, err
	}
	config.EscapeMargin, err = envNonNegativeFloat("GATEWAY_HASH_AFFINITY_ESCAPE_MARGIN", config.EscapeMargin)
	if err != nil {
		return gateway.HashAffinityConfig{}, err
	}
	return config, nil
}

func envDuration(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("%s must be a positive Go duration", name)
	}
	return parsed, nil
}

func envPositiveInt64(name string, fallback int64) (int64, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return parsed, nil
}

func envPositiveInt(name string, fallback int) (int, error) {
	parsed, err := envPositiveInt64(name, int64(fallback))
	if err != nil {
		return 0, err
	}
	maxInt := int64(^uint(0) >> 1)
	if parsed > maxInt {
		return 0, fmt.Errorf("%s exceeds the platform integer limit", name)
	}
	return int(parsed), nil
}

func envNonNegativeFloat(name string, fallback float64) (float64, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed < 0 {
		return 0, fmt.Errorf("%s must be a finite, non-negative number", name)
	}
	return parsed, nil
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
