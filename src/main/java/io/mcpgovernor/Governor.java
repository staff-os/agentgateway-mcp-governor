package io.mcpgovernor;

import io.grpc.Grpc;
import io.grpc.InsecureServerCredentials;
import io.grpc.Server;
import io.grpc.ServerInterceptors;
import io.grpc.health.v1.HealthCheckResponse;
import io.grpc.protobuf.services.HealthStatusManager;
import io.mcpgovernor.admin.AdminServer;
import io.mcpgovernor.approval.ApprovalNotifier;
import io.mcpgovernor.approval.ApprovalService;
import io.mcpgovernor.approval.ApprovalStore;
import io.mcpgovernor.approval.InMemoryApprovalStore;
import io.mcpgovernor.approval.LogNotifier;
import io.mcpgovernor.approval.RedisApprovalStore;
import io.mcpgovernor.approval.WebhookNotifier;
import io.mcpgovernor.audit.AuditSink;
import io.mcpgovernor.authz.CompositePdp;
import io.mcpgovernor.authz.OpaPdp;
import io.mcpgovernor.authz.PolicyDecisionPoint;
import io.mcpgovernor.authz.RegistryPdp;
import io.mcpgovernor.catalog.CatalogService;
import io.mcpgovernor.catalog.DriftTracker;
import io.mcpgovernor.catalog.InMemoryDriftTracker;
import io.mcpgovernor.catalog.RedisDriftTracker;
import io.mcpgovernor.config.ConfigLoader;
import io.mcpgovernor.config.Durations;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.dlp.DlpService;
import io.mcpgovernor.grpc.ExtMcpService;
import io.mcpgovernor.grpc.TraceContextInterceptor;
import io.mcpgovernor.identity.AssertionSigner;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.RegistryHolder;
import io.mcpgovernor.registry.RegistryWatcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import redis.clients.jedis.JedisPooled;

import java.net.URI;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Wires the components and runs the gRPC and admin servers. */
public final class Governor implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(Governor.class);

    private final GovernorConfig cfg;
    private final Metrics metrics = new Metrics();
    private final RegistryHolder registry;
    private final ExtMcpService service;
    private final AdminServer admin;
    private final RegistryWatcher watcher;
    private final JedisPooled redis;
    private final HealthStatusManager health = new HealthStatusManager();
    private Server grpc;

    public Governor(GovernorConfig cfg, Path configFile) throws Exception {
        this.cfg = cfg;
        Path registryDir = ConfigLoader.resolve(configFile, cfg.registryDir());
        this.registry = new RegistryHolder(registryDir, metrics);
        registry.loadOrThrow();

        boolean needsRedis = cfg.approval().store().equals("redis");
        this.redis = needsRedis ? new JedisPooled(URI.create(cfg.redis().url())) : null;
        DriftTracker drift = needsRedis ? new RedisDriftTracker(redis) : new InMemoryDriftTracker();
        ApprovalStore store = needsRedis ? new RedisApprovalStore(redis) : new InMemoryApprovalStore();

        GovernorConfig.Notifier n = cfg.approval().notifier();
        ApprovalNotifier notifier = n.type().equals("webhook")
                ? new WebhookNotifier(n.url(), Durations.parse(n.timeout(), Duration.ofSeconds(3)),
                n.tokenEnv() == null ? null : System.getenv(n.tokenEnv()), metrics)
                : new LogNotifier();
        ApprovalService approvals = new ApprovalService(store, notifier, cfg.approval(), metrics, Clock.systemUTC());

        List<PolicyDecisionPoint> pdps = new ArrayList<>();
        pdps.add(new RegistryPdp());
        if (cfg.opa().enabled()) {
            pdps.add(new OpaPdp(cfg.opa().url(), cfg.opa().timeoutDuration(), metrics));
        }

        AssertionSigner signer = null;
        if (cfg.signer().enabled()) {
            Path jwk = cfg.signer().jwkFile() == null || cfg.signer().jwkFile().isBlank()
                    ? null : ConfigLoader.resolve(configFile, cfg.signer().jwkFile());
            signer = AssertionSigner.fromConfig(cfg.signer(), jwk);
        }

        CatalogService catalog = new CatalogService(registry, drift, cfg, metrics);
        this.service = new ExtMcpService(cfg, registry, catalog, new CompositePdp(pdps), approvals, signer,
                new DlpService(cfg.dlp()), new AuditSink(), metrics);
        this.admin = new AdminServer(cfg.adminPort(), System.getenv(cfg.adminTokenEnv()), registry, drift,
                approvals, signer, metrics);
        this.watcher = new RegistryWatcher(registry);
    }

    public Governor start() throws Exception {
        grpc = Grpc.newServerBuilderForPort(cfg.grpcPort(), InsecureServerCredentials.create())
                .addService(ServerInterceptors.intercept(service, new TraceContextInterceptor()))
                .addService(health.getHealthService())
                .build()
                .start();
        health.setStatus("", HealthCheckResponse.ServingStatus.SERVING);
        admin.start();
        watcher.start();
        log.info("mcp-governor gRPC (agentgateway.dev.ext_mcp.ExtMcp) listening on :{}", grpc.getPort());
        return this;
    }

    public void awaitTermination() throws InterruptedException {
        grpc.awaitTermination();
    }

    @Override
    public void close() throws Exception {
        health.enterTerminalState();
        if (grpc != null) {
            grpc.shutdown();
            if (!grpc.awaitTermination(10, TimeUnit.SECONDS)) {
                grpc.shutdownNow();
            }
        }
        admin.close();
        watcher.close();
        if (redis != null) {
            redis.close();
        }
    }
}
