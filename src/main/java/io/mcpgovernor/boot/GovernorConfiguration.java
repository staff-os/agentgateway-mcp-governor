package io.mcpgovernor.boot;

import io.grpc.ServerInterceptor;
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
import io.mcpgovernor.config.Durations;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.dlp.DlpService;
import io.mcpgovernor.grpc.ExtMcpService;
import io.mcpgovernor.grpc.TraceContextInterceptor;
import io.mcpgovernor.identity.AssertionSigner;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.RegistryHolder;
import io.mcpgovernor.registry.RegistryWatcher;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.grpc.server.GlobalServerInterceptor;
import redis.clients.jedis.RedisClient;
import redis.clients.jedis.UnifiedJedis;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Creates the policy components (plain Java) from {@link GovernorConfig}. {@link ExtMcpService} is a
 * {@code BindableService}, so Spring gRPC serves it on {@code spring.grpc.server.port}.
 */
@Configuration(proxyBeanMethods = false)
public class GovernorConfiguration {

    @Bean
    Metrics governorMetrics(MeterRegistry registry) {
        return new Metrics(registry);
    }

    @Bean
    Clock governorClock() {
        return Clock.systemUTC();
    }

    // ---------------------------------------------------------------- registry

    /** The initial load must succeed: the process does not start with a broken registry. */
    @Bean
    RegistryHolder registryHolder(GovernorConfig cfg, Metrics metrics) throws Exception {
        RegistryHolder holder = new RegistryHolder(cfg.path(cfg.registryDir()), metrics);
        holder.loadOrThrow();
        return holder;
    }

    @Bean(initMethod = "start", destroyMethod = "close")
    @ConditionalOnProperty(name = "governor.registry-watch", matchIfMissing = true)
    RegistryWatcher registryWatcher(RegistryHolder holder) throws Exception {
        return new RegistryWatcher(holder);
    }

    /**
     * Stays UP after a failed reload: the previous registry is still served, by design. Alert on
     * {@code governor_registry_synchronized == 0} instead of failing readiness.
     */
    @Bean
    HealthIndicator registryHealthIndicator(RegistryHolder holder) {
        return () -> {
            var r = holder.current();
            return Health.up().withDetail("version", r.version()).withDetail("tools", r.size())
                    .withDetail("in_sync", holder.inSync()).build();
        };
    }

    // ---------------------------------------------------------------- shared state

    /** Approval store and drift tracker share Redis when {@code governor.approval.store=redis}. */
    @Bean(destroyMethod = "close")
    @ConditionalOnProperty(name = "governor.approval.store", havingValue = "redis")
    UnifiedJedis governorRedis(GovernorConfig cfg) {
        return RedisClient.create(URI.create(cfg.redis().url()));
    }

    @Bean
    @ConditionalOnProperty(name = "governor.approval.store", havingValue = "redis")
    HealthIndicator redisHealthIndicator(UnifiedJedis redis) {
        return () -> {
            try {
                return "PONG".equalsIgnoreCase(redis.ping()) ? Health.up().build() : Health.down().build();
            } catch (RuntimeException e) {
                return Health.down(e).build();
            }
        };
    }

    @Bean
    DriftTracker driftTracker(ObjectProvider<UnifiedJedis> redis) {
        UnifiedJedis r = redis.getIfAvailable();
        return r == null ? new InMemoryDriftTracker() : new RedisDriftTracker(r);
    }

    @Bean
    ApprovalStore approvalStore(ObjectProvider<UnifiedJedis> redis) {
        UnifiedJedis r = redis.getIfAvailable();
        return r == null ? new InMemoryApprovalStore() : new RedisApprovalStore(r);
    }

    // ---------------------------------------------------------------- approvals and authz

    @Bean
    ApprovalNotifier approvalNotifier(GovernorConfig cfg, Metrics metrics) {
        GovernorConfig.Notifier n = cfg.approval().notifier();
        return n.type().equals("webhook")
                ? new WebhookNotifier(n.url(), Durations.parse(n.timeout(), Duration.ofSeconds(3)), n.token(), metrics)
                : new LogNotifier();
    }

    @Bean
    ApprovalService approvalService(ApprovalStore store, ApprovalNotifier notifier, GovernorConfig cfg,
                                    Metrics metrics, Clock clock) {
        return new ApprovalService(store, notifier, cfg.approval(), metrics, clock);
    }

    @Bean
    PolicyDecisionPoint policyDecisionPoint(GovernorConfig cfg, Metrics metrics) {
        List<PolicyDecisionPoint> pdps = new ArrayList<>();
        pdps.add(new RegistryPdp());
        if (cfg.opa().enabled()) {
            pdps.add(new OpaPdp(cfg.opa().url(), cfg.opa().timeoutDuration(), metrics));
        }
        return new CompositePdp(pdps);
    }

    /** Absent when {@code governor.signer.enabled=false}: no assertion header and no JWKS. */
    @Bean
    @ConditionalOnProperty(name = "governor.signer.enabled", matchIfMissing = true)
    AssertionSigner assertionSigner(GovernorConfig cfg) throws Exception {
        String jwk = cfg.signer().jwkFile();
        return AssertionSigner.fromConfig(cfg.signer(), jwk == null || jwk.isBlank() ? null : cfg.path(jwk));
    }

    // ---------------------------------------------------------------- ExtMcp

    @Bean
    CatalogService catalogService(RegistryHolder registry, DriftTracker drift, GovernorConfig cfg, Metrics metrics) {
        return new CatalogService(registry, drift, cfg, metrics);
    }

    @Bean
    ExtMcpService extMcpService(GovernorConfig cfg, RegistryHolder registry, CatalogService catalog,
                                PolicyDecisionPoint pdp, ApprovalService approvals,
                                ObjectProvider<AssertionSigner> signer, Metrics metrics) {
        return new ExtMcpService(cfg, registry, catalog, pdp, approvals, signer.getIfAvailable(),
                new DlpService(cfg.dlp()), new AuditSink(), metrics);
    }

    /** Puts the gateway's W3C trace id into the gRPC context so audit lines can be joined with gateway logs. */
    @Bean
    @GlobalServerInterceptor
    ServerInterceptor traceContextInterceptor() {
        return new TraceContextInterceptor();
    }
}
