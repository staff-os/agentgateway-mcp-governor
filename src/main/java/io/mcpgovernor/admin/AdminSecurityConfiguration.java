package io.mcpgovernor.admin;

import io.mcpgovernor.config.GovernorConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/**
 * HTTP security. Public: JWKS, health and Prometheus (keep the HTTP port inside the cluster, or move
 * actuator to its own port with {@code management.server.port}). Admin and approval routes need
 * either an SSO JWT (when {@code spring.security.oauth2.resourceserver.jwt.issuer-uri} or
 * {@code jwk-set-uri} is set) or the static {@code governor.admin.token}. Everything else is denied.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
class AdminSecurityConfiguration {

    private static final Logger log = LoggerFactory.getLogger(AdminSecurityConfiguration.class);

    static boolean isAdminPath(String path) {
        return path.startsWith("/admin/") || path.equals("/approvals") || path.startsWith("/approvals/");
    }

    @Bean
    SecurityFilterChain governorSecurity(HttpSecurity http, GovernorConfig cfg, ObjectProvider<JwtDecoder> jwt)
            throws Exception {
        http.csrf(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/.well-known/jwks.json", "/actuator/health", "/actuator/health/**",
                                "/actuator/info", "/actuator/prometheus", "/error").permitAll()
                        .requestMatchers("/admin/**", "/approvals", "/approvals/**").authenticated()
                        .anyRequest().denyAll());
        if (jwt.getIfAvailable() != null) {
            log.info("admin API: SSO JWT authentication (approver from the '{}' claim)", cfg.admin().approverClaim());
            http.oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()));
        } else {
            log.info("admin API: static token authentication{}",
                    cfg.admin().token() == null ? " (disabled: GOVERNOR_ADMIN_TOKEN is not set)" : "");
            http.addFilterBefore(new AdminTokenFilter(cfg.admin().token()), AuthorizationFilter.class)
                    .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
        }
        return http.build();
    }
}
