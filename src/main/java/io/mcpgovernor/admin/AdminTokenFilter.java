package io.mcpgovernor.admin;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

/**
 * Static bearer token for the admin API, used when no SSO issuer is configured. A matching token
 * authenticates the caller as the trusted integration {@code admin-token}. Without a configured
 * token the admin routes answer 503, so a forgotten setting cannot leave them open.
 */
class AdminTokenFilter extends OncePerRequestFilter {

    static final String PRINCIPAL = "admin-token";

    private final byte[] token;

    AdminTokenFilter(String token) {
        this.token = token == null ? null : token.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !AdminSecurityConfiguration.isAdminPath(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (token == null) {
            response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"admin API disabled: set GOVERNOR_ADMIN_TOKEN, "
                    + "or configure SSO with spring.security.oauth2.resourceserver.jwt.*\"}");
            return;
        }
        String h = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (h != null && h.startsWith("Bearer ")
                && MessageDigest.isEqual(h.substring(7).getBytes(StandardCharsets.UTF_8), token)) {
            SecurityContext ctx = SecurityContextHolder.createEmptyContext();
            ctx.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(PRINCIPAL, null,
                    List.of(new SimpleGrantedAuthority("ROLE_INTEGRATION"))));
            SecurityContextHolder.setContext(ctx);
        }
        chain.doFilter(request, response);
    }
}
