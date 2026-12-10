package io.mcpgovernor.identity;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.mcpgovernor.config.GovernorConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Signs the short-lived user assertion that the governor adds to the upstream request
 * (design doc 4.3). The adapter MCP server verifies it with {@code /.well-known/jwks.json} and
 * checks that {@code aud}, {@code tool} and {@code args_sha256} match the call it received.
 */
public final class AssertionSigner {

    private static final Logger log = LoggerFactory.getLogger(AssertionSigner.class);

    private final ECKey key;
    private final ECDSASigner signer;
    private final String issuer;
    private final Duration ttl;
    private final String header;

    public AssertionSigner(ECKey key, String issuer, Duration ttl, String header) throws JOSEException {
        if (!key.isPrivate()) {
            throw new IllegalArgumentException("signer JWK must contain the private key (d)");
        }
        this.key = key;
        this.signer = new ECDSASigner(key);
        this.issuer = issuer;
        this.ttl = ttl;
        this.header = header;
    }

    public static AssertionSigner fromConfig(GovernorConfig.Signer cfg, Path jwkFile) throws IOException, JOSEException {
        ECKey key;
        if (jwkFile == null) {
            key = generateKey();
            log.warn("governor.signer.jwk-file is not set: using an ephemeral key. Adapters must refetch the JWKS after every "
                    + "restart, and replicas will not share a key. Do not run like this in production.");
        } else {
            try {
                key = ECKey.parse(Files.readString(jwkFile));
            } catch (ParseException e) {
                throw new IOException("cannot parse " + jwkFile + " as an EC JWK", e);
            }
        }
        return new AssertionSigner(key, cfg.issuer(), cfg.ttlDuration(), cfg.header());
    }

    public static ECKey generateKey() throws JOSEException {
        return new ECKeyGenerator(Curve.P_256)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.ES256)
                .keyID(UUID.randomUUID().toString())
                .generate();
    }

    /**
     * @param tool     upstream tool name, i.e. what the adapter receives in {@code params.name}
     * @param argsHash {@code sha256:...} of the canonical arguments forwarded upstream
     */
    public String sign(Identity id, String target, String tool, String argsHash, String approvalId) {
        Instant now = Instant.now();
        Map<String, Object> act = new LinkedHashMap<>();
        if (id.client() != null) {
            act.put("client_id", id.client());
        }
        if (id.session() != null) {
            act.put("session", id.session());
        }
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(target)
                .subject(id.user())
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now.minusSeconds(5)))
                .expirationTime(Date.from(now.plus(ttl)))
                .jwtID(UUID.randomUUID().toString())
                .claim("tool", tool)
                .claim("args_sha256", argsHash);
        if (!act.isEmpty()) {
            b.claim("act", act);
        }
        if (!id.groups().isEmpty()) {
            b.claim("groups", id.groups());
        }
        if (approvalId != null) {
            b.claim("approval_id", approvalId);
        }
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID()).type(JOSEObjectType.JWT).build(),
                b.build());
        try {
            jwt.sign(signer);
        } catch (JOSEException e) {
            throw new IllegalStateException("signing failed", e);
        }
        return jwt.serialize();
    }

    public String header() {
        return header;
    }

    /** Public keys only. */
    public String jwksJson() {
        return new JWKSet(key.toPublicJWK()).toString();
    }

    public ECKey publicKey() {
        return key.toPublicJWK();
    }
}
