package io.mcpgovernor.admin;

import io.mcpgovernor.identity.AssertionSigner;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;

/** Public key set the adapters use to verify the user assertion header. */
@RestController
class JwksController {

    private final AssertionSigner signer;

    JwksController(ObjectProvider<AssertionSigner> signer) {
        this.signer = signer.getIfAvailable();
    }

    @GetMapping("/.well-known/jwks.json")
    ResponseEntity<String> jwks() {
        if (signer == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)))
                .body(signer.jwksJson());
    }
}
