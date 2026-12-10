package io.mcpgovernor.admin;

import io.mcpgovernor.approval.ApprovalService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/** Errors as {@code {"error": "..."}} with the status the approval service chose. */
@RestControllerAdvice
class AdminExceptionHandler {

    @ExceptionHandler(ApprovalService.ApprovalException.class)
    ResponseEntity<Map<String, String>> approval(ApprovalService.ApprovalException e) {
        return ResponseEntity.status(e.status()).body(Map.of("error", e.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<Map<String, String>> badRequest(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", String.valueOf(e.getMessage())));
    }
}
