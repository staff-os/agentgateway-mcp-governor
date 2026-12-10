package io.mcpgovernor.grpc;

import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;

/** Extracts the W3C trace id from the {@code traceparent} gRPC header for audit correlation. */
public final class TraceContextInterceptor implements ServerInterceptor {

    public static final Context.Key<String> TRACE_ID = Context.key("trace-id");
    private static final Metadata.Key<String> TRACEPARENT =
            Metadata.Key.of("traceparent", Metadata.ASCII_STRING_MARSHALLER);

    @Override
    public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers,
                                                       ServerCallHandler<Q, R> next) {
        String tp = headers.get(TRACEPARENT);
        String traceId = parse(tp);
        Context ctx = Context.current().withValue(TRACE_ID, traceId);
        return Contexts.interceptCall(ctx, call, headers, next);
    }

    /** {@code 00-<32 hex trace id>-<16 hex span id>-<flags>}. */
    static String parse(String traceparent) {
        if (traceparent == null) {
            return null;
        }
        String[] parts = traceparent.trim().split("-");
        if (parts.length >= 4 && parts[1].length() == 32) {
            return parts[1];
        }
        return null;
    }
}
