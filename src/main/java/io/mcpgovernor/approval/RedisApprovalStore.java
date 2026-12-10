package io.mcpgovernor.approval;

import io.mcpgovernor.json.Json;
import redis.clients.jedis.UnifiedJedis;
import redis.clients.jedis.params.SetParams;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Multi-replica store. The immutable request is a JSON string; the mutable state (status, approver,
 * timestamps) is a Redis hash changed only by Lua scripts, so decide/consume are atomic.
 *
 * <pre>
 * mcpgov:ap:{id}          JSON of the request as created
 * mcpgov:ap:{id}:state    hash: status, binding_hash, expires_at_ms, approver, comment, decided_at_ms, consumed_at_ms
 * mcpgov:apb:{binding}    id of the pending request with this binding (expires with it)
 * mcpgov:ap:pending       sorted set of pending ids by creation time
 * </pre>
 */
public final class RedisApprovalStore implements ApprovalStore {

    private static final long RETENTION_MS = Duration.ofDays(1).toMillis();
    private static final String PENDING = "mcpgov:ap:pending";

    private static final String DECIDE = """
            local st = redis.call('HGET', KEYS[1], 'status')
            if not st then return 'NOT_FOUND' end
            if tonumber(redis.call('HGET', KEYS[1], 'expires_at_ms')) < tonumber(ARGV[2]) then return 'EXPIRED' end
            if st ~= 'PENDING' then return 'NOT_PENDING' end
            redis.call('HSET', KEYS[1], 'status', ARGV[3], 'approver', ARGV[4], 'comment', ARGV[5], 'decided_at_ms', ARGV[2])
            redis.call('ZREM', KEYS[2], ARGV[1])
            return 'OK'
            """;

    private static final String CONSUME = """
            local st = redis.call('HGET', KEYS[1], 'status')
            if not st then return 'NOT_FOUND' end
            if redis.call('HGET', KEYS[1], 'binding_hash') ~= ARGV[1] then return 'MISMATCH' end
            if tonumber(redis.call('HGET', KEYS[1], 'expires_at_ms')) < tonumber(ARGV[2]) then return 'EXPIRED' end
            if st == 'PENDING' then return 'PENDING' end
            if st == 'REJECTED' then return 'REJECTED' end
            if st == 'CONSUMED' then return 'ALREADY_USED' end
            redis.call('HSET', KEYS[1], 'status', 'CONSUMED', 'consumed_at_ms', ARGV[2])
            return 'OK'
            """;

    private final UnifiedJedis redis;

    public RedisApprovalStore(UnifiedJedis redis) {
        this.redis = redis;
    }

    private static String doc(String id) {
        return "mcpgov:ap:" + id;
    }

    private static String state(String id) {
        return "mcpgov:ap:" + id + ":state";
    }

    @Override
    public void create(ApprovalRequest r) {
        long keepMs = Math.max(1, r.expiresAtMs() - r.createdAtMs()) + RETENTION_MS;
        String created = redis.set(doc(r.id()), Json.snake(r), SetParams.setParams().nx().px(keepMs));
        if (!"OK".equals(created)) {
            throw new IllegalStateException("duplicate approval id " + r.id());
        }
        Map<String, String> st = new LinkedHashMap<>();
        st.put("status", r.status().name());
        st.put("binding_hash", r.bindingHash());
        st.put("expires_at_ms", Long.toString(r.expiresAtMs()));
        redis.hset(state(r.id()), st);
        redis.pexpire(state(r.id()), keepMs);
        redis.set("mcpgov:apb:" + r.bindingHash(), r.id(),
                SetParams.setParams().px(Math.max(1, r.expiresAtMs() - r.createdAtMs())));
        redis.zadd(PENDING, r.createdAtMs(), r.id());
    }

    @Override
    public Optional<ApprovalRequest> get(String id) {
        String json = redis.get(doc(id));
        if (json == null) {
            return Optional.empty();
        }
        ApprovalRequest base;
        try {
            base = Json.SNAKE.readValue(json, ApprovalRequest.class);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        Map<String, String> st = redis.hgetAll(state(id));
        if (st.isEmpty()) {
            return Optional.of(base);
        }
        return Optional.of(new ApprovalRequest(base.id(), ApprovalRequest.Status.valueOf(st.get("status")),
                base.requester(), base.target(), base.tool(), base.exposedName(), base.argsHash(), base.bindingHash(),
                base.argsPreview(), base.approvers(), base.allowSelfApproval(), base.traceId(), base.createdAtMs(),
                base.expiresAtMs(), emptyToNull(st.get("approver")), emptyToNull(st.get("comment")),
                toLong(st.get("decided_at_ms")), toLong(st.get("consumed_at_ms"))));
    }

    @Override
    public Optional<ApprovalRequest> findPending(String bindingHash, long nowMs) {
        String id = redis.get("mcpgov:apb:" + bindingHash);
        if (id == null) {
            return Optional.empty();
        }
        return get(id).filter(r -> r.status() == ApprovalRequest.Status.PENDING && !r.expired(nowMs));
    }

    @Override
    public DecideResult decide(String id, boolean approve, String approver, String comment, long nowMs) {
        Object res = redis.eval(DECIDE, List.of(state(id), PENDING), List.of(id, Long.toString(nowMs),
                approve ? "APPROVED" : "REJECTED", approver, comment == null ? "" : comment));
        return DecideResult.valueOf(String.valueOf(res));
    }

    @Override
    public ConsumeResult consume(String id, String bindingHash, long nowMs) {
        Object res = redis.eval(CONSUME, List.of(state(id)), List.of(bindingHash, Long.toString(nowMs)));
        return ConsumeResult.valueOf(String.valueOf(res));
    }

    @Override
    public List<ApprovalRequest> listPending(long nowMs) {
        List<ApprovalRequest> out = new ArrayList<>();
        for (String id : redis.zrange(PENDING, 0, 499)) {
            Optional<ApprovalRequest> r = get(id);
            if (r.isEmpty() || r.get().status() != ApprovalRequest.Status.PENDING || r.get().expired(nowMs)) {
                redis.zrem(PENDING, id); // stale index entry
                continue;
            }
            out.add(r.get());
        }
        return out;
    }

    private static String emptyToNull(String s) {
        return s == null || s.isEmpty() ? null : s;
    }

    private static Long toLong(String s) {
        return s == null || s.isEmpty() ? null : Long.parseLong(s);
    }
}
