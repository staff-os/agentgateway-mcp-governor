package io.mcpgovernor.catalog;

import redis.clients.jedis.JedisPooled;

import java.util.Map;
import java.util.TreeMap;

/** Shares observed hashes across governor replicas in one Redis hash. */
public final class RedisDriftTracker implements DriftTracker {

    static final String KEY = "mcpgov:observed";

    private final JedisPooled redis;

    public RedisDriftTracker(JedisPooled redis) {
        this.redis = redis;
    }

    @Override
    public void observe(String target, String upstreamName, String hash) {
        redis.hset(KEY, DriftTracker.key(target, upstreamName), hash);
    }

    @Override
    public String observed(String target, String upstreamName) {
        return redis.hget(KEY, DriftTracker.key(target, upstreamName));
    }

    @Override
    public Map<String, String> snapshot() {
        return new TreeMap<>(redis.hgetAll(KEY));
    }
}
