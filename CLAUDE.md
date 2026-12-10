# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

mcp-governor is an **ExtMcp policy server for agentgateway** (Java 21, Spring Boot 4.1, gRPC). agentgateway calls it as a `mcpGuardrails` `kind: remote` processor on `tools/list` responses and on `tools/call` requests and responses. It hides and rewrites the tool catalog, authorizes calls, runs async human approval, signs an identity assertion JWT for the downstream adapter, redacts responses (DLP), and writes an audit line for every decision. README.md (in Chinese) is the user-facing spec: registry format, approval flow, admin API, gateway wiring and known limitations.

## Commands

Requires JDK 21 and Maven 3.9+. protoc and the grpc-java plugin are downloaded by `io.github.ascopes:protobuf-maven-plugin`, whose version and configuration come from `spring-boot-starter-parent` (the pom only declares it). Java classes are generated from `src/main/proto/ext_mcp.proto` into package `io.mcpgovernor.extmcp` at build time, so run a build before relying on IDE resolution of `extmcp.*`.

```powershell
mvn -q package                                   # compile, test, build the Spring Boot jar
mvn -q package -DskipTests
mvn test -Dtest=ExtMcpServiceTest                # one test class
mvn test -Dtest=ExtMcpServiceTest#methodName     # one test method
```

```powershell
$env:GOVERNOR_ADMIN_TOKEN = "change-me"; java -jar target/mcp-governor.jar serve examples/governor.yaml
```

Other subcommands (`Main.java`, they do not start Spring): `hash <target> <tools-list.json>` prints `pinned_hash` values for registry entries; `gen-key` prints an EC P-256 JWK for `governor.signer.jwk-file`. Ports: 9001 gRPC (`spring.grpc.server.port`: ExtMcp + gRPC health), 9090 HTTP (`server.port`: `/.well-known/jwks.json`, `/actuator/health`, `/actuator/prometheus`, and the approvals/admin API).

On Windows, the error `Unable to establish loopback connection` (at startup, or in the Spring tests) comes from the JDK's NIO Unix-domain socket in a long or restricted `TEMP`. Add `-Djdk.net.unixdomain.tmpdir=C:\short` to the JVM. The protobuf plugin hits it inside Maven itself, so builds need `$env:MAVEN_OPTS = "-Djdk.net.unixdomain.tmpdir=C:\short"`, and tests additionally `"-DargLine=-Djdk.net.unixdomain.tmpdir=C:\short"`.

## Architecture

- **Spring stays at the edges.** The policy modules (catalog, authz, approval, dlp, registry, identity, json, audit) are plain Java with no Spring annotations; unit tests construct them directly. `boot/GovernorConfiguration` creates them as beans from `GovernorConfig`; `admin/` holds the Spring MVC controllers and Spring Security; `Main` either runs a CLI subcommand or starts `GovernorApplication`. Keep new policy logic out of Spring types.
- **Wiring** (`boot/GovernorConfiguration`): `governor.approval.store=redis` switches both the approval store and the drift tracker to Redis (one shared Jedis 8 `UnifiedJedis`, created with `RedisClient.create`) and adds a Redis health check; otherwise both are in-memory. `ExtMcpService` is a `BindableService` bean, so Spring gRPC serves it. Its audit trace id is a `Supplier<String>` backed by Micrometer Tracing's current span: Spring gRPC's observation interceptor continues the gateway's `traceparent`, so audit lines, MDC (`[traceId,spanId]` in logs) and OTLP spans share one trace; spans are exported only when `management.opentelemetry.tracing.export.otlp.endpoint` is set. Handlers run on virtual threads through a `GrpcServerExecutorProvider` bean, because `spring.threads.virtual.enabled` does not reach the gRPC server. Multi-replica deployments also need a shared `governor.signer.jwk-file`, since an unset one means an ephemeral key per process.
- **`grpc/ExtMcpService`** orchestrates the two phases and is the place to read first.
  - `checkRequest` acts only on `tools/call`: resolve tool in registry → catalog denial (unregistered / not approved / pinning) → strip the injected `approval_id` argument → authz (`PolicyDecisionPoint`) → force constrained args to the caller's attributes → canonical args hash → approval (create request, or consume an existing one) → rewrite name/args if changed → add the signed JWT via `header_mutation`.
  - `checkResponse` rewrites `tools/list` (catalog) or redacts `tools/call` results (DLP).
  - The optional `modules` metadata key (`catalog`, `authz`, `dlp`) selects modules when the governor is mounted as several processors. All modules run when it is absent.
- **gRPC transport** (`application.yaml`, checked against agentgateway's source): inbound messages up to 32MB, since the gateway sends whole results and has no limit of its own (over the limit is `RESOURCE_EXHAUSTED`, i.e. the gateway's `failureMode`); keepalive pings permitted every 10s and without calls, because the gateway's `config.backend.h2KeepaliveInterval` pings idle connections; mTLS through an SSL bundle with `spring.grpc.server.ssl.client-auth=require`, matched by the processor's `policies.backendTLS` on the gateway.
- **Protocol contract with agentgateway**, documented in the `ExtMcpService` and `ToolNames` javadocs: `tools/call` carries the native tool name and exactly one service name, while list responses carry client-facing names prefixed `<target>_`. Denials must use `PERMISSION_DENIED` so they reach the agent as an `isError: true` tool result with `reason` as text. `UNKNOWN` would surface as a protocol error, and any gRPC error falls to the gateway's `failureMode`. Deny reasons and approval messages are written in Chinese for the model and the end user.
- **Identity** comes only from the processor `metadata` map that the gateway fills from the JWT (`governor.identity.*-key` in config), never from client request headers.
- **Registry** (`registry/`): one YAML per tool, or a `tools:` list per file, under `governor.registry-dir`. `RegistryLoader` validates the whole set; directories named `evals` and hidden ones are skipped. `RegistryHolder` keeps an atomic snapshot, a failed hot reload (from `RegistryWatcher` or `POST /admin/reload`) keeps the previous one, and `governor_registry_synchronized` drops to 0. Health stays UP in that case, by design.
- **Catalog** (`catalog/`): `ToolNames` splits and joins gateway prefixes according to `prefixed: auto|always|never`. `ToolHasher` fingerprints name + title/description/inputSchema/outputSchema/annotations through `CanonicalJson` to defend against rug pulls. `pinning: enforce|observe|off`, and observed hashes go to the `DriftTracker` (served by `GET /admin/drift`).
- **Approvals** (`approval/`): an approval is bound to user + tool + args hash, used once, and expires. Redis state transitions are atomic Lua scripts. Self-approval is off by default.
- **Admin API and security** (`admin/`): `AdminSecurityConfiguration` is active only in a servlet web application. It picks SSO JWT mode when a `JwtDecoder` bean exists (`spring.security.oauth2.resourceserver.jwt.*`), in which case the approver id and groups come from the token and the body's `approver` fields are ignored. Otherwise `AdminTokenFilter` checks the static `governor.admin.token` (env `GOVERNOR_ADMIN_TOKEN`); the caller is a trusted integration that passes `approver` and `approver_groups`, and admin routes answer 503 when no token is set. JWKS, health and Prometheus are public. `application.yaml` excludes Spring gRPC's security auto-configurations on purpose: otherwise SSO would also demand a bearer token on the ExtMcp port, which agentgateway does not send.
- **JSON** (`json/Json`, Jackson 2): use `Json.MCP` for MCP payloads, which reads floats as BigDecimal so amounts round-trip exactly. Use `Json.SNAKE` for governor-owned JSON (audit, Redis). `Json.YAML` is for the registry, and it rejects unknown keys. The admin API is serialized by Spring MVC with Boot 4's Jackson 3 (`tools.jackson`), set to the same snake_case / non-null output in `application.yaml`.
- **Config** (`config/GovernorConfig`): `@ConfigurationProperties("governor")` records whose compact constructors fill in defaults and reject bad values (startup fails), so other code never null-checks config. Built-in defaults live in `src/main/resources/application.yaml`; `serve <file>` adds the file as an extra config location and sets `governor.base-dir` to its directory, against which `GovernorConfig.path()` resolves relative paths. `ConfigLoader` binds a YAML file with Spring's `Binder` outside a context (tests). `examples/governor.yaml` documents every key and its default.
- **Metrics** (`metrics/Metrics`): a facade over Micrometer, exported at `/actuator/prometheus`. Call sites use Prometheus names (`governor_requests_total`) that map to Micrometer names (`governor.requests`), so exported names stay the same. Prometheus needs one fixed set of label keys per metric name: always pass the same label keys for a given name.
- **Audit**: `AuditSink` logs one snake_case JSON line per decision to the `mcpgovernor.audit` logger. `logback-spring.xml` routes that logger to `${AUDIT_LOG_FILE:-logs/audit.jsonl}`. Raw arguments are logged only with `governor.audit.include-arguments: true`, otherwise just their hash.

## Tests

Tests run with the project root as the working directory, and `TestFixtures` builds a full governor from the real files under `examples/` (`governor.yaml`, `registry/`, `upstream/*-tools.json`). Editing those examples changes test behaviour. In particular, `pinned_hash` values in `examples/registry` must match the upstream JSON, so regenerate them with the `hash` subcommand after changing either. `ExtMcpServiceTest` is end-to-end over in-process gRPC with the same messages agentgateway sends, and `TestFixtures.MutableClock` drives approval expiry. The `boot/` tests start the whole Spring application (gRPC through `spring.grpc.server.inprocess.name`, the admin API over real HTTP on a random port): `GovernorApplicationTest` uses the static token, `SsoAdminTest` a test `JwtDecoder`, and `AdminDisabledTest` neither. `GrpcTransportTest` runs the real Netty transport with mTLS (grpc-java's test CA and certificates from `grpc-testing`, on a free port), a 6MB message, and checks that handlers run on virtual threads. Test runs write to `logs/audit.jsonl`, which is gitignored.

## Constraints

- `src/main/proto/ext_mcp.proto` is copied from agentgateway `crates/protos/proto/ext_mcp.proto` (`main@bfcb7f6`) with only Java `option`s added. Keep it in sync with upstream rather than changing the message shapes.
- Target names cannot contain `_`, the gateway's prefix delimiter. The gateway's `prefixMode` must not be `never`, because aliases depend on it.
- `.gitattributes` forces LF line endings except for `.cmd`/`.bat` files.
