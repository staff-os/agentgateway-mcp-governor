# mcp-governor

agentgateway 的 **ExtMcp 策略服务**（Java 21、Spring Boot 4.1），实现《基于 agentgateway 二次开发的设计：把生产系统安全地开放给 Agent》第 4.2 节里的 governor：

| 模块 | 挂在哪个阶段 | 做什么 |
|---|---|---|
| `catalog` 目录治理 | `tools/list` 响应、`tools/call` 请求 | 白名单（未登记、非 approved 的工具隐藏且拒绝调用）、用评审过的描述/标题/注解覆盖、别名、**定义哈希锁定**（防 rug pull）、给需审批的工具注入 `approval_id` 参数 |
| `authz` 授权与审批 | `tools/call` 请求 | 按用户/组授权、声明式参数校验、**数据范围约束**（把参数强制成调用者的组织等属性）、可选 OPA；高风险工具走**异步审批**（拒绝→审批→带单号重试，单号一次性、绑定用户+工具+参数） |
| 身份断言 | `tools/call` 请求 | 用 ES256 签一个 60 秒的 JWT，通过 `header_mutation` 加到发往适配层的请求上（`aud`=target、`sub`=用户、`tool`、`args_sha256`、`approval_id`），适配层用 `/.well-known/jwks.json` 验签 |
| `dlp` 脱敏 | `tools/call` 响应 | 身份证（含校验位）、银行卡（Luhn）、手机号、邮箱、密钥等模式脱敏；按注册表 `output_fields` 的敏感级别和调用者的 clearance 做字段级脱敏 |
| 审计 | 全部 | 每个决策一行 JSON（`logs/audit.jsonl`），带网关传来的 `trace_id`，可与 agentgateway 访问日志关联 |

协议文件 `src/main/proto/ext_mcp.proto` 复制自 agentgateway `crates/protos/proto/ext_mcp.proto`（`main@bfcb7f6`），只加了 Java 的 `option`。

## 构建与运行

需要 JDK 21 和 Maven 3.9+（protoc 和 gRPC 插件由 Maven 自动下载）。

Spring Boot 用的是 4.1.x：已有多个补丁版本，开源支持到 2027-07-31。在那之前升级到 4.2.x 或更新的版本，Boot 自带的 gRPC 集成从 4.1.0 开始提供，4.2 也沿用同一套配置项。

```powershell
mvn -q package
```

```powershell
$env:GOVERNOR_ADMIN_TOKEN = "change-me"; java -jar target/mcp-governor.jar serve examples/governor.yaml
```

| 端口 | 配置项 | 用途 |
|---|---|---|
| 9001 | `spring.grpc.server.port` | gRPC：`agentgateway.dev.ext_mcp.ExtMcp`，以及标准 gRPC health（与 Actuator 健康状态联动） |
| 9090 | `server.port` | HTTP：`/.well-known/jwks.json`、审批与管理接口、`/actuator/health`（含 `liveness`/`readiness`）、`/actuator/prometheus` |

其他子命令（不启动 Spring）：

```powershell
java -jar target/mcp-governor.jar hash erp examples/upstream/erp-tools.json
```

```powershell
java -jar target/mcp-governor.jar gen-key > secrets/governor-signing.jwk
```

## 配置

标准的 Spring Boot 配置方式：内置默认值在 [application.yaml](src/main/resources/application.yaml)，`serve <文件>` 指定的文件叠加在上面，配置文件里的相对路径（`registry-dir`、`signer.jwk-file`）相对该文件所在目录解析。完整的配置项和默认值见 [examples/governor.yaml](examples/governor.yaml)。

任何配置项都可以用环境变量或命令行参数覆盖，密钥类的值建议只用环境变量：

| 环境变量 | 对应配置 |
|---|---|
| `GOVERNOR_ADMIN_TOKEN` | `governor.admin.token`，管理接口的静态令牌 |
| `GOVERNOR_APPROVAL_NOTIFIER_TOKEN` | `governor.approval.notifier.token`，发给审批 Webhook 的 Bearer 令牌 |
| `GOVERNOR_APPROVAL_STORE` / `GOVERNOR_REDIS_URL` | `governor.approval.store` / `governor.redis.url` |
| `SERVER_PORT` / `SPRING_GRPC_SERVER_PORT` | HTTP / gRPC 端口 |
| `GOVERNOR_CONFIG` | 等同于 `serve <文件>` |

取值不合法（例如 `governor.catalog.pinning: sometimes`）时启动直接失败，不会带着错误配置运行。

`hash` 给 CI 用：连预发环境的适配层拉一次 `tools/list`，算出每个工具的 `pinned_hash`，经评审后写进注册表。

## 接入 agentgateway

见 [examples/agentgateway-config.yaml](examples/agentgateway-config.yaml)。要点：

```yaml
mcpGuardrails:
  processors:
  - kind: remote
    host: mcp-governor.internal:9001
    failureMode: failClosed            # governor 不可用时宁可停服
    methods: {"tools/list": response, "tools/call": full}
    metadata:                           # 身份只从这里来，不信任客户端请求头
      user: 'jwt.sub'
      groups: 'jwt.groups'
      client: 'jwt.azp'
      org: 'jwt.org'                    # 注册表 constraints 引用的属性
      tool: 'mcp.tool.name'             # 响应阶段字段级脱敏需要
    requestHeaders: {allowed: ["traceparent"]}   # 链路追踪接上网关的 trace
    policies:
      backendTLS: {cert: ..., key: ..., root: ..., hostname: mcp-governor.internal}   # mTLS，见下文
```

- **`prefixMode` 不能是 `never`**：别名依赖网关按 `_` 拆前缀、不去上游查名字。
- **`mcpAuthorization` 只写 target 级规则**：用了别名后，网关在 `tools/list` 上用原名、在 `tools/call` 上用别名做 RBAC，工具级授权放在注册表里。
- 也可以挂成多个处理器，用 `metadata.modules: "'catalog'"` / `"'authz'"` / `"'dlp'"` 选择模块，分别设置 `failureMode`。

### gRPC 连接的几项设置（已对照 agentgateway 源码）

| 项 | governor 默认值 | 原因 |
|---|---|---|
| 入站消息上限 | `spring.grpc.server.inbound.message.max-size: 32MB`（gRPC 默认 4MB） | 网关把完整的 `tools/list` 和 `tools/call` 结果发过来，自己不限大小（`GRPC_MAX_DECODING_MESSAGE_SIZE = usize::MAX`）。超过上限会返回 `RESOURCE_EXHAUSTED`，按 `failureMode` 处理，工具调用直接失败。结果可能更大时继续调大 |
| keepalive | `spring.grpc.server.keepalive.permit.time: 10s`、`permit.without-calls: true` | 网关的 `config.backend.h2KeepaliveInterval` 默认关闭；一旦打开，它会对空闲连接也发 PING。gRPC 的默认值（至少隔 5 分钟、空闲时不许 PING）会以 `too_many_pings` 断开连接 |
| mTLS | 默认关闭，见 [examples/governor.yaml](examples/governor.yaml) | 网关侧是处理器的 `policies.backendTLS`（`cert`/`key`/`root`/`hostname`）；governor 侧用 Spring SSL Bundle，`spring.grpc.server.ssl.client-auth: require` 只接受带客户端证书的连接 |
| 处理线程 | 虚拟线程 | 处理逻辑会阻塞在 Redis 和 OPA 调用上；`spring.threads.virtual.enabled` 只作用于 Tomcat，gRPC 的执行器在 `GovernorConfiguration` 里单独设置 |

### 链路追踪

用 Micrometer Tracing（OpenTelemetry）：Spring gRPC 的 Observation 拦截器接上网关转发来的 `traceparent`，审计日志的 `trace_id`、运行日志里的 `[traceId,spanId]` 和导出的 span 属于同一条链路。只有配置了 OTLP 地址（`management.opentelemetry.tracing.export.otlp.endpoint`）才会导出 span；采样率默认 1.0，并且跟随网关传来的采样标记。

## 工具注册表

每个工具一个 YAML（或一个文件里放 `tools:` 列表），放在 `governor.registry-dir` 下，**修改后自动热加载**；加载失败时保留旧版本，`governor_registry_synchronized` 指标变成 0。名为 `evals` 的目录会被跳过，评测用例可以放在旁边。示例见 [examples/registry](examples/registry)。

```yaml
target: erp                       # agentgateway target 名
upstream_name: voidInvoice        # 适配层里的原名
alias: void_invoice               # 对外名，客户端看到 erp_void_invoice
status: approved                  # draft | approved | deprecated
owner: finance-platform
risk: high                        # low | medium | high
approval: {required: true, approvers: ["group:finance-leads"], ttl: 30m}
title: 作废发票
description: |                    # 覆盖上游描述，写给模型看
  ...
annotations: {destructiveHint: true}
pinned_hash: "sha256:..."         # mcp-governor hash 算出
access: {groups: [finance]}       # 空 = 所有已认证用户
constraints: {company_id: org}    # 参数 company_id 强制等于调用者的 org 属性
arg_rules:
  invoice_no: {required: true, pattern: "^INV-\\d{6}$", message: "..."}
  amount: {min: 0, max: 100000}
output_fields: {customer_tax_id: confidential}   # public | internal | confidential | secret
```

## 审批

1. Agent 第一次调用高风险工具 → governor 创建审批单并通知审批人（`log` 或 `webhook`），返回 `isError: true` 的工具结果：“已提交审批，审批单号 AP-XXXX……审批通过后加上 approval_id 重新调用”。重复调用会复用同一张待审批的单子。
2. 审批人通过管理接口审批。下面是静态令牌方式（IM 机器人或工单系统认证审批人后代为调用）；接了 SSO 时见下一节：

   ```powershell
   Invoke-RestMethod -Method Post -Uri http://localhost:9090/approvals/AP-XXXX/approve -Headers @{Authorization = "Bearer $env:GOVERNOR_ADMIN_TOKEN"} -ContentType application/json -Body '{"approver":"carol","approver_groups":["finance-leads"],"comment":"ok"}'
   ```

3. Agent 带 `approval_id` 重试 → governor 校验“已批准、未过期、未使用、用户/工具/参数完全一致”，原子地标记为已使用，**去掉 `approval_id`** 后转发。

默认不允许自己批自己（`governor.approval.allow-self-approval`）。审批在网关的 `mcpAuthorization` **之前**执行，所以 governor 先做完授权再发起审批，不会出现“批了也执行不了”的单子。

## 管理接口与鉴权

两种鉴权方式，二选一：

| 方式 | 启用条件 | 审批人身份 |
|---|---|---|
| **SSO（推荐生产使用）** | 配置了 `spring.security.oauth2.resourceserver.jwt.issuer-uri`（或 `jwk-set-uri`） | 来自 JWT：`governor.admin.approver-claim`（默认 `sub`）和 `groups-claim`（默认 `groups`），请求体里的 `approver` 字段被忽略，无法冒充 |
| 静态令牌 | 没有配置 SSO | `Authorization: Bearer <GOVERNOR_ADMIN_TOKEN>`；调用方是受信的集成（IM 机器人、工单系统），在请求体里传 `approver` 和 `approver_groups`。没有设置令牌时管理接口返回 503 |

SSO 只作用于管理接口；ExtMcp 的 gRPC 端口不做应用层认证（agentgateway 不带令牌），请用网络策略限制来源，并按上文配置 mTLS。`/.well-known/jwks.json`、`/actuator/health`、`/actuator/prometheus` 不需要认证，HTTP 端口应只在集群内可达；也可以用 `management.server.port` 把 Actuator 放到单独的端口。

| 方法与路径 | 说明 |
|---|---|
| `GET /approvals` | 待审批列表 |
| `GET /approvals/{id}` | 单个审批单 |
| `POST /approvals/{id}/approve`、`/reject` | 审批，body：`comment`；静态令牌方式还要传 `approver`、`approver_groups` |
| `POST /admin/reload` | 立即重新加载注册表 |
| `GET /admin/drift` | 每个工具的锁定哈希与最近一次观察到的哈希（`ok` / `drift` / `unpinned` / `not_seen`） |

## 多副本部署

`governor.approval.store: redis` 时，审批单（Lua 脚本保证状态迁移原子）和观察到的定义哈希都放在 Redis，副本之间共享，Redis 状态也会进入 `/actuator/health`；同时必须用 `governor.signer.jwk-file` 配置**同一把签名密钥**，否则适配层验签会失败。

注册表热加载失败时 `/actuator/health` 仍是 UP（旧版本继续生效是设计行为），请对 `governor_registry_synchronized == 0` 告警。

## 已知限制与待实测

| 项 | 说明 |
|---|---|
| 字段级脱敏要知道工具名 | ExtMcp 的响应消息里没有工具名，依赖网关 `metadata` 里的 `tool: 'mcp.tool.name'`。请求阶段 CEL 能否在响应钩子里拿到它需要实测；拿不到时只做模式脱敏 |
| 网关超时 | ExtMcp 调用默认 10 秒；`policies.http.requestTimeout` 能否覆盖需要实测。governor 的目标延迟是 P99 < 50 ms |
| JSON-RPC 错误不经过响应钩子 | 适配层的错误信息不会被脱敏，适配层自己要保证干净 |
| stdio 上游 | `header_mutation` 对 stdio 无效，身份断言到不了；适配层请用 Streamable HTTP |
| 列表缓存 | 网关缓存的是策略执行前的列表页，所以每次 `tools/list` 仍会调用 governor |
| Windows 启动报 `Unable to establish loopback connection` | JDK 的 NIO 在临时目录建 Unix 域套接字，`TEMP` 路径太长或受限时会失败（与本项目代码无关）。加 `-Djdk.net.unixdomain.tmpdir=C:\短路径` 即可；构建时（ascopes protobuf 插件在 Maven 进程里联网）设 `$env:MAVEN_OPTS = "-Djdk.net.unixdomain.tmpdir=C:\短路径"`，跑测试时再加 `"-DargLine=-Djdk.net.unixdomain.tmpdir=C:\短路径"` |
| 两套 Jackson | 核心模块（MCP 报文、注册表、审计、Redis）用 Jackson 2；Spring MVC 的管理接口用 Boot 4 默认的 Jackson 3，并配置成相同的 snake_case 输出。两者包名不同，可以共存 |

## 代码结构

策略模块是纯 Java，不依赖 Spring（单元测试直接构造它们）；Spring 只出现在 `boot/`、`admin/` 和入口里。

```
src/main/java/io/mcpgovernor/
  Main.java                       入口：hash / gen-key 子命令，或启动 Spring
  GovernorApplication.java        Spring Boot 应用
  boot/GovernorConfiguration.java 用配置创建各个策略组件，注册 gRPC 拦截器和健康检查
  admin/                          管理接口（Spring MVC）、JWKS、鉴权（Spring Security）
  grpc/ExtMcpService.java         ExtMcp 实现：请求/响应两个阶段的编排
  catalog/                        目录治理、工具名前缀处理、定义哈希、漂移跟踪（内存/Redis）
  authz/                          注册表 PDP、OPA PDP、组合
  approval/                       审批服务、存储（内存/Redis）、通知（日志/Webhook）
  identity/                       身份、Struct 转换、JWT 断言签名
  dlp/                            脱敏
  registry/                       注册表加载、校验、热加载
  config/                         配置（@ConfigurationProperties("governor")）
  metrics/                        指标门面，底层是 Micrometer
  audit/ json/
```

## 许可

本项目以 [Apache License 2.0](LICENSE) 发布。

`src/main/proto/ext_mcp.proto` 来自 [agentgateway](https://github.com/agentgateway/agentgateway)（同为 Apache-2.0），只加了 Java 的 `option`，文件头注明了来源和改动。
