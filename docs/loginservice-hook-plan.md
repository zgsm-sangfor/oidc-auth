# 基于 `v1.3.1` 新增 LoginService Hook 同步接口实施计划

> **状态**：待评审 / 待实施  
> **目标基线**：`costrict-oidc` tag `v1.3.1`（新分支如 `feat/loginservice-hook`）  
> **适用目标**：在不改动 `loginservice` 与旧版 `quota-manager (v4.x.x)` 代码的前提下，让 `costrict-oidc` 通过受密钥保护的 HTTP Hook 接口接收 `loginservice` 的 `login.authenticated` 事件，将用户数据增量同步至 `public.auth_users`，供旧版 `quota-manager` 只读使用。

---

## 一、背景、目标与边界

### 1.1 背景
- 旧版 `quota-manager`（`v4.0.0` ～ `v4.2.1`）硬编码只读访问外部 PostgreSQL 的 `public.auth_users` 表（20 列完整扫描），且从请求 JWT 的 `universal_id` claim 提取用户 ID。
- 新认证链路已切换为 `loginservice + cs-user`，其中：
  - `cs-user` 签发的新业务 JWT 中仍保留 `universal_id` claim，与旧版 `quota-manager` 的 JWT 解析兼容；
  - `loginservice` 支持配置 HTTP Hook，在 OAuth 回调认证完成后向外部服务推送 `login.authenticated` 事件，事件内的 `user.external_key` 格式固定为 `casdoor:<universal_id>`；
  - `costrict-oidc` `v1.3.1` 的 `repository.AuthUser` 与 `public.auth_users` 20 列结构天然对齐（尚未引入 `v1.3.2+` 的 `cs-user` 强依赖及 `subject_id` / `identity_synced_at` 扩展列），且 `v1.3.1`（commit `369dd11`）已移除启动时强连 `postgres` 维护库建库的逻辑，天然适配最小权限数据库账号。

### 1.2 目标
1. 基于 `v1.3.1` 新增一个**默认关闭、需共享密钥鉴权**的内部 HTTP Hook 接口；
2. 完整兼容 `loginservice` 的 HTTP Hook 请求与响应协议（`loginservice` 零代码改动）；
3. 以原子 `ON CONFLICT (id) DO UPDATE` 方式将用户增量写入/更新到 `public.auth_users`，且**不破坏、不覆盖存量用户已有字段**；
4. 规避 `v1.3.1` 已知的并发 Upsert 竞态、响应格式不兼容以及存量库 `phone` 列长度兼容等坑点。

### 1.3 范围与明确边界（非目标）
- **覆盖字段**：仅依赖 `loginservice` Hook 请求体可获得 `id`（`universal_id`）、`name`、`email`、`created_at`（首次经 Hook 写入时间）、`updated_at`、`access_time`（最近一次 OAuth 回调登录时间）。
- **不覆盖的字段**：`employee_number`、`vip`、`github_id`、`github_name`、`github_star`、`phone`、`company`、`location`、`inviter_id`、`invite_code` 在 `loginservice` Hook 入参中**不存在**。新用户这些列保持默认值/`NULL`；老用户这些列保持原值不被覆盖。
- **不兼容的老接口**：`loginservice` Hook 协议严禁传输 JWT，经 Hook 同步的用户不会在 `auth_users.devices` 中写入 `access_token_hash`。因此，拿着新 `cs-user` Token 无法调用 `v1.3.1` 的 `/oidc-auth/api/v1/manager/userinfo`、`/invite-code`、`/plugin/login/status`、`/plugin/login/logout` 等接口（这些入口应已由 `loginservice` / `cs-user` 承接）。
- **存量数据**：Hook 仅在用户经 `loginservice` 走 OAuth 回调登录时触发（Refresh Token 续签不触发）。存量未重新登录用户的记录需通过保留原 `auth` 库或一次性数据迁移来保障。

---

## 二、接口 API 规范

### 2.1 基本信息
- **方法与路径**：`POST /oidc-auth/api/v1/internal/hooks/login`
- **默认状态**：默认关闭（`loginHook.enabled: false`）；关闭时该路由不注册（返回 `404`）或直接拒绝。
- **网络暴露约束**：属于集群内部服务间接口，**网关/Ingress 严禁将该路径暴露到公网**。
- **请求体大小上限**：默认 `65536` 字节（64 KiB），超过返回 `413`。

### 2.2 请求头（Headers）

| Header | 必填 | 说明 |
|---|---|---|
| `Content-Type` | 是 | 必须为 `application/json`（允许带 `; charset=utf-8`） |
| `X-Internal-Hook-Key` | 是 | 共享密钥（Header 名称可通过 `loginHook.headerName` 配置，默认 `X-Internal-Hook-Key`），服务端使用 `subtle.ConstantTimeCompare` 恒定时间校验 |
| `Idempotency-Key` | 否（`loginservice` 会传） | 幂等键，值等于 `event_id`（可用于日志追踪） |
| `X-LoginService-Event` | 否（`loginservice` 会传） | 若传入且非空，必须等于 `login.authenticated` |

### 2.3 请求体（JSON Body）

与 `loginservice` 实际发送的 `hook.HookEvent`（v1）结构完全一致：

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "event_type": "login.authenticated",
  "event_version": 1,
  "transaction_id": "550e8400-e29b-41d4-a716-446655440000",
  "surface": "web",
  "subject_id": "usr_8f3b0a1c",
  "provider": "casdoor",
  "context": {},
  "user": {
    "subject_id": "usr_8f3b0a1c",
    "external_key": "casdoor:11111111-2222-3333-4444-555555555555",
    "is_new": false,
    "profile": {
      "name": "zhangsan",
      "preferred_username": "zhangsan",
      "email": "zhangsan@example.com"
    }
  },
  "device": null,
  "legacy": null,
  "occurred_at": "2026-12-07T08:40:00.123456Z"
}
```

#### 入参校验规则

| 字段 | 类型 | 必填 | 校验与处理规则 |
|---|---|---|---|
| `event_id` | `string` | 否（建议有） | 用于日志关联；允许为空但不影响按用户主键的幂等 Upsert |
| `event_type` | `string` | 是 | 必须为 `"login.authenticated"`，否则返回 `400` |
| `event_version` | `int` | 是 | 必须为 `1`，否则返回 `400` |
| `subject_id` | `string` | 是 | 非空；若 `user.subject_id` 非空则两者必须相等，否则返回 `400` |
| `user.external_key` | `string` | 是 | 必须以 `"casdoor:"` 开头，去掉前缀后必须通过 `uuid.Parse` 校验并规范化为小写连字符 UUID（即 `universal_id`）；不满足返回 `400` |
| `user.profile.name` | `string` | 否 | 可选；若为空依次回退 `user.profile.preferred_username` → `universal_id`；按 `varchar(100)` 截断（按 rune 安全截断避免截断 UTF-8） |
| `user.profile.email` | `string` | 否 | 可选；按 `varchar(100)` 安全截断 |
| `occurred_at` | `string` (RFC3339) | 否 | 合法非零时间则使用，否则回退 `time.Now()` |
| `context` / `device` / `legacy` / `surface` / `provider` | any | 否 | 忽略未知字段，不做强校验，保持向前兼容 |

### 2.4 响应协议（严格对齐 `loginservice` `HookResult`）

> **关键避坑**：**严禁复用 `pkg/response.JSONSuccess`**！  
> `v1.3.1` 的 `response.JSONSuccess` 返回 `"code": 200`（整数），而 `loginservice` 的 `hook.HookResult` 定义为 `Code string`；JSON 整数反序列化到 Go `string` 会报错，导致 `loginservice` 将成功请求误判为失败（`CategoryRejected`）。

本接口必须使用独立响应结构，直接输出如下 JSON（响应体远小于 `loginservice` 默认 64 KiB 上限）：

- **成功响应（HTTP `200 OK`）**：
  ```json
  {
    "success": true,
    "code": "ok"
  }
  ```

- **失败响应（HTTP `4xx` / `5xx`）**：
  ```json
  {
    "success": false,
    "code": "<error_code>",
    "message": "<short_ascii_or_utf8_message>"
  }
  ```

#### 状态码与错误码矩阵

| HTTP 状态码 | `code` | 触发场景 |
|---|---|---|
| `200` | `ok` | 用户已成功写入或更新到 `public.auth_users` |
| `400` | `invalid_payload` | JSON 语法错误、`event_type`/`event_version` 不匹配、`subject_id` 不一致、`user.external_key` 缺失或非 `casdoor:<uuid>` |
| `401` | `unauthorized` | 缺失或错误的共享密钥请求头 |
| `413` | `payload_too_large` | 请求体超过 `loginHook.maxBodyBytes` |
| `415` | `unsupported_media_type` | `Content-Type` 不是 `application/json` |
| `500` | `internal_error` | 数据库写入失败（经过内部有界短重试后仍失败） |

> **与 `loginservice` 重试机制的配合**：  
> `loginservice` 的 Outbox Worker（`internal/hook/executor.go` + `worker.go`）**仅对网络/超时错误（`CategoryNetwork`）执行退避重试**；任何 HTTP `4xx`/`5xx` 都会被标记为 `CategoryRejected` 而**不再重试**。  
> 因此本接口在数据库遇到瞬时连接抖动/死锁时，应在接口内部执行**有界短重试**（例如最多 3 次、退避 100ms/200ms，总耗时受请求 context 与 `loginservice` 配置的 `timeout` 限制），尽量消化瞬时故障。

---

## 三、数据库写入与字段映射策略

### 3.1 为什么不能复用 `v1.3.1` 现有写入方法
1. `CasdoorProvider.Update`（`internal/providers/casdoor.go:93`）：强校验 `len(data.Devices) == 1`，且会用结构体零值覆盖现有用户的 `GithubName`/`Email`/`Phone`/`Company`/`Location`/`Vip`/`EmployeeNumber`。
2. `Database.Upsert`（`internal/repository/operator.go:219`）：实现为“先 `SELECT First` 再 `Create` 或 `Updates`”，在并发登录/并发投递同一用户时存在 TOCTOU 竞态，可能触发 `auth_users_pkey` 主键冲突。

### 3.2 `public.auth_users` 20 列映射与更新策略

| `auth_users` 列 | 首次 `INSERT` 值 | `ON CONFLICT (id) DO UPDATE` 行为 | 说明 |
|---|---|---|---|
| `id` (`uuid`, PK) | `universal_id`（规范小写 UUID） | 不变（冲突键） | 唯一主键 |
| `created_at` (`timestamptz`) | `occurred_at` | **保留原值** | 不覆盖历史注册时间 |
| `updated_at` (`timestamptz`) | `occurred_at` | `GREATEST(COALESCE(auth_users.updated_at, EXCLUDED.updated_at), EXCLUDED.updated_at)` | 防止异步乱序投递回退时间 |
| `access_time` (`timestamptz`) | `occurred_at` | `GREATEST(COALESCE(auth_users.access_time, EXCLUDED.access_time), EXCLUDED.access_time)` | 记录最近一次登录回调时间 |
| `name` (`varchar(100)`) | `profile.name`（空则回退 `preferred_username` / `universal_id`） | 仅当入参提供了非空 `profile.name`/`preferred_username` 时覆盖；兜底值不覆盖老用户已有 `name` | 满足旧版 `name NOT NULL` 契约 |
| `email` (`varchar(100)`) | `profile.email`（可空串） | `CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE auth_users.email END` | 非空才更新，空值不清空老数据 |
| `user_code` (`varchar(100)`) | 随机 16 位字符串（沿用 `utils.GenerateRandomString(16)`） | **保留原值** | 与 `v1.3.1` 建用户行为一致 |
| `vip` (`int8`) | `0` | **保留原值** | 不覆盖已有 VIP 等级 |
| `phone` | `''` | **保留原值** | Hook 无此字段 |
| `github_id` | `''` | **保留原值** | Hook 无此字段 |
| `github_name` | `''` | **保留原值** | Hook 无此字段 |
| `github_star` | `''` | **保留原值** | Hook 无此字段 |
| `employee_number` | `''` | **保留原值** | Hook 无此字段 |
| `company` | `''` | **保留原值** | Hook 无此字段 |
| `location` | `''` | **保留原值** | Hook 无此字段 |
| `password` | `''` | **保留原值** | Hook 无此字段 |
| `external_accounts` | `uuid.Nil`（零值 UUID，与 GORM 模型一致） | **保留原值** | Hook 无此字段 |
| `devices` (`jsonb`) | `'[]'::jsonb` | **保留原值** | Hook 无此字段，不覆盖已有设备记录 |
| `invite_code` | `''` | **保留原值** | Hook 无此字段 |
| `inviter_id` (`uuid`, nullable) | `NULL` | **保留原值** | Hook 无此字段 |

### 3.3 PostgreSQL 原子 Upsert SQL 设计

在 `internal/repository/login_hook.go` 中实现专用方法 `UpsertAuthUserFromHook(ctx context.Context, input HookUserUpsertInput) error`：

```sql
INSERT INTO auth_users (
    id,
    created_at,
    updated_at,
    access_time,
    name,
    email,
    user_code,
    vip,
    phone,
    github_id,
    github_name,
    password,
    company,
    location,
    external_accounts,
    employee_number,
    github_star,
    devices,
    invite_code,
    inviter_id
) VALUES (
    $1, $2, $2, $2, $3, $4, $5, 0,
    '', '', '', '', '', '', '00000000-0000-0000-0000-000000000000', '', '', '[]'::jsonb, '', NULL
)
ON CONFLICT (id) DO UPDATE SET
    updated_at  = GREATEST(COALESCE(auth_users.updated_at, EXCLUDED.updated_at), EXCLUDED.updated_at),
    access_time = GREATEST(COALESCE(auth_users.access_time, EXCLUDED.access_time), EXCLUDED.access_time),
    name        = CASE WHEN $6 THEN EXCLUDED.name ELSE auth_users.name END,
    email       = CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE auth_users.email END;
```

说明：
- 参数 `$6`（`hasExplicitName bool`）：仅当 Hook 入参中 `profile.name` 或 `profile.preferred_username` 非空时为 `true`，确保兜底 UUID 不会覆盖老用户的真实用户名；
- 若部署使用 MySQL（`database.type == "mysql"`），可一并给出基于 `clause.OnConflict` 的兼容分支或明确声明该接口仅支持 PostgreSQL（旧版 `quota-manager` 本身仅支持 PostgreSQL，默认按 PostgreSQL 实现并在非 postgres 时给出清晰报错或兼容 SQL）。

### 3.4 数据库初始化与存量表兼容说明（`v1.3.1` 基线特性）
- **低权限启动已原生支持**：`v1.3.1`（commit `369dd11`）已在 `internal/repository/datebase.go` 中移除了启动时强制连接 `postgres` 维护库并尝试 `CREATE DATABASE` 的逻辑，改为直连目标库后执行 `HealthCheck` 与 `AutoMigrate(&AuthUser{}, &SyncLock{})`。因此无需改动 `datebase.go`，使用最小权限数据库账号即可正常启动（部署前需确保目标库 `auth` 已预先创建）。
- **`phone` 列长度兼容加固**：`v1.3.1` 的 `internal/repository/models.go` 中 `AuthUser.Phone` 仍定义为 `gorm:"size:20"`（未合入 `v1.2.16` hotfix 的 `size:100`）。若复用曾运行过 `v1.2.16`/`v1.2.17` 的存量 `auth` 库，GORM `AutoMigrate` 会尝试将 `varchar(100)` 缩窄为 `varchar(20)`，存在存量长数据导致启动迁移失败或回归的风险。建议将 `AuthUser.Phone` 调整为 `gorm:"size:100"`（单向扩容，对老库与 `v1.2.17` 库均无损兼容）。

---

## 四、配置设计与三方联调示例

### 4.1 `costrict-oidc` 新增配置（`config/config.yaml`）

```yaml
loginHook:
  # 是否启用 LoginService HTTP Hook 接收接口，默认 false（关闭时不注册路由）
  enabled: false
  # 共享鉴权密钥；enabled=true 时必填，建议通过环境变量 LOGINHOOK_SECRET 注入（>= 16 字节）
  secret: ""
  # 鉴权请求头名称，默认 X-Internal-Hook-Key
  headerName: "X-Internal-Hook-Key"
  # 请求体最大字节数，默认 65536 (64 KiB)
  maxBodyBytes: 65536
  # 数据库瞬时写入失败时的内部最大尝试次数（含首次），默认 3
  dbRetryAttempts: 3
```

对应的环境变量（沿用现有 Viper `SetEnvKeyReplacer(".", "_")` 规则）：
- `LOGINHOOK_ENABLED=true`
- `LOGINHOOK_SECRET=<your-shared-secret>`
- `LOGINHOOK_HEADERNAME=X-Internal-Hook-Key`

启动校验：
- 若 `loginHook.enabled == true` 且 `strings.TrimSpace(loginHook.secret) == ""`，在启动阶段直接报错退出（fail-fast，避免无鉴权启动）。

### 4.2 `loginservice` 侧配置示例（无需改动 `loginservice` 代码）

```yaml
hook:
  enabled: true
  event_version: 1
  worker_count: 4
  poll_interval: "1s"
  default_timeout: "5s"
  http_max_response_bytes: 65536
  definitions:
    - name: sync-legacy-oidc-auth
      events:
        - login.authenticated
      mode: async                     # 推荐 async：走 Outbox，避免影响登录主链路
      target:
        type: http
        url: http://oidc-auth.<namespace>.svc.cluster.local:8080/oidc-auth/api/v1/internal/hooks/login
        headers:
          X-Internal-Hook-Key: "<与 costrict-oidc loginHook.secret 一致>"
      timeout: "5s"
      delivery:
        mode: continuous              # 网络抖动期间在事件保留期内持续退避重试
        backoff: exponential
```

### 4.3 旧版 `quota-manager (v4.x.x)` 侧配置示例

```yaml
auth_database:
  host: "<postgres-host>"
  port: 5432
  user: "quota_auth_ro"               # 建议单独建只读账号，仅 GRANT SELECT ON public.auth_users
  password: "<password>"
  dbname: "auth"                      # 与 costrict-oidc 的 database.dbname 保持一致
  sslmode: "disable"
```

---

## 五、代码改动清单（基于 `v1.3.1`）

| 序号 | 文件路径 | 改动类型 | 具体内容 |
|---|---|---|---|
| 1 | `internal/config/config.go` | 修改 | 新增 `LoginHookConfig` 字段到 `AppConfig`；通过 `viper.SetDefault` 补充 `loginHook.*` 默认值（`enabled`、`secret`、`headerName`、`maxBodyBytes`、`dbRetryAttempts`，确保环境变量覆盖在未写配置段时也生效）及 `enabled=true` 时 `secret` 非空校验 |
| 2 | `config/config.yaml` | 修改 | 新增注释完整的 `loginHook` 配置段（默认 `enabled: false`） |
| 3 | `charts/oidc-auth/values.yaml` & `charts/oidc-auth/templates/configmap.yaml` | 修改 | 同步暴露 `loginHook` 配置项（默认关闭），便于 K8s/Helm 按环境启用 |
| 4 | `internal/repository/models.go` | 修改 | 将 `AuthUser.Phone` 由 `gorm:"size:20"` 调整为 `gorm:"size:100"`，避免复用 `v1.2.16`/`v1.2.17` 生产库时 `AutoMigrate` 触发缩列报错（`v1.3.1` 的 `datebase.go` 已移除维护库建库逻辑，无需修改） |
| 5 | `internal/repository/login_hook.go` | 新增 | 定义 `HookUserUpsertInput` 与 `UpsertAuthUserFromHook(ctx, input)`，实现 PostgreSQL 原子 `ON CONFLICT (id) DO UPDATE` 与有界短重试（仅对连接/死锁类瞬时错误重试） |
| 6 | `internal/handler/hook_handler.go` | 新增 | 定义 `loginHookEvent` 请求体与 `loginHookResponse` 响应体；实现 `loginHookHandler`：限制 Body 大小、恒定时间比对密钥、校验事件头与载荷、解析 `casdoor:<uuid>`、构造截断后的字段、调用仓库原子写入、按 `loginservice` 规范返回 `200 {"success":true,"code":"ok"}`；脱敏日志（只打 `event_id`/`subject_id`/`universal_id`/结果，严禁打印密钥） |
| 7 | `internal/handler/router.go` & `cmd/main.go` | 修改 | 在 `handler.Server` 注入 `LoginHook config.LoginHookConfig`；当 `s.LoginHook.Enabled` 为 `true` 时在 `SetupRouter` 注册 `POST /oidc-auth/api/v1/internal/hooks/login` |
| 8 | `internal/handler/hook_handler_test.go` | 新增 | HTTP 层单元测试（全场景覆盖，见第六节） |
| 9 | `internal/repository/login_hook_test.go` | 新增 | SQL/Upsert 语义单元测试与可选 PostgreSQL 集成测试 |
| 10 | `internal/config/config_test.go` | 新增 | `loginHook` 默认值、环境变量覆盖、开启无密钥拒绝启动校验测试 |

---

## 六、分阶段实施与测试验证计划

### 阶段 1：准备分支与配置
1. 从 `v1.3.1` 切出开发分支：
   ```bash
   git checkout -b feat/loginservice-hook v1.3.1
   ```
2. 实现 `LoginHookConfig`、`viper.SetDefault` 默认值与启动校验，并更新 `config/config.yaml` 与 Helm 模板。

### 阶段 2：数据层实现
1. 将 `internal/repository/models.go` 中 `AuthUser.Phone` 放宽为 `gorm:"size:100"`，确认 `v1.3.1` 现有 `datebase.go` 使用低权限数据库账号直连目标库可正常完成 `AutoMigrate(&AuthUser{}, &SyncLock{})`。
2. 编写 `internal/repository/login_hook.go`，通过原生 SQL 实现原子 `INSERT ... ON CONFLICT (id) DO UPDATE`，确认不会触碰或覆盖老用户扩展字段。

### 阶段 3：HTTP Hook 接口与路由注册
1. 编写 `internal/handler/hook_handler.go`，实现密钥鉴权、Body 大小限制、事件校验、`external_key` 提取 `universal_id`、安全截断与 `loginservice` 兼容响应。
2. 在 `router.go` 和 `cmd/main.go` 接通配置和条件路由注册（默认关闭时不暴露）。

### 阶段 4：自动化测试（必须全部通过）
1. **配置测试**：
   - 缺省配置下 `loginHook.enabled == false`，且启动正常；
   - `enabled=true` 且 `secret=""` 时配置校验失败；
   - 环境变量 `LOGINHOOK_ENABLED` / `LOGINHOOK_SECRET` 覆盖生效。
2. **Handler 单元测试**：
   - `enabled=false` 时路由返回 `404`；
   - 缺失/错误密钥头返回 `401`，且响应满足 `{"success":false,"code":"unauthorized"}`；
   - 非 JSON `Content-Type` 返回 `415`，超长 Body 返回 `413`；
   - 非法 `event_type`、`event_version != 1`、`subject_id` 不一致、`external_key` 缺少 `casdoor:` 前缀或不是合法 UUID → 返回 `400`；
   - 正常请求（带/不带 `profile.name`/`email`，以及大写 UUID 自动规范化为小写）→ 返回 `200` + `{"success":true,"code":"ok"}`；
   - **契约反序列化测试**：将本接口返回体直接用 `loginservice` 相同的 `struct { Success bool; Code string; Message string }` 反序列化，确保无类型不匹配错误；
   - DB 失败返回 `500` 且日志/响应不泄漏密钥或数据库凭据。
3. **数据库集成测试（真实 PostgreSQL）**：
   - 首次登录插入 `auth_users` 完整 20 列，检查 `id`/`name`/`email`/`created_at`/`updated_at`/`access_time`/`user_code`/`vip=0`/`devices=[]`；
   - 老用户再次登录更新：验证 `created_at` 不变、`access_time`/`updated_at` 前进、已有 `phone`/`employee_number`/`github_id`/`github_name`/`github_star`/`vip`/`inviter_id`/`devices` **全部原样保留**；
   - 乱序旧时间戳 `occurred_at` 不会回退已有的 `access_time`；
   - 并发 10 个 goroutine 同时推送同一用户 `universal_id`，全部返回成功且库内仅 1 行无竞态错误；
   - 超长 UTF-8 中文 `name` / `email`（>100 字符）安全截断且不报 SQL 长度错误。

### 阶段 5：三方联调验收
1. 启动 `costrict-oidc`（开启 `loginHook`，关闭 `syncStar`）；
2. 在 `loginservice` 配置指向该接口的 `mode: async` HTTP Hook，触发 Web 登录 / 设备登录 / 旧插件登录各一次；
3. 检查 `loginservice` 的 `cslogin_hook_outbox` 记录全部变为 `succeeded`；
4. 检查 `auth` 库 `public.auth_users` 已正确落库；
5. 启动旧版 `quota-manager (v4.x.x)` 指向该 `auth` 库，使用 `loginservice` 签发的新业务 JWT 验证：
   - 策略全量扫描 `Find(&users)` 正常无报错；
   - 用户配额查询（解析 JWT `universal_id` → 查 `auth_users`）正常；
   - 权限用户搜索（按 UUID / 用户名模糊匹配 `auth_users`）正常。

---

## 七、上线与运维注意事项

1. **网关隔离**：确认 Ingress / APISIX / Nginx 未将 `/oidc-auth/api/v1/internal/*` 转发到公网；仅允许集群内 `loginservice` 访问。
2. **关闭无关后台任务**：若该实例仅用于 Hook 同步，配置 `syncStar.enabled: "false"`，避免无意义的 GitHub API 定时轮询。
3. **存量数据平滑衔接与建库前提**：
   - 因 `v1.3.1` 启动时不再自动连接 `postgres` 维护库建库，部署前需确保目标库 `auth` 已提前创建；
   - 若直接复用原生产 `auth` 库，原存量 `auth_users` 行会被自动保留且不被清空扩展字段；
   - 若新建独立 `auth` 库，上线前需先把老库 `auth_users` 做一次全量导入，再开启 `loginservice` Hook 接管增量。
4. **可观测性**：定期巡检 `loginservice` 数据库中的 `cslogin_hook_outbox` 表，若出现 `status IN ('failed', 'dead_letter')`，按 `last_error_category` 与 `costrict-oidc` 日志中的 `event_id` 定位异常。
