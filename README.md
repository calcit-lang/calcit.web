# calcit.web

面向 WASI HTTP 0.2（Spin、`wasmtime serve`、wasmCloud）与 Native Wasmtime 自动桥接的纯 Static-Core Calcit Web、路由、可组合中间件、二进制安全 `multipart/form-data` 文件上传、Server-Sent Events（SSE）流式响应、全 REST 受控出站客户端、身份认证（Argon2id / JWT HS256 & EdDSA / ChaCha20-Poly1305 加密会话 Cookie）与 Cron 常量时间密钥守卫框架。

在 <a href="https://repo.calcit-lang.org/calcit-viewer/?repo=calcit-lang/calcit.web" target="_blank" rel="noopener noreferrer">Calcit Viewer</a> 中在线浏览 `calcit.cirru` 源码。

## 模块状态与契约边界

- **状态**：`production`（`0.6.0`，100% `full` 静态类型覆盖，零 `Dynamic`、零 `@calcit/procs`、零本地 Rust/C 编译步骤）。
- **职责**：
  - `calcit.web.http`：闭合名义 HTTP 请求/响应头工具、UTF-8 `%XX` 查询参数与分页解析、RFC 6265 Cookie 解析与 `Set-Cookie` 构造、标准 `ApiError` JSON 错误信封（含 `429` `too-many-requests`）、`mime-type-for-path` 确定性 Web 资源 MIME 映射、`respond-with-etag` ETag 条件响应（自动处理 `200` 与 `304 Not Modified`）、纯函数固定窗口限流器（`RateLimitWindow` / `RateLimitDecision` / `check-rate-limit-window` / `rate-limit-headers`）、有界 JSON / `application/x-www-form-urlencoded` 表单请求体读取（`415` / `413` / `400`），以及面向 `let?` 扁平管线的强类型 JSON 字段提取器（`require-json-object`、`json-req-str`/`json-opt-str`、`json-req-int`/`json-opt-int`、`json-req-bool`/`json-opt-bool`、`json-req-array`/`json-opt-array`）与错误映射辅助（`map-err->api-error`、`option-or-err`、`or-bad-request`、`or-internal-error`、`or-not-found`）。
  - `calcit.web.multipart`：遵循 RFC 7578 与 RFC 2046 的二进制安全 `multipart/form-data` 解析器（名义 `MultipartPart`、`extract-multipart-boundary`、`parse-multipart-bytes`、`read-multipart-body`、`part-text`、`find-part`、`find-parts`），直接基于 `Buffer` 字节切片保留任意非 UTF-8 原始二进制字节（如 `0x00`、`0xFF`、PNG 头部），支持无引号与引号 `boundary`、多文件同名字段、`415` / `413` / `400` 状态映射及 `max-parts` 上限保护。
  - `calcit.web.sse`：遵循 WHATWG Server-Sent Events 规范的名义 `SseEvent`、CR/LF 头注入拒绝与多行 `data:` 帧编码（`format-sse-frame` / `format-sse-comment`）、兼容 WASI HTTP 0.2（不含受禁 hop-by-hop `Connection` 头）的 `sse-headers`，以及基于 `HttpStreamWriter` 的增量流式写出器（`sse-stream-response!` / `sse-write-event!` / `sse-write-comment!`，在 WASI `--world http` 实时分块刷写并在 Native `:tests` 原生累积验证）。
  - `calcit.web.upstream`：围绕 `calcit:http/upstream@0.1.0` 的 7 方法闭合 REST 出站 HTTP 客户端（`UpstreamMethod` `:get` / `:post` / `:put` / `:delete` / `:patch` / `:head` / `:options`、具名白名单配置 `UpstreamConfig`、`request-upstream` / `get-upstream` / `post-upstream-json` / `put-upstream-json` / `patch-upstream-json` / `delete-upstream`、UTF-8/JSON 响应解码与 `UpstreamErr -> ApiError` 网关错误映射）。
  - `calcit.web.auth`：基于 `calcit.std` `0.8.0` 预构建零导入密码学组件（`calcit:std-crypto/ops@0.1.0`）的名义 `AuthPrincipal`、Argon2id 密码哈希与校验、HS256 / EdDSA（Ed25519）JWT 签发与常量时间验签、绑定 Cookie 名称为 AAD 的 ChaCha20-Poly1305 会话令牌密封与解密、无状态短生命周期 AEAD 二维码登录令牌（`issue-qr-login-token` / `verify-qr-login-token`，绑定独立 AAD 与 `qr_login` 用途声明），以及 Cron / 内部 Webhook 常量时间共享密钥校验。
  - `calcit.web.auth-routes`：基于 `calcit.web.auth`、`calcit.web.http` 与 `calcit.web.router` 的可复用完整认证与扫码登录路由构造器（名义 `AuthUserRecord`、`AuthRoutesConfig`、`default-auth-routes-config`、`auth-user->public-json`、`normalize-username`、`validate-password`、`make-auth-routes`），一次性装配 `POST /api/auth/register`（常量时间邀请码门控、用户名/密码校验、Argon2id 哈希）、`POST /api/auth/login`、`POST /api/auth/logout`、`GET /api/auth/me`、`POST /api/auth/qr-token` 与 `POST /api/auth/qr-exchange`。
  - `calcit.web.router`：名义 `WebContext`、支持精确分段/`:param`/尾部 `*wildcard` 及自动 `405 Allow` / `404` 的 `Route` 路由器、`result-handler` 与 `authed-handler` `Result<HttpResponse, ApiError>` 处理器适配器（配合 `let?` 扁平化错误返回并自动附加 `request-id`）、内置前端错误上报路由 `client-error-route`（`POST /api/client-error`，限制 4 KiB 并以 `app=<host>-web`、`layer=frontend`、`msg=client_error` 落盘）、可组合中间件管线（CORS、安全响应头、Bearer JWT、加密 Cookie 会话、双模认证、角色守卫、Cron 密钥守卫）与顶层 `serve-http` WASI HTTP 适配器（`X-Request-Id` 传播与安全生成、`monotonic-time-ms` 耗时统计、带 `app` / `host` / `layer=backend` 与按状态码分级的结构化 JSON 访问日志）。
- **非职责**：
  - 不捆绑特定 SQL / KV 数据库 schema 或业务 ORM（数据库导入由宿主应用按 `calcit:db/sql@0.1.0`、`calcit:db/kv@0.1.0` 或 Spin SDK WIT 接口显式声明）。
  - 不包含前端视图模板引擎或浏览器 DOM/JS FFI（前端投影继续由 Respo / Calcium Workflow 承担）。
- **上游契约与 Source of Truth**：
  - 编译器与核心名义类型（`HttpRequest`、`HttpResponse`、`HttpHeader`、`HttpBody`、`HttpMethod`、`HttpStreamWriter`、`JsonValue`、`Buffer`）：[`calcit-lang/calcit`](https://github.com/calcit-lang/calcit) `>=0.80.6`。
  - 便携编码与密码学 WIT 组件（`calcit.std.encoding`、`calcit.std.crypto.wit`）：[`calcit-lang/calcit.std`](https://github.com/calcit.std) `0.8.0`。
  - 生态总索引参见 [calcit#549](https://github.com/calcit-lang/calcit/issues/549)。

## 兼容矩阵

| 运行目标 | 编译 / 运行入口 | 组件接线方式 | 状态 |
| --- | --- | --- | --- |
| WASI 0.2 HTTP（Spin `4.4+` / `wasmtime serve`） | `calcit calcit.cirru wasi --entry <http-entry> --world http -o app.wasm` | 自动静态组合 `calcit-std-crypto.wasm` 与可达的 `http-outgoing.wasm`，支持二进制 Multipart 上传与实时 SSE 流式刷写 | 已验证 |
| WASI 0.3 Command（`wasmtime run -S p3`） | `calcit calcit.cirru wasi -o test.wasm` | 自动发现并静态组合 `calcit-std-crypto.wasm` | 已验证 |
| Native CLI / 单元测试 | `calcit calcit.cirru test --require-match` | 零配置自动发现 `~/.config/calcit/modules/calcit_wasmtime/dylibs/libcalcit_wasmtime.*` 并内存回放 `HttpStreamWriter` | 已验证 |

## 安装

在项目的 `deps.cirru` 中添加依赖并执行 `caps --strict`：

```cirru.no-check
{} (:calcit-version |>=0.80.6)
  :version |0.1.0
  :dependencies $ {}
    |calcit-lang/calcit.std |0.8.0
    |calcit-lang/calcit.web |0.6.0
```

## 核心用法示例

### 1. 查询解析、分页、Cookie、MIME、ETag 条件响应、限流窗口与表单读取（`calcit.web.http`）

```cirru
ns doc.http-example $ :require
  calcit.web.http :refer $ PageParams check-rate-limit-window default-session-cookie-spec etag-matches? make-header mime-type-for-path ok-json parse-cookies parse-page-params parse-query query-first rate-limit-headers read-form-body read-json-body respond-with-etag set-cookie-header split-raw-path

let
    raw $ split-raw-path "|/api/tasks?q=%E4%BD%A0%E5%A5%BD+WASI&page=2&limit=200"
    clean-path $ .unwrap-or (.get raw 0) |/
    raw-query $ .unwrap-or (.get raw 1) |
  assert= |/api/tasks clean-path
  match (parse-query raw-query)
    (:err e) (raise e)
    (:ok q)
      do
        assert= (Some "|你好 WASI") (query-first q |q)
        assert= (Result :ok (PageParams :page 2 :limit 50 :offset 50)) (parse-page-params q 20 50)

let
    req $ HttpRequest :method (HttpMethod :post) :path |/api/items :headers ([] (make-header |Cookie "|cw_session=abc; theme=dark") (make-header |If-None-Match "|W/\"v1\"")) :body (HttpBody :text "|{\"title\":\"ship\"}")
    form-req $ HttpRequest :method (HttpMethod :post) :path |/api/form :headers ([] (make-header |Content-Type "|application/x-www-form-urlencoded; charset=utf-8")) :body (HttpBody :text "|name=%E4%BD%A0%E5%A5%BD+Calcit&tag=wasi")
    cookies $ parse-cookies req
    cookie-hdr $ set-cookie-header |cw_session |sealed-token (default-session-cookie-spec)
    resp $ ok-json (JsonValue :object ({} (|ok (JsonValue :bool true))))
    etag-304 $ respond-with-etag req |v1 (mime-type-for-path |/assets/app.mjs) (HttpBody :text "|export default 1;") ([])
    rl $ check-rate-limit-window None 10000 60000 (assert-type 10 UInt32)
  assert= (Some |abc) (.get cookies |cw_session)
  assert= true (etag-matches? req |v1)
  assert= "|text/javascript; charset=utf-8" (mime-type-for-path |/assets/app.mjs)
  assert= |application/wasm (mime-type-for-path |/pkg/core.wasm)
  assert= 304 (:status etag-304)
  assert= true (:allowed rl)
  assert= 3 (.len (rate-limit-headers rl))
  assert= |Set-Cookie (:name cookie-hdr)
  assert= 200 (:status resp)
  assert= true (.ok? (read-json-body req 1024))
  assert= true (.ok? (read-form-body form-req 1024))
```

### 2. 二进制安全 `multipart/form-data` 解析（`calcit.web.multipart`）

`calcit.web.multipart` 直接在 `Buffer` 层执行字节对齐扫描，完整保留 `0x00`、`0xFF`、PNG 等任意非 UTF-8 原始字节，同时支持引号/无引号 `boundary`、同名多文件提取以及 `415` / `413` / `400` 边界检查：

```cirru
ns doc.multipart-example $ :require
  calcit.web.http :refer $ make-header
  calcit.web.multipart :refer $ extract-multipart-boundary find-part find-parts part-text read-multipart-body

assert= (Result :ok |gc0p4Jq0M2Yt08jU534c0p)
  extract-multipart-boundary "|Multipart/Form-Data; boundary=\"gc0p4Jq0M2Yt08jU534c0p\""

let
    req $ HttpRequest :method (HttpMethod :post) :path |/api/upload :headers ([] (make-header |Content-Type "|multipart/form-data; boundary=demo-b1")) :body $ HttpBody :text "|--demo-b1\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n你好 Multipart\r\n--demo-b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--demo-b1--\r\n"
  match (read-multipart-body req 4096 (assert-type 8 UInt32))
    (:err err) (raise (:message err))
    (:ok parts)
      do
        assert= 2 (.len parts)
        assert= 1 (.len (find-parts parts |file))
        match (find-part parts |title)
          (:none) (raise "|missing title")
          (:some tp)
            assert= (Result :ok "|你好 Multipart") (part-text tp)
```

### 3. Server-Sent Events（SSE）流式响应（`calcit.web.sse`）

`calcit.web.sse` 对 `:event` 与 `:id` 执行严格的 CR/LF 注入拦截，自动将多行 `:data` 拆分为符合 WHATWG 规范的 `data: ` 行，并通过 `sse-stream-response!` 在 WASI `--world http` 实时分块刷写、在 Native `:tests` 内存累积验证：

```cirru
ns doc.sse-example $ :require
  calcit.web.sse :refer $ format-sse-comment format-sse-frame sse-event sse-named sse-stream-response! sse-write-comment! sse-write-event!

assert= "|: keepalive\n\n" (format-sse-comment |keepalive)
assert= (Result :ok "|event: patch\ndata: {\"a\":1}\ndata: {\"b\":2}\n\n") (format-sse-frame (sse-named |patch "|{\"a\":1}\n{\"b\":2}"))

let
    res $ sse-stream-response! ([]) $ fn (writer)
      match (sse-write-comment! writer |keepalive)
        (:err err) (Result :err err)
        (:ok _)
          sse-write-event! writer $ sse-event (Some |ready) (Some |evt-1) (Some (assert-type 3000 UInt32)) "|{\"ok\":true}"
  assert= true (.ok? res)
```

### 4. 全 REST 受控出站客户端（`calcit.web.upstream`）

`calcit.web.upstream` 封装 `calcit:http/upstream@0.1.0` 的 7 种 REST 方法与具名上游白名单（宿主通过环境变量 `CALCIT_HTTP_UPSTREAMS=billing=https://api.example.com` 授权）：

```cirru
ns doc.upstream-example $ :require
  calcit.web.upstream :refer $ UpstreamErr UpstreamMethod UpstreamResp default-upstream-config format-upstream-error make-upstream-header upstream-err->api-error upstream-resp-json with-upstream-bearer

let
    cfg $ with-upstream-bearer (default-upstream-config |billing) |svc-jwt-token
    resp $ UpstreamResp :body (.to-utf8-bytes "|{\"paid\":true}") :headers ([] (make-upstream-header |Content-Type |application/json)) :status (assert-type 200 UInt16)
  assert= |billing (:upstream cfg)
  assert= 7 (.len ([] (UpstreamMethod :get) (UpstreamMethod :post) (UpstreamMethod :put) (UpstreamMethod :delete) (UpstreamMethod :patch) (UpstreamMethod :head) (UpstreamMethod :options)))
  assert= true (.ok? (upstream-resp-json resp))
  assert= 504 (:status (upstream-err->api-error (UpstreamErr :deadline)))
  assert= true (.includes? (format-upstream-error (UpstreamErr :capability-denied)) |CALCIT_HTTP_UPSTREAMS)
```

在 `--world http` 处理器中直接调用 `get-upstream`、`post-upstream-json`、`put-upstream-json`、`patch-upstream-json` 或 `delete-upstream` 发起有界请求：

```cirru.no-check
ns app.upstream-demo $ :require
  calcit.web.upstream :refer $ default-upstream-config post-upstream-json upstream-resp-json with-upstream-bearer

let
    billing $ with-upstream-bearer (default-upstream-config |billing) |token-xyz
    payload $ JsonValue :object $ {} (|amount (JsonValue :number 4200))
  match (post-upstream-json billing |/v1/charges ([]) payload)
    (:ok resp) (upstream-resp-json resp)
    (:err err) (Result :err (format-upstream-error err))
```

### 5. Argon2id、JWT（HS256 / EdDSA）、ChaCha20-Poly1305 会话、短生命周期 QR 登录令牌与 Cron 校验（`calcit.web.auth`）

`calcit.web.auth` 使用名义结构体 `AuthPrincipal` 统一表达认证主体，并在 ChaCha20-Poly1305 会话加密中自动把 Cookie 名称 UTF-8 字节绑定为 AEAD AAD，防止跨 Cookie 替换重放；`issue-qr-login-token` / `verify-qr-login-token` 复用同一 32 字节 AEAD 密钥与 URL-safe Base64 编码，并绑定独立 `calcit.web.qr_login` AAD 与 `p: "qr_login"` 用途声明，可直接拼入 `?qr_login=<token>` 并在无数据库前提下校验有效期（TTL 1..=600000ms）：

```cirru.no-check
ns app.auth-demo $ :require
  calcit.web.auth :refer $ AuthPrincipal hash-password verify-password sign-jwt-hs256 verify-jwt-hs256 sign-jwt-eddsa verify-jwt-eddsa seal-session open-session issue-qr-login-token verify-qr-login-token verify-shared-secret

let
    phc-res $ hash-password "|correct-horse-battery-staple"
  match phc-res
    (:ok phc) (verify-password "|correct-horse-battery-staple" phc)
    (:err err) (Result :err err)

let
    now $ floor (unix-time-ms)
    principal $ AuthPrincipal :subject |user-42 :roles ([] |user |admin) :issued-at-ms now :expires-at-ms (+ now 3600000) :session-id |sid-01
    jwt-key $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
    cookie-key $ .to-utf8-bytes |fedcba9876543210fedcba9876543210
  sign-jwt-hs256 jwt-key principal
  seal-session cookie-key |cw_session principal
  match (issue-qr-login-token cookie-key |user-42 now 120000)
    (:ok qr-token) (verify-qr-login-token cookie-key qr-token now)
    (:err err) (Result :err err)

verify-shared-secret |expected-cron-secret |provided-header-value
```

### 6. 路由匹配、扁平 `let?` 处理器适配器、可组合中间件与 WASI HTTP 服务入口（`calcit.web.router`）

`result-handler` 与 `authed-handler` 将 `Result<HttpResponse, ApiError>` 处理器适配为标准 `Route` 处理器，自动渲染错误信封并附加 `X-Request-Id`；配合 `calcit.web.http` 的 `require-json-object`、`json-req-*`/`json-opt-*` 与 `or-*` 辅助，可将深层嵌套 `match` 展平为单一 `let?` 管线：

```cirru
ns doc.router-example $ :require
  calcit.web.http :refer $ ApiError json-opt-int json-req-str ok-json or-not-found read-json-body require-json-object
  calcit.web.router :refer $ Route WebContext apply-middlewares authed-handler match-route-pattern result-handler route-param router-handler security-headers-middleware

assert= (Some ({} (|id |42))) (match-route-pattern |/api/tasks/:id |/api/tasks/42)
assert= (Some ({} (|filepath |docs/index.html))) (match-route-pattern |/static/*filepath |/static/docs/index.html)

let
    create-handler $ result-handler $ fn (ctx)
      fn-type $ Fn WebContext (-> (Result HttpResponse ApiError)) (:features :io)
      let?
          doc $ read-json-body (:request ctx) 4096
          obj $ require-json-object doc
          title $ json-req-str obj |title
          priority $ json-opt-int obj |priority 1
        Result :ok $ ok-json $ JsonValue :object $ {}
          |title (JsonValue :string title)
          |priority (JsonValue :number priority)
    routes $ []
      Route :method (HttpMethod :post) :pattern |/api/tasks :handler create-handler
      Route :method (HttpMethod :get) :pattern |/api/tasks/:id :handler $ authed-handler $ fn (ctx principal)
        fn-type $ Fn WebContext calcit.web.auth/AuthPrincipal (-> (Result HttpResponse ApiError)) (:features :io)
        let?
            id $ or-not-found (route-param ctx |id) "|task not found"
          Result :ok $ ok-json $ JsonValue :object $ {}
            |id (JsonValue :string id)
            |owner (JsonValue :string (:subject principal))
    app $ apply-middlewares ([] security-headers-middleware) (router-handler routes)
    req $ HttpRequest :method (HttpMethod :delete) :path |/api/tasks/42 :headers ([]) :body (HttpBody :empty)
    ctx $ WebContext :request req :method (:method req) :path |/api/tasks/42 :raw-query | :query ({}) :params ({}) :request-id |req-1 :principal None
    resp-405 $ app ctx
  assert= 405 (:status resp-405)
```

编译并在 Spin 或 `wasmtime serve` 下直接启动（内置 `/health` 条件 ETag、`POST /api/upload` 二进制 Multipart 上传、`/api/events` 实时 SSE、`/auth/login`、`/api/me` 与 `/_internal/cron/tick`）：

```bash
calcit calcit.cirru wasi --entry http-demo --world http -o app.wasm
spin up --from app.wasm --listen 127.0.0.1:3000
```

### 7. 可复用认证路由套件与前端错误上报（`calcit.web.auth-routes` + `client-error-route`）

使用 `make-auth-routes` 可一次性接入注册（支持邀请码门控）、登录、登出、`/api/auth/me` 与 AEAD 二维码扫码登录（`/api/auth/qr-token`、`/api/auth/qr-exchange`），配合 `client-error-route` 实现自建前后端分层日志：

```cirru.no-check
ns app.routes-demo $ :require
  calcit.web.auth-routes :refer $ AuthUserRecord default-auth-routes-config make-auth-routes
  calcit.web.router :refer $ Route client-error-route

let
    auth-cfg $ default-auth-routes-config jwt-secret session-key |app_session true invite-code
    auth-routes $ make-auth-routes auth-cfg find-user-by-username create-user
    routes $ .concat
      []
        Route :method (HttpMethod :get) :pattern |/health :handler health-handler
        client-error-route
      , auth-routes
  routes
```

## 验证与门禁

运行完整静态检查、100% 类型覆盖审计、WASI 0.3 `command` 回归、WASI 0.2 `http` 组件组合校验、Wasmtime 与 Spin 实时 Multipart + SSE 端到端冒烟测试以及 Native `calcit_wasmtime` 回归：

```bash
caps --strict
bash scripts/check-wasi.sh
```

单独运行常用检查命令：

```bash
calcit calcit.cirru edit format
calcit calcit.cirru --check-only --all-defs --include-tests --deny-migration-warnings
calcit calcit.cirru analyze weak-types --only coverage --summary-only
calcit calcit.cirru docs check-md README.md --dep ./ --failures-only
```

## 限制

- Native 模式执行 `calcit.web.auth` 的密码学函数依赖已安装的 `calcit_wasmtime` 宿主桥接动态库（`calcit >=0.80.6` 零配置自动发现 `~/.config/calcit/modules/calcit_wasmtime/dylibs/libcalcit_wasmtime.*`），而在 `calcit wasi` 编译产物中已静态组合无需任何外部动态库。
- `sse-stream-response!`、`sse-write-event!` 与 `sse-write-comment!` 在 WASI 目标下仅适用于 `calcit wasi --world http`，在开始流式回调前即提交响应头，后续外层中间件对返回 `HttpResponse` 追加的响应头不会回写到已提交的 WASI 响应流。
- `read-body-text`、`read-json-body`、`read-form-body` 与 `read-multipart-body` 面向已缓冲在 `HttpRequest` 中的有界请求体（WASI HTTP 预缓冲上限为 4 MiB），且 WASI 目标下单个 Multipart 二进制分段受 `try-parse-cirru-edn-as` 64 KiB 十六进制解码上限（约 32 KiB/分段）约束，超大流式上传应使用 `ReadableByteStream` 入口单独处理。
- 尾部通配路由 `*wildcard` 仅允许出现在路由模式的最后一个分段，且至少匹配一个非空路径分段。
- `bearer-or-cookie-auth-middleware` 内置对接 HS256 JWT 与 ChaCha20-Poly1305 Cookie；若服务统一采用非对称 EdDSA JWT，可在自定义认证中间件中组合 `extract-bearer-token` 与 `verify-jwt-eddsa`。
