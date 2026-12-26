# calcit.web

面向 WASI HTTP 0.2（Spin、`wasmtime serve`、wasmCloud）与 Native Wasmtime 桥接的纯 Static-Core Calcit Web、路由、可组合中间件、身份认证（Argon2id / JWT HS256 & EdDSA / ChaCha20-Poly1305 加密会话 Cookie）与 Cron 常量时间密钥守卫框架。

在 <a href="https://repo.calcit-lang.org/calcit-viewer/?repo=calcit-lang/calcit.web" target="_blank" rel="noopener noreferrer">Calcit Viewer</a> 中在线浏览 `calcit.cirru` 源码。

## 模块状态与契约边界

- **状态**：`production`（`0.1.0`，100% `full` 静态类型覆盖，零 `Dynamic`、零 `@calcit/procs`、零本地 Rust/C 编译步骤）。
- **职责**：
  - `calcit.web.http`：闭合名义 HTTP 请求/响应头工具、UTF-8 `%XX` 查询参数与分页解析、RFC 6265 Cookie 解析与 `Set-Cookie` 构造、标准 `ApiError` JSON 错误信封、ETag 条件响应与有界请求体读取（`413` / `400`）。
  - `calcit.web.auth`：基于 `calcit.std` `0.7.0` 预构建零导入密码学组件（`calcit:std-crypto/ops@0.1.0`）的名义 `AuthPrincipal`、Argon2id 密码哈希与校验、HS256 / EdDSA（Ed25519）JWT 签发与常量时间验签、绑定 Cookie 名称为 AAD 的 ChaCha20-Poly1305 会话令牌密封与解密，以及 Cron / 内部 Webhook 常量时间共享密钥校验。
  - `calcit.web.router`：名义 `WebContext`、支持精确分段/`:param`/尾部 `*wildcard` 及自动 `405 Allow` / `404` 的 `Route` 路由器、可组合中间件管线（CORS、安全响应头、Bearer JWT、加密 Cookie 会话、双模认证、角色守卫、Cron 密钥守卫）与顶层 `serve-http` WASI HTTP 适配器（`X-Request-Id` 传播与安全生成、`monotonic-time-ms` 耗时统计、结构化 JSON 访问日志）。
- **非职责**：
  - 不捆绑特定 SQL / KV 数据库 schema 或业务 ORM（数据库导入由宿主应用按 `calcit:db/sql@0.1.0`、`calcit:db/kv@0.1.0` 或 Spin SDK WIT 接口显式声明）。
  - 不包含前端视图模板引擎或浏览器 DOM/JS FFI（前端投影继续由 Respo / Calcium Workflow 承担）。
- **上游契约与 Source of Truth**：
  - 编译器与核心名义类型（`HttpRequest`、`HttpResponse`、`HttpHeader`、`HttpBody`、`HttpMethod`、`JsonValue`、`Buffer`）：[`calcit-lang/calcit`](https://github.com/calcit-lang/calcit) `>=0.80.5`。
  - 便携编码与密码学 WIT 组件（`calcit.std.encoding`、`calcit.std.crypto.wit`）：[`calcit-lang/calcit.std`](https://github.com/calcit-lang/calcit.std) `0.7.0`。
  - 生态总索引参见 [calcit#549](https://github.com/calcit-lang/calcit/issues/549)。

## 兼容矩阵

| 运行目标 | 编译 / 运行入口 | 密码学组件接线方式 | 状态 |
| --- | --- | --- | --- |
| WASI 0.2 HTTP（Spin `4.4+` / `wasmtime serve`） | `calcit calcit.cirru wasi --entry <http-entry> --world http -o app.wasm` | `calcit wasi` 自动发现并静态组合 `calcit-std-crypto.wasm` | 已验证 |
| WASI 0.3 Command（`wasmtime run -S p3`） | `calcit calcit.cirru wasi -o test.wasm` | `calcit wasi` 自动发现并静态组合 `calcit-std-crypto.wasm` | 已验证 |
| Native CLI / 单元测试 | `CALCIT_WASI_HOST_DYLIB=/path/to/libcalcit_wasmtime.dylib calcit calcit.cirru` | `calcit_wasmtime` 自动桥接 `:wasi-components` | 已验证 |

## 安装

在项目的 `deps.cirru` 中添加依赖并执行 `caps --strict`：

```cirru.no-check
{} (:calcit-version |>=0.80.5)
  :version |0.1.0
  :dependencies $ {}
    |calcit-lang/calcit.std |0.7.0
    |calcit-lang/calcit.web |0.1.0
```

## 核心用法示例

### 1. 查询解析、分页、Cookie 与标准 JSON 响应（`calcit.web.http`）

```cirru
ns doc.http-example $ :require
  calcit.web.http :refer $ PageParams default-session-cookie-spec etag-matches? header make-header ok-json parse-cookies parse-page-params parse-query query-first read-json-body set-cookie-header split-raw-path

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
    cookies $ parse-cookies req
    cookie-hdr $ set-cookie-header |cw_session |sealed-token (default-session-cookie-spec)
    resp $ ok-json (JsonValue :object ({} (|ok (JsonValue :bool true))))
  assert= (Some |abc) (.get cookies |cw_session)
  assert= true (etag-matches? req |v1)
  assert= |Set-Cookie (:name cookie-hdr)
  assert= 200 (:status resp)
  assert= true (.ok? (read-json-body req 1024))
```

### 2. Argon2id、JWT（HS256 / EdDSA）、ChaCha20-Poly1305 会话与 Cron 校验（`calcit.web.auth`）

`calcit.web.auth` 使用名义结构体 `AuthPrincipal` 统一表达认证主体，并在 ChaCha20-Poly1305 会话加密中自动把 Cookie 名称 UTF-8 字节绑定为 AEAD AAD，防止跨 Cookie 替换重放：

```cirru.no-check
ns app.auth-demo $ :require
  calcit.web.auth :refer $ AuthPrincipal hash-password verify-password sign-jwt-hs256 verify-jwt-hs256 sign-jwt-eddsa verify-jwt-eddsa seal-session open-session verify-shared-secret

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

verify-shared-secret |expected-cron-secret |provided-header-value
```

### 3. 路由匹配、可组合中间件与 WASI HTTP 服务入口（`calcit.web.router`）

```cirru
ns doc.router-example $ :require
  calcit.web.http :refer $ ok-json
  calcit.web.router :refer $ Route WebContext apply-middlewares match-route-pattern route-param router-handler security-headers-middleware

assert= (Some ({} (|id |42))) (match-route-pattern |/api/tasks/:id |/api/tasks/42)
assert= (Some ({} (|filepath |docs/index.html))) (match-route-pattern |/static/*filepath |/static/docs/index.html)

let
    routes $ []
      Route :method (HttpMethod :get) :pattern |/api/tasks/:id :handler $ fn (ctx)
        ok-json $ JsonValue :object $ {}
          |id (JsonValue :string (.unwrap-or (route-param ctx |id) |))
    app $ apply-middlewares ([] security-headers-middleware) (router-handler routes)
    req $ HttpRequest :method (HttpMethod :delete) :path |/api/tasks/42 :headers ([]) :body (HttpBody :empty)
    ctx $ WebContext :request req :method (:method req) :path |/api/tasks/42 :raw-query | :query ({}) :params ({}) :request-id |req-1 :principal None
    resp-405 $ app ctx
  assert= 405 (:status resp-405)
```

在 WASI HTTP 微服务入口中，直接将中间件栈与路由表交给 `serve-http`，导出 `Fn HttpRequest (-> (Result HttpResponse String)) (:features :io)`：

```cirru.no-check
defn handle-request (req)
  fn-type $ Fn HttpRequest (-> (Result HttpResponse String)) (:features :io)
  serve-http
    [] (cors-middleware (default-cors-config ([] "|https://app.example.com"))) security-headers-middleware
    my-routes
    , req
```

编译并在 Spin 或 `wasmtime serve` 下直接启动：

```bash
calcit calcit.cirru wasi --entry http-demo --world http -o app.wasm
spin up --from app.wasm --listen 127.0.0.1:3000
```

## 验证与门禁

运行完整静态检查、100% 类型覆盖审计、WASI 0.3 `command` 回归、WASI 0.2 `http` 组件组合校验、Native `calcit_wasmtime` 回归与 Spin 端到端冒烟测试：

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

- Native 模式执行 `calcit.web.auth` 的密码学函数依赖 `calcit_wasmtime` 宿主桥接动态库（通过环境变量 `CALCIT_WASI_HOST_DYLIB` 指定），而在 `calcit wasi` 编译产物中已静态组合无需任何外部动态库。
- `read-body-text` 与 `read-json-body` 面向已缓冲在 `HttpRequest` 中的有界请求体（WASI HTTP 预缓冲上限为 4 MiB），超大流式上传应使用 `ReadableByteStream` 入口单独处理。
- 尾部通配路由 `*wildcard` 仅允许出现在路由模式的最后一个分段，且至少匹配一个非空路径分段。
- `bearer-or-cookie-auth-middleware` 内置对接 HS256 JWT 与 ChaCha20-Poly1305 Cookie；若服务统一采用非对称 EdDSA JWT，可在自定义认证中间件中组合 `extract-bearer-token` 与 `verify-jwt-eddsa`。
