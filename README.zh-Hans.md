[English](./README.md) | [简体中文](#)

# KeyCordon

面向 LLM API 的密钥过滤反向代理。请求离开本机前，它把请求体里的 API key、令牌、私钥、
连接串密码替换成占位符（如 `<SECRET_GITHUB_TOKEN_76fff9b6>`）；响应返回客户端前再还原成原值，
SSE 流式响应同样支持。**上游模型始终看不到原始密钥，客户端照常拿到可执行的结果。**

```text
Claude Code / Codex / 任何 SDK
        │
        ▼
  KeyCordon :8318     替换密钥 → 转发
        │
        ▼
  CLIProxyAPI :8317   任意 OpenAI / Anthropic / Gemini 兼容上游
        │
        ▼
  各家模型
```

## 特性

| | |
|---|---|
| **检测** | 以 Go 库形式引用 [betterleaks](https://github.com/betterleaks/betterleaks) v2，不复制其代码。默认规则之外补充了环境变量赋值、无用户名连接串、无前缀随机串（熵 + token 比率 + 结构白名单）等场景 |
| **影响面小** | 只处理 27 个已登记的 AI 端点，其余请求字节级透传 |
| **不破坏前缀缓存** | 只按字节区间改写命中的字符串，其余字节不动；占位符由 HMAC 确定性生成，重启后不变 |
| **只用内存** | 映射只存在内存，重启即丢弃；唯一落盘的是主密钥（`0600`），它无法解出任何密钥 |
| **调用方隔离** | 按客户端凭据划分 vault，A 的占位符不能被 B 还原 |
| **失败方向安全** | 扫描出错时拒绝转发（fail-closed）；还原出错时原样透传，最坏情况是客户端看到占位符 |

## 快速开始

需要 Go 1.26+。

```sh
go build -o keycordon ./cmd/keycordon
keycordon serve -upstream http://127.0.0.1:8317 -listen 127.0.0.1:8318
```

客户端的 base URL 指向 `http://127.0.0.1:8318` 即可。也可以用配置文件（所有字段都可省略）：

```sh
keycordon serve -config keycordon.yaml
```

配置项与默认值见 [keycordon.example.yaml](keycordon.example.yaml)。

**其他命令**

```sh
keycordon scan FILE    # 离线预览某个文件会被改写成什么样（结果到 stdout，命统计到 stderr）
keycordon adapters     # 列出已加载的协议适配器
keycordon version
```

**健康检查**：`GET /_keycordon/healthz`，返回版本、规则哈希与主密钥指纹（不是主密钥本身）。

## 行为

| 情况 | 处理 |
|---|---|
| 未登记的路径 | 原样透传，不读 body、不改头 |
| 请求体压缩（gzip / deflate / br / zstd） | 解压后扫描，转发未压缩的 body；未知编码 415 |
| JSON 非法或嵌套过深 | 400，不转发 |
| 扫描超时或出错 | 503，**绝不转发未扫描的请求** |
| 响应还原出错 | 原样透传 |
| 思考内容 / 签名 | 请求侧冻结、响应侧不还原，避免签名校验失败 |
| WebSocket / Realtime | 默认 501，客户端回退到 HTTP；可配置透传 |
| 非回环监听且请求无凭据 | 401 |
| `mode: observe` | 只记日志、不改写，用于上线前评估误报 |
| 单个字符串超过 256 KiB | 切成 64 KiB 块、重叠 8 KiB 后并行扫描；含 PEM 等超长块时不切分 |

### 端点覆盖

27 个声明式适配器，覆盖 OpenAI Chat / Completions / Responses / Codex、Anthropic Messages、
Gemini / Vertex / Gemini CLI、Ollama，以及 embeddings、images、videos、audio、moderations、
rerank、LiteLLM decisions / systemone / extraction / OCR、Muse Code 等。
完整端点表见 [docs/design.md](docs/design.md) 附录 B。

**刻意不支持**：所有 WebSocket 升级与 Realtime 的 HTTP 控制端点。KeyCordon 明确返回 501 / 426，
让客户端回退到 HTTP，而不是静默放行未经扫描的流量。

自定义或覆盖适配器：在 `~/.config/keycordon/protocols/` 放 YAML，格式同
[内置适配器](internal/protocol/protocols/)；ID 相同则覆盖。

### 请求体大小限制

默认 `max_body_bytes: 8 MiB`、`max_decoded_bytes: 16 MiB`，超出返回 **413**。
这按「纯文本 2M token 上下文」定：JSON / 密集代码约 4.8 字节/token，英文约 4.0，中文约 1.5，
所以英文、中文与常规代码的 2M 请求都在 8 MiB 以内。

需要调大的几种情况：

| 症状 | 原因 | 建议 |
|---|---|---|
| 带图请求 413 | 模型按 tile 计价，图片 body 远大于它的 token 数（一张 4 MiB PNG 约 5.6 MiB） | `64MiB` / `128MiB` |
| 纯 JSON 或密集代码的 2M 请求 413 | 这类内容每 token 占 4.8 字节 | `16MiB` / `32MiB` |
| 只有压缩请求 413 | 解压后超了 | 只调 `max_decoded_bytes`，至少为 `max_body_bytes` 的两倍 |
| 大响应里仍有占位符 | 非流式响应超过 `max_response_bytes` 时不做还原 | 调 `max_response_bytes` |

**调大前先算内存**：峰值 ≈ `max_decoded_bytes` × 并发数。从 16 MiB 提到 128 MiB 是 8 倍，
100 并发从 1.6 GiB 变成 12.8 GiB。用容器内存上限约束，不要靠串行化请求。推导见
[docs/design.md](docs/design.md) §11.4。

## 日志

每个被过滤的请求打一行 `request filtered`：

| 字段 | 含义 |
|---|---|
| `replaced` / `rules` | 替换次数，按规则 ID 分组（`known` 表示命中已知密钥回扫） |
| `injected` / `inject` | 是否注入占位符说明；`inject` 给出原因 |
| `units` / `frozen` | 文本单元数（图片两侧分开计数）及命中历史缓存的数量 |
| `deduplicated_units` / `deduplicated_bytes` | 同一请求内复用检测结果的同前缀、同内容 JSON 文本数及其字节数，不含前缀和分块重叠 |
| `long_encoded_runs` / `long_encoded_bytes` / `largest_encoded_run_bytes` | 去重后、分块前待检测文本中连续至少 2,048 个标准 Base64 字符（含填充）的段数、总字节数、最大段长度。仅用于诊断，不据此跳过扫描。 |
| `body_bytes` / `decoded_bytes` | 请求体解压前 / 后大小 |
| `binary_units_skipped` / `binary_bytes_skipped` | JSON 中跳过的二进制片段数和编码字节数 |
| `chunks` / `scan_bytes` | 计划交给检测器的片段数和字节数，含上下文前缀、重叠和整段复查，不代表超时时已完成的工作量 |
| `largest_unit_bytes` / `largest_unit_path` | 未命中缓存的最大待检测文本长度及固定字段类别；未知字段只记 `other` |
| `scan_timeout_ms` | 配置的扫描时限（毫秒） |
| `read_ms` / `scan_ms` | 读取并解压的耗时 / 检测与改写的耗时 |

扫描失败时也会记录上述大小、计数和耗时，不记录原始路径、请求内容或自定义 JSON 字段名。
内置 `bare-random-token` 仅对 16–256 个候选 ASCII 字符及最多两个 `=` 做启发式检测。单遍定位保留了旧正则对更长字符串末尾的匹配行为。这不是所有凭据的长度上限；结构化规则、解码和已知值匹配仍处理完整输入。任意超长令牌未必有可识别前缀，仅命中尾部也不代表整条令牌已脱敏。
独立的二进制 Data URI 保持原有处理方式。对于 JSON 字符串中的裸 PNG Base64（须独占字段）或
混在文字、Markdown、HTML 中的 `data:image/png;base64,`，仅在载荷至少 4 KiB、结构和校验完整、
无附加元数据且解压在安全限额内时跳过图片片段。图片前后的文字仍要扫描。其他混合格式或无法验证的
片段走原检测流程，可能仍会超时。此功能不检查图片像素中的文字。

`inject` 的取值：`added`（本次注入）、`already_present`（请求体里已有 `[keycordon/1]`）、
`server_state`（Responses API 续接，说明已在服务端历史）、`not_needed`、`disabled`、
`no_target`、`no_place`、`empty_body`。

`replaced: 0` 的请求平时只打 debug 级；出现 `already_present`、`server_state`、`no_place` 这类
「本该注入却没注入」时会提升到 info，排查 `injected: false` 不必开 debug。

`log.usage: true` 时每个响应多打一行：

```json
{"msg":"upstream usage","caller":"ca1c2450e","adapter":"openai-chat","model":"gpt-4o",
 "input_tokens":2000,"cached_tokens":1920,"cache_miss":80,"output_tokens":51,"cache_hit":"96.000%"}
```

`cache_hit` 保留三位小数且**只截断不进位**：466432 / 466553 是 99.974%，四舍五入会写成 `100.0%`。
只有真正完全命中才输出 `100%`。`cache_miss` 是没被缓存服务的 token 数，用来核对命中率是否可信。

各家 `input_tokens` 口径不同，KeyCordon 先统一再计算：OpenAI 与 Gemini 的输入本来就含缓存；
Anthropic 的 `input_tokens` 只算未命中部分，所以会加上 `cache_read_input_tokens` 与
`cache_creation_input_tokens`。不做这一步，一个缓存良好的 Claude 请求会算出 266666%。

## 环境变量

下表列出 `keycordon serve` 支持的全部应用运行时变量。限制项和日志项的优先级为 **非空环境变量 > YAML > 默认值**。
空值或纯空白不覆盖原配置。限制项无效时拒绝启动，报错指出变量名，不回显变量值。以下设置不作用于嵌入式 SDK 或 CLIProxyAPI 原生插件。

| 环境变量 | YAML 配置项 | 默认值 | 用途和示例 |
|---|---|---|---|
| `KEYCORDON_SCAN_TIMEOUT` | `limits.scan_timeout` | `2s` | 单次请求的扫描与改写时限，不是上游响应超时。使用正的 Go 时长，如 `500ms`、`10s`、`1m`。 |
| `KEYCORDON_MAX_BODY_BYTES` | `limits.max_body_bytes` | `8MiB` | 解压前的请求体上限，超限返回 HTTP 413。 |
| `KEYCORDON_MAX_DECODED_BYTES` | `limits.max_decoded_bytes` | `16MiB` | 解码后的请求体上限，未压缩请求也受此限制，超限返回 HTTP 413。 |
| `KEYCORDON_MAX_RESPONSE_BYTES` | `limits.max_response_bytes` | `16MiB` | 非流式响应还原的缓冲上限，超限则原样透传，不还原占位符。 |
| `KEYCORDON_MAX_JSON_DEPTH` | `limits.max_json_depth` | `128` | 请求 JSON 的最大嵌套深度，整数且不小于 `8`。 |
| `KEYCORDON_LOG_LEVEL` | `log.level` | `info` | `debug`、`info`、`warn` 或 `error`，无效值回退到 `info`。 |
| `KEYCORDON_LOG_USAGE` | `log.usage` | `false` | `1`、`true`、`yes`、`on` 开启用量日志，不区分大小写；其他非空值关闭。 |
| `KEYCORDON_MASTER_KEY` | 变量名由 `vault.master_key_env` 指定 | 未设置 | 至少 32 字节的密钥，使用十六进制或 Base64 编码。`env` 模式必填，`file` 模式优先于文件，`process` 模式忽略。请安全注入，不要提交到仓库。 |

字节上限接受正整数，可直接填写字节数，或带 `B`、`KiB`、`MiB`、`GiB` 后缀，不区分大小写。
例如 `33554432` 与 `32MiB` 等价。若要放行同样大小的未压缩请求，解码上限不应低于原始上限。提高上限可能增加并发时的内存占用。

如果遇到 `detector: context deadline exceeded`（HTTP 503），建议先**只提高扫描时限**。
将以下内容合并到现有 Compose 服务，升级到包含此功能的镜像后重新创建容器：

```yaml
environment:
  KEYCORDON_SCAN_TIMEOUT: "10s"
```

**仅 cpa-gate 集成使用**：集成镜像还读取 `KEYCORDON_UPSTREAM`（未设置时使用 `CPA_MANAGEMENT_URL`）、
`KEYCORDON_ENABLED`（门户集成开关）、`KEYCORDON_URL`（展示给客户端的基址）和 `KEYCORDON_DEFAULT_ON`
（`0`/`false` 默认关闭，`1`/`true` 默认开启，`force` 强制开启）。启动脚本要求设置 `KEYCORDON_MASTER_KEY`。
独立运行 KeyCordon 时请用 `-upstream` 或 YAML 的 `upstream` 指定上游。

## 检测质量

`internal/detector/testdata/eval.json` 是回归评估集：每条用例是 agent 会发出的文本，带
「必须替换」与「必须原样保留」两组值。当前 **41 条用例，precision 1.000 / recall 1.000**，
CI 门槛均为 0.95。新增规则或调整 filter 时先加用例。

已用真实上游（小米 MiMo）跑通端到端场景，包括跨 SSE 事件还原、工具调用参数还原、多轮前缀
缓存、重启后占位符稳定、6 客户端并发隔离等。清单见 [docs/design.md](docs/design.md) 附录 A。

## 部署

**容器**（镜像约 24 MB，单静态二进制，非 root uid 10001）：

```sh
docker build -t keycordon:latest .
docker run -d -p 8318:8318 -v kcdata:/var/lib/keycordon \
  --add-host host.docker.internal:host-gateway \
  keycordon:latest serve -config /etc/keycordon/config.yaml \
    -upstream http://host.docker.internal:8317
```

主密钥、上游地址、调用方隔离、健康检查与升级注意事项见 [docker/README.md](docker/README.md)。

**发布产物**：

| 触发 | 镜像 | 二进制（软件包仓库） |
|---|---|---|
| 默认分支 push | `nightly` + `sha-<短哈希>`（仅 Docker Hub） | 7 个平台，目录 `nightly` |
| `vX.Y.Z` 标签 | `<版本>` + `<次版本>` + `latest`（两个仓库） | 7 个平台，目录 `<版本>` |

支持 linux/amd64、linux/arm64、darwin/amd64、darwin/arm64、windows/amd64、windows/386、
windows/arm64。发布在打标签后自动触发 cpa-gate 重建集成镜像。详见 [docker/README.md](docker/README.md)。

## 开发

```sh
go test ./...
go test -race ./...
./scripts/maintenance.sh     # 核对版本基线、跑全部断言、打印当前状态
```

发版：

```sh
git tag -a vX.Y.Z -F <版本说明>
git push origin vX.Y.Z
```

正式包上传后，GitLab 并行触发 cpa-gate 重建和插件补丁发布。两条下游流水线互不等待，各自向发布流水线报告结果。详见 [发布配置](docker/README.md#ci-变量)。

### 维护节奏

项目有三个会持续变化的外部依赖面，任何一项落后都会导致「以为保护了、其实没有」：
betterleaks 的规则集、AI 端点清单、同类实现的变更。

完整操作手册见 [docs/maintenance.md](docs/maintenance.md)：审查节奏、每步命令、判定标准、
审查记录表，以及每次都必须重新确认的核心不变量。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/design.md](docs/design.md) | 完整设计：请求管线、规则集、vault、前缀缓存可靠性、性能预算、边缘情况 |
| [docs/maintenance.md](docs/maintenance.md) | 定期审查手册与不变量清单 |
| [docs/magpie-review.md](docs/magpie-review.md) | 与同类工具 magpie 的对照、借鉴项与取舍 |
| [docker/README.md](docker/README.md) | 容器部署、CI 变量、镜像标签策略 |
| [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) | 第三方依赖与其许可证 |

## 许可证

[Apache License 2.0](LICENSE)。第三方依赖的许可证见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
名称与标识不随授权，Apache-2.0 第 6 条不授予商标使用权。
