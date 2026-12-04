# 第三方声明

keycordon 的二进制静态链接了下列 Go 模块。这张表按 `go list -deps ./cmd/keycordon`
的实际结果生成，只包含真正编译进二进制的代码；`go.sum` 里其余的模块只出现在
测试或上游未被引用的子包中，不构成再分发，故不列出。

| 模块 | 版本 | 许可证 |
|---|---|---|
| `github.com/andybalholm/brotli` | `v1.2.7` | MIT |
| `github.com/betterleaks/betterleaks/v2` | `v2.0.0-rc.16` | MIT |
| `github.com/dlclark/regexp2` | `v1.11.5` | MIT |
| `github.com/expr-lang/expr` | `v1.17.8` | MIT |
| `github.com/hashicorp/go-version` | `v1.7.0` | MPL-2.0 |
| `github.com/klauspost/compress` | `v1.19.2` | BSD-3-Clause |
| `github.com/mattn/go-isatty` | `v0.0.20` | MIT |
| `github.com/pelletier/go-toml/v2` | `v2.3.1` | MIT |
| `github.com/rrethy/ahocorasick` | `v1.0.0` | MIT |
| `go.yaml.in/yaml/v3` | `v3.0.5` | MIT |
| `golang.org/x/sync` | `v0.23.0` | BSD-3-Clause |
| `golang.org/x/sys` | `v0.50.0` | BSD-3-Clause |

## 宽松许可证（MIT / BSD-3-Clause）

这些许可证要求：再分发时保留原版权声明、许可证全文与免责声明。
各模块的完整许可证文本随其源码分发，也可从模块自身的仓库取得（见下表）。

| 模块 | 上游 |
|---|---|
| `github.com/andybalholm/brotli` | https://github.com/andybalholm/brotli |
| `github.com/betterleaks/betterleaks/v2` | https://github.com/betterleaks/betterleaks |
| `github.com/dlclark/regexp2` | https://github.com/dlclark/regexp2 |
| `github.com/expr-lang/expr` | https://github.com/expr-lang/expr |
| `github.com/hashicorp/go-version` | https://github.com/hashicorp/go-version |
| `github.com/klauspost/compress` | https://github.com/klauspost/compress |
| `github.com/mattn/go-isatty` | https://github.com/mattn/go-isatty |
| `github.com/pelletier/go-toml/v2` | https://github.com/pelletier/go-toml |
| `github.com/rrethy/ahocorasick` | https://github.com/rrethy/ahocorasick |
| `go.yaml.in/yaml/v3` | https://github.com/yaml/go-yaml |
| `golang.org/x/sync` | https://cs.opensource.google/go/x/sync |
| `golang.org/x/sys` | https://cs.opensource.google/go/x/sys |

## MPL-2.0：`hashicorp/go-version`

这是唯一非宽松许可证的依赖，用于比较规则文件里的 `minVersion`。

MPL-2.0 是**文件级** copyleft，义务限于被修改的文件本身：

- keycordon **没有修改** `go-version` 的任何源文件，因此无需公开任何修改。
- 它不要求 keycordon 本身改用 MPL-2.0，Apache-2.0 与 MPL-2.0 兼容。
- 需要履行的义务只有一条：告知接收者可从他处取得该依赖的源码。
  地址为 <https://github.com/hashicorp/go-version>，版本见上表。

如果将来确实需要给 `go-version` 打补丁，改动的那些文件必须以 MPL-2.0 公开，
并在此处注明改动内容。

## 未链接的依赖

`go.sum` 中还包含一些看起来敏感、实际未进入二进制的模块，记录在此以免误解：

- `github.com/betterleaks/go-re2`：RE2 的 CGO 绑定。二进制以
  `CGO_ENABLED=0` 构建，走 Go 标准库的 `regexp`，该模块未被链接。
- `go4.org`、`github.com/go-git/go-git`、`github.com/docker/cli`、
  `github.com/mholt/archives`、`cloud.google.com/go/*`：只在 betterleaks 的
  CLI 路径上，keycordon 只引用其 `config`、`scan`、`report` 三个包，未引入这些代码。

## 商标

keycordon 的名称与标识不随 Apache-2.0 授权。Apache-2.0 第 6 条明确
不授予商标使用权。
