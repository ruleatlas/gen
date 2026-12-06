# ruleatlas/gen

规则编译系统生成器，对应 `SPEC.md` v0.2.0。把异构的代理分流规则源汇聚成统一 IR，去重、收敛、组合后按各客户端语法输出。

## 架构

```
rules/sources/*.yaml ─┐
rules/sets/*.yaml    ─┼─> fetch(缓存/重试) ─> parse(7 种格式) ─> IR
rules/rules/*.list   ─┘                                        │
                                                              ▼
                                          normalize ─> compose(include/exclude)
                                                              │
                                                              ▼
                                    subsume(后缀收敛) ─> verify(守卫) ─> render(6 平台)
```

| 包 | 职责 |
| --- | --- |
| `internal/ir` | 规则类型、条目、规则集、来源标记 |
| `internal/parse` | surge / clash-yaml / clash-domain / v2fly / adblock / hosts / cidr |
| `internal/normalize` | 小写、域名校验、CIDR 规范化、`no-resolve` 剥离 |
| `internal/subsume` | `O(n × labels)` 的精确域名与后缀收敛 |
| `internal/compose` | include / exclude 有向图展开、环检测、来源追踪 |
| `internal/fetch` | 并发下载、内容寻址缓存、重试、过期回退 |
| `internal/render` | Surge 五变体、Clash、Loon、Quantumult X、AdGuard、sing-box |
| `internal/verify` | 幂等、体积守卫、召回率、格式自检 |
| `internal/readme` | 为每个 `<平台>/<Set>/` 目录生成可直接复制配置的 README |
| `internal/match` | Surge 配置引用审计：解析 `RULE-SET`/`DOMAIN-SET`、与产物对账、生成推荐片段 |
| `internal/build` | 流水线编排 |

## 构建

```bash
go build -o bin/ruleg ./cmd/ruleg
# 或
make build
```

## 使用

```bash
# 全量构建（数据仓库默认当前目录，产物默认 ../rules-out）
ruleg build --rules-dir ../rules --out ../rules-out

# 单个规则集 / 单个平台
ruleg build --rules-dir ../rules --set China --platform surge

# 只验证不写文件
ruleg build --rules-dir ../rules --dry-run

# 源健康检查：默认检查 rules/vendor 下的 submodule 文件
ruleg check-sources --rules-dir ../rules
# 检查上游 URL（会走网络）
ruleg check-sources --rules-dir ../rules --remote

# 校验已有产物（格式、行尾、TOTAL 一致性）
ruleg verify --out ../rules-out

# 追踪一条规则的来源
ruleg explain --rules-dir ../rules --set China --rule baidu.com

# 审计 Surge 配置引用的规则集，与产物对账
ruleg match --config Surge.conf --out ../rules-out

# 也可以直接喂名字 / URL 列表（stdin 自动识别）
ruleg match --out ../rules-out < names.txt

# 输出推荐 [Rule] 片段（未配对/变体缺失会按推荐格式修正）
ruleg match --config Surge.conf --out ../rules-out --emit
```

`match` 支持完整 Surge 配置和纯列表两种输入，自动识别。引用里的 URL 只要包含 `<platform>/<Set>/<File>` 路径段就能命中（raw、jsDelivr、镜像站均可）。状态含义：

| 状态 | 含义 |
| --- | --- |
| `ok` | 集合和文件都存在 |
| `missing-set` | 产物里没有这个集合，会给出大小写/相似名建议 |
| `missing-file` | 集合存在但该变体没生成，会列出可用文件 |
| `invalid-usage` | `_Domain.list` 配了 `RULE-SET`，或 `DOMAIN-SET` 指向非 `_Domain` 文件 |
| `unpaired` | 只加载了 `<Name>.list`，没配 `<Name>_Domain.list`，域名规则不会生效 |
| `external` | 不是该平台的产物引用，默认跳过 |

有 `missing-*` / `invalid-usage` 时返回非零退出码；`--strict` 会把 `unpaired` 也算失败。`--json` 输出机器可读结果。

`--now` 可固定时间戳，便于复现逐字节一致输出。

## 源缓存

`rules` 仓库用 git submodule 把上游固定在 `rules/vendor/<repo>`。构建时优先读取本地文件，只有缺失时才回退到 HTTP：

```bash
git -C ../rules submodule update --init --recursive --depth 1
ruleg build --rules-dir ../rules --out ../rules-out
```

`--vendor DIR` 可覆盖默认的 `<rules-dir>/vendor`。`check-sources` 默认不联网；加 `--remote` 才请求上游。

## 输出命名（SPEC §10.1）

| 文件 | 内容 | IP 规则 |
| --- | --- | --- |
| `<Name>.list` | 非域名类型 + 单标签宽后缀 | 带 `no-resolve` |
| `<Name>_Resolve.list` | 同上 | 不带 `no-resolve` |
| `<Name>_All.list` | 全量 | 带 `no-resolve` |
| `<Name>_All_Resolve.list` | 全量 | 不带 `no-resolve` |
| `<Name>_Domain.list` | 仅域名，`.example.com` | — |
| `<Name>.json` | sing-box 源规则集 | 无 `no-resolve` 概念 |
| `<Name>.srs` | sing-box 二进制规则集（同 `rule-set compile`） | 无 `no-resolve` 概念 |

`_Resolve` 统一表示「允许客户端做 DNS 解析」，`_All` 表示「包含全部域名类型」。

某个变体没有任何规则时不生成该文件（例如纯域名集的 `<Name>.list` / `<Name>_Resolve.list`）。重新构建时，输出目录里遗留的旧空文件会被删除；若旧文件非空而本次变空，体积/召回守卫会保留旧文件并计入 `kept-old`。

## 目录 README

每个 `<out>/<平台>/<Set>/` 目录会生成一份 `README.md`，内容完全由本次实际写出的文件决定：

- 列出该平台所有变体以及「已生成 / 未生成」，避免再去翻目录确认文件是否存在；
- 给出该平台对应语法的可复制配置（Surge 的 `RULE-SET` + `DOMAIN-SET` 配对、Clash 的 `rule-providers`、Loon、Quantumult X、AdGuard、sing-box 等）；
- 说明该平台的限制，例如被丢弃的规则类型和 `no-resolve` 行为。

平台根目录 `<out>/<平台>/README.md` 另有一份通用说明，直接列出该平台的配置方法（如 Surge 的两种写法、sing-box 的 `.srs` / `.json`），用 `<Name>` 占位规则集名。

订阅地址默认使用 `https://raw.githubusercontent.com/ruleatlas/rules-out/master`，fork 或自建产物仓库时可用 `--base-url` 覆盖。目录内所有产物都消失时会删除遗留 README；`--dry-run` 不写任何 README。

## 关键约束

- 幂等：正文条目集合相同则跳过写入，时间戳一并保留。
- 不静默丢弃：平台不支持的规则计入 `dropped` 并在构建结束时汇总。
- `no-resolve` 独立字段，不参与 `Value`。
- 空响应阈值 1 字节（`data/figma` 仅 10 字节）。
- 字面 IP 的 `DOMAIN,10.10.34.34` 必须保留。
- 聚合集只展开子集的上游数据，绝不拉入子集产物。

## 测试

```bash
go test ./...
go test -run '^$' -bench . ./internal/subsume
```

## 发布

`goreleaser release --clean` 会为 `cmd/ruleg` 生成多平台二进制与 `checksums.txt`。`rules` 仓库 CI 通过 `go install github.com/ruleatlas/gen/cmd/ruleg@<version>` 拉取固定版本。
