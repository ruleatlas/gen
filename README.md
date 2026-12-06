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
```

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
