// Package readme renders the per-rule-set README published next to the
// generated artifacts, so a reader can tell which variants exist and copy the
// client configuration without looking up the syntax elsewhere.
package readme

import (
	"fmt"
	"strings"
)

// DefaultBaseURL is the raw URL prefix of the published artifacts.
const DefaultBaseURL = "https://raw.githubusercontent.com/ruleatlas/rules-out/master"

// Input describes one <platform>/<Set>/ output directory.
type Input struct {
	Platform string   // surge, clash, loon, quantumultx, adguard, singbox
	Set      string   // rule set name, used verbatim in file names
	BaseURL  string   // raw URL prefix without a trailing slash
	Policy   string   // policy or proxy group name
	Files    []string // files that actually exist in the directory
}

// Directory returns the published directory name for a platform.
func Directory(platform string) string {
	if platform == "quantumultx" {
		return "qx"
	}
	return platform
}

// Render returns the README for one rule-set directory. Variants that are
// absent are still documented, marked as not generated.
func Render(in Input) ([]byte, error) {
	in.BaseURL = strings.TrimSuffix(in.BaseURL, "/")
	if in.BaseURL == "" {
		in.BaseURL = DefaultBaseURL
	}
	if in.Policy == "" {
		in.Policy = "Proxy"
	}
	switch in.Platform {
	case "surge":
		return []byte(surgeDoc(in)), nil
	case "clash":
		return []byte(clashDoc(in)), nil
	case "loon":
		return []byte(loonDoc(in)), nil
	case "quantumultx":
		return []byte(quantumultXDoc(in)), nil
	case "adguard":
		return []byte(adguardDoc(in)), nil
	case "singbox":
		return []byte(singboxDoc(in)), nil
	}
	return nil, fmt.Errorf("unsupported platform %q", in.Platform)
}

// PlatformDoc returns the README for a platform root directory. It documents
// the supported configuration styles with <Name> as the rule-set placeholder.
func PlatformDoc(platform, baseURL, policy string) ([]byte, error) {
	baseURL = strings.TrimSuffix(baseURL, "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if policy == "" {
		policy = "Proxy"
	}
	prefix := baseURL + "/" + Directory(platform) + "/<Name>/"
	switch platform {
	case "surge":
		return []byte(surgePlatformDoc(prefix, policy)), nil
	case "clash":
		return []byte(clashPlatformDoc(prefix, policy)), nil
	case "loon":
		return []byte(loonPlatformDoc(prefix, policy)), nil
	case "quantumultx":
		return []byte(quantumultXPlatformDoc(prefix, policy)), nil
	case "adguard":
		return []byte(adguardPlatformDoc(prefix)), nil
	case "singbox":
		return []byte(singboxPlatformDoc(prefix, policy)), nil
	}
	return nil, fmt.Errorf("unsupported platform %q", platform)
}

func surgePlatformDoc(prefix, policy string) string {
	var b strings.Builder
	b.WriteString("# Surge\n\n")
	b.WriteString("配置方法一：全量单文件（推荐）\n\n")
	codeBlock(&b, "ini", "[Rule]\nRULE-SET,"+prefix+"<Name>_All.list,"+policy)
	b.WriteString("\n配置方法二：`.list` + `_Domain.list` 配对（域名走 `DOMAIN-SET`，加载更快）\n\n")
	codeBlock(&b, "ini", "[Rule]\n"+
		"RULE-SET,"+prefix+"<Name>.list,"+policy+"\n"+
		"DOMAIN-SET,"+prefix+"<Name>_Domain.list,"+policy)
	b.WriteString("\n需要按域名解析出的 IP 命中时，把 `_All.list` 换成 `_All_Resolve.list`。某个规则集实际有哪些文件，见 `surge/<Name>/README.md`。\n")
	return b.String()
}

func clashPlatformDoc(prefix, policy string) string {
	var b strings.Builder
	b.WriteString("# Clash\n\n")
	b.WriteString("配置方法一：`classical` rule-provider\n\n")
	codeBlock(&b, "yaml", "rule-providers:\n"+
		"  <name>:\n"+
		"    type: http\n"+
		"    behavior: classical\n"+
		"    format: yaml\n"+
		"    url: "+prefix+"<Name>.yaml\n"+
		"    path: ./rules/<name>.yaml\n"+
		"    interval: 86400\n"+
		"\n"+
		"rules:\n"+
		"  - RULE-SET,<name>,"+policy)
	b.WriteString("\n把 `<Name>` 换成规则集名，`<name>` 换成小写标识；`behavior` 必须是 `classical`。\n")
	return b.String()
}

func loonPlatformDoc(prefix, policy string) string {
	var b strings.Builder
	b.WriteString("# Loon\n\n")
	b.WriteString("配置方法一：远端规则集\n\n")
	codeBlock(&b, "ini", "[Rule]\nRULE-SET,"+prefix+"<Name>.list,"+policy)
	b.WriteString("\n把 `<Name>` 换成规则集名，`" + policy + "` 换成策略组名。\n")
	return b.String()
}

func quantumultXPlatformDoc(prefix, policy string) string {
	var b strings.Builder
	b.WriteString("# Quantumult X\n\n")
	b.WriteString("配置方法一：`[filter_remote]`\n\n")
	codeBlock(&b, "ini", "[filter_remote]\n"+
		prefix+"<Name>.list, tag=<Name>, force-policy="+policy+", enabled=true")
	b.WriteString("\n把 `<Name>` 换成规则集名，`" + policy + "` 换成策略组名。\n")
	return b.String()
}

func adguardPlatformDoc(prefix string) string {
	var b strings.Builder
	b.WriteString("# AdGuard\n\n")
	b.WriteString("配置方法一：AdGuard Home（过滤器 → DNS 黑名单 → 添加黑名单 → 添加自定义列表）\n\n")
	codeBlock(&b, "text", prefix+"<Name>.txt")
	b.WriteString("\n配置方法二：AdGuard 应用（过滤器 → 自定义过滤器 → 添加 URL）\n\n")
	codeBlock(&b, "text", prefix+"<Name>.txt")
	b.WriteString("\n这是 DNS 拦截清单，不是代理分流规则。\n")
	return b.String()
}

func singboxPlatformDoc(prefix, policy string) string {
	remote := func(format, file string) string {
		return "{\n" +
			"  \"route\": {\n" +
			"    \"rule_set\": [\n" +
			"      {\n" +
			"        \"type\": \"remote\",\n" +
			"        \"tag\": \"<name>\",\n" +
			"        \"format\": \"" + format + "\",\n" +
			"        \"url\": \"" + prefix + "<Name>." + file + "\",\n" +
			"        \"download_detour\": \"direct\",\n" +
			"        \"update_interval\": \"24h\"\n" +
			"      }\n" +
			"    ],\n" +
			"    \"rules\": [\n" +
			"      { \"rule_set\": \"<name>\", \"outbound\": \"" + slugify(policy) + "\" }\n" +
			"    ]\n" +
			"  }\n" +
			"}"
	}
	var b strings.Builder
	b.WriteString("# sing-box\n\n")
	b.WriteString("配置方法一：远程 `.srs`（推荐）\n\n")
	codeBlock(&b, "json", remote("binary", "srs"))
	b.WriteString("\n配置方法二：远程 `.json`（可读源格式）\n\n")
	codeBlock(&b, "json", remote("source", "json"))
	b.WriteString("\n把 `<Name>` 换成规则集名，`<name>` 换成小写 tag。\n")
	return b.String()
}

func (in Input) has(name string) bool {
	for _, file := range in.Files {
		if file == name {
			return true
		}
	}
	return false
}

func (in Input) url(name string) string {
	return in.BaseURL + "/" + Directory(in.Platform) + "/" + in.Set + "/" + name
}

func displayName(platform string) string {
	switch platform {
	case "surge":
		return "Surge"
	case "clash":
		return "Clash"
	case "loon":
		return "Loon"
	case "quantumultx":
		return "Quantumult X"
	case "adguard":
		return "AdGuard"
	case "singbox":
		return "sing-box"
	}
	return platform
}

// slugify turns a set or policy name into a stable client-side identifier.
func slugify(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(value) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "rule-set"
	}
	return out
}

func begin(b *strings.Builder, in Input) {
	title := displayName(in.Platform)
	fmt.Fprintf(b, "# %s · %s\n\n", in.Set, title)
	fmt.Fprintf(b, "规则集 `%s` 的 %s 产物，以下配置可直接复制。文件由 [ruleatlas/rules](https://github.com/ruleatlas/rules) 自动生成，请勿手工修改。\n\n", in.Set, title)
}

func footer(b *strings.Builder) {
	b.WriteString("\n完整说明、规则类型与更新方式见 [rules-out 文档](../../README.md)。\n")
}

func codeBlock(b *strings.Builder, lang, body string) {
	b.WriteString("```")
	b.WriteString(lang)
	b.WriteString("\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString("```\n")
}

func fileRow(b *strings.Builder, name string, exists bool, desc string) {
	status := "未生成"
	if exists {
		status = "已生成"
	}
	fmt.Fprintf(b, "| `%s` | %s | %s |\n", name, status, desc)
}

func surgeDoc(in Input) string {
	var b strings.Builder
	begin(&b, in)

	name := in.Set
	list, resolve := name+".list", name+"_Resolve.list"
	all, allResolve := name+"_All.list", name+"_All_Resolve.list"
	domain := name + "_Domain.list"
	hasList, hasResolve := in.has(list), in.has(resolve)
	hasAll, hasAllResolve := in.has(all), in.has(allResolve)
	hasDomain := in.has(domain)

	b.WriteString("## 文件\n\n")
	b.WriteString("| 文件 | 状态 | 说明 |\n| --- | --- | --- |\n")
	fileRow(&b, list, hasList, "非域名规则 + 单标签宽后缀；IP 规则带 `no-resolve`")
	fileRow(&b, resolve, hasResolve, "同 `.list`；IP 规则不带 `no-resolve`")
	fileRow(&b, all, hasAll, "全量（含所有域名）；IP 规则带 `no-resolve`")
	fileRow(&b, allResolve, hasAllResolve, "全量；IP 规则不带 `no-resolve`")
	fileRow(&b, domain, hasDomain, "仅域名，供 `DOMAIN-SET` 使用")
	b.WriteString("\n未生成表示该变体没有规则，不会生成空文件。\n\n")

	b.WriteString("## 推荐配置\n\n")
	switch {
	case hasList && hasDomain:
		fmt.Fprintf(&b, "`%s` 只含非域名规则和单标签宽后缀，域名在 `%s` 中，两条规则需要一起加载：\n\n", list, domain)
		codeBlock(&b, "ini", "[Rule]\n"+
			"RULE-SET,"+in.url(list)+","+in.Policy+"\n"+
			"DOMAIN-SET,"+in.url(domain)+","+in.Policy)
		if hasAll {
			b.WriteString("\n不想维护两条规则时，可改用自包含的全量文件：\n\n")
			codeBlock(&b, "ini", "[Rule]\nRULE-SET,"+in.url(all)+","+in.Policy)
		}
	case hasList:
		fmt.Fprintf(&b, "该规则集没有域名规则，`%s` 不存在；加载 `%s` 即可：\n\n", domain, list)
		codeBlock(&b, "ini", "[Rule]\nRULE-SET,"+in.url(list)+","+in.Policy)
	case hasAll:
		b.WriteString("该规则集没有非域名规则，直接加载全量文件即可：\n\n")
		codeBlock(&b, "ini", "[Rule]\nRULE-SET,"+in.url(all)+","+in.Policy)
		if hasDomain {
			b.WriteString("\n也可以改用加载更快的 `DOMAIN-SET`（只含域名）：\n\n")
			codeBlock(&b, "ini", "[Rule]\nDOMAIN-SET,"+in.url(domain)+","+in.Policy)
		}
	case hasDomain:
		codeBlock(&b, "ini", "[Rule]\nDOMAIN-SET,"+in.url(domain)+","+in.Policy)
	}

	b.WriteString("\n## 说明\n\n")
	b.WriteString("- 默认变体的 IP 规则带 `no-resolve`，不会为了匹配网段解析域名；需要按解析后的 IP 命中时，改用 `_Resolve` 变体。\n")
	if hasDomain {
		b.WriteString("- `_Domain.list` 只能用于 `DOMAIN-SET`，不能用于 `RULE-SET`。\n")
	}
	if hasList && hasDomain {
		fmt.Fprintf(&b, "- 不要只加载 `%s`，否则精确域名和多级后缀不会生效。\n", list)
	}
	footer(&b)
	return b.String()
}

func clashDoc(in Input) string {
	var b strings.Builder
	begin(&b, in)

	file := in.Set + ".yaml"
	slug := slugify(in.Set)
	b.WriteString("## 文件\n\n")
	fmt.Fprintf(&b, "- `%s`：`classical` rule-provider，域名与 IP 混合规则；IP 规则带 `no-resolve`。\n\n", file)

	b.WriteString("## 配置\n\n")
	codeBlock(&b, "yaml", "rule-providers:\n"+
		"  "+slug+":\n"+
		"    type: http\n"+
		"    behavior: classical\n"+
		"    format: yaml\n"+
		"    url: "+in.url(file)+"\n"+
		"    path: ./rules/"+slug+".yaml\n"+
		"    interval: 86400\n"+
		"\n"+
		"rules:\n"+
		"  - RULE-SET,"+slug+","+in.Policy)

	b.WriteString("\n## 说明\n\n")
	b.WriteString("- `behavior` 必须是 `classical`，不能改成 `domain` 或 `ipcidr`，否则混合规则无法解析。\n")
	b.WriteString("- `URL-REGEX`、`USER-AGENT`、`AND` 不会出现在文件中。\n")
	fmt.Fprintf(&b, "- `%s` 是策略组名，按需替换；provider 名称 `%s` 可自行修改，但要与 `rules` 中的引用保持一致。\n", in.Policy, slug)
	footer(&b)
	return b.String()
}

func loonDoc(in Input) string {
	var b strings.Builder
	begin(&b, in)

	file := in.Set + ".list"
	b.WriteString("## 文件\n\n")
	fmt.Fprintf(&b, "- `%s`：远端规则列表，每行 `TYPE,value`；策略由 `RULE-SET` 行指定，IP 规则带 `no-resolve`。\n\n", file)

	b.WriteString("## 配置\n\n")
	codeBlock(&b, "ini", "[Rule]\nRULE-SET,"+in.url(file)+","+in.Policy)

	b.WriteString("\n## 说明\n\n")
	b.WriteString("- `AND` 规则不会出现在文件中。\n")
	b.WriteString("- IP 规则带 `no-resolve`，不会为了匹配网段解析域名。\n")
	fmt.Fprintf(&b, "- `%s` 是策略组名，按需替换。\n", in.Policy)
	footer(&b)
	return b.String()
}

func quantumultXDoc(in Input) string {
	var b strings.Builder
	begin(&b, in)

	file := in.Set + ".list"
	b.WriteString("## 文件\n\n")
	fmt.Fprintf(&b, "- `%s`：每行自带策略列（默认 `%s`），通过 `[filter_remote]` 引入。\n\n", file, in.Policy)

	b.WriteString("## 配置\n\n")
	codeBlock(&b, "ini", "[filter_remote]\n"+
		in.url(file)+", tag="+in.Set+", force-policy="+in.Policy+", enabled=true")

	b.WriteString("\n## 说明\n\n")
	fmt.Fprintf(&b, "- 文件里的策略名是 `%s`，本地必须有同名策略（如 `[policy]` 中的 `static=%s`），或用 `force-policy` 覆盖。\n", in.Policy, in.Policy)
	b.WriteString("- 规则类型使用 QX 写法：`HOST`、`HOST-SUFFIX`、`HOST-KEYWORD`、`IP-CIDR`、`IP6-CIDR`、`URL-REGEX`、`USER-AGENT`。\n")
	b.WriteString("- `IP-ASN`、`PROCESS-NAME`、`AND` 不会出现在文件中；IP 规则带 `no-resolve`。\n")
	footer(&b)
	return b.String()
}

func adguardDoc(in Input) string {
	var b strings.Builder
	begin(&b, in)

	file := in.Set + ".txt"
	b.WriteString("## 文件\n\n")
	fmt.Fprintf(&b, "- `%s`：`||domain^` 形式的 DNS 拦截清单，只包含域名规则。\n\n", file)

	b.WriteString("## 用法\n\n")
	b.WriteString("- **AdGuard Home**：过滤器 → DNS 黑名单 → 添加黑名单 → 添加自定义列表，填入：\n\n")
	codeBlock(&b, "text", in.url(file))
	b.WriteString("\n- **AdGuard 应用**：过滤器 → 自定义过滤器 → 添加 URL，填入上面的地址。\n")

	b.WriteString("\n## 注意\n\n")
	b.WriteString("- 这是 DNS 拦截清单，不是代理分流规则：命中的域名会被直接阻止，没有策略或出口可以选择。\n")
	b.WriteString("- 只导出 `DOMAIN` / `DOMAIN-SUFFIX`，IP、URL、UA 等规则会被丢弃。\n")
	b.WriteString("- 只适合广告、追踪、恶意域名类规则集，不要用于需要走代理的规则集。\n")
	footer(&b)
	return b.String()
}

func singboxDoc(in Input) string {
	var b strings.Builder
	begin(&b, in)

	jsonFile, srsFile := in.Set+".json", in.Set+".srs"
	hasJSON, hasSRS := in.has(jsonFile), in.has(srsFile)
	b.WriteString("## 文件\n\n")
	if hasSRS {
		fmt.Fprintf(&b, "- `%s`：二进制 rule-set，体积小、加载快，推荐。\n", srsFile)
	}
	if hasJSON {
		fmt.Fprintf(&b, "- `%s`：可读的 source rule-set，便于查看内容。\n", jsonFile)
	}

	file, format := jsonFile, "source"
	if hasSRS {
		file, format = srsFile, "binary"
	}
	tag := slugify(in.Set)
	outbound := slugify(in.Policy)

	b.WriteString("\n## 配置\n\n")
	codeBlock(&b, "json", "{\n"+
		"  \"route\": {\n"+
		"    \"rule_set\": [\n"+
		"      {\n"+
		"        \"type\": \"remote\",\n"+
		"        \"tag\": \""+tag+"\",\n"+
		"        \"format\": \""+format+"\",\n"+
		"        \"url\": \""+in.url(file)+"\",\n"+
		"        \"download_detour\": \"direct\",\n"+
		"        \"update_interval\": \"24h\"\n"+
		"      }\n"+
		"    ],\n"+
		"    \"rules\": [\n"+
		"      { \"rule_set\": \""+tag+"\", \"outbound\": \""+outbound+"\" }\n"+
		"    ]\n"+
		"  }\n"+
		"}")

	b.WriteString("\n## 说明\n\n")
	if hasJSON && hasSRS {
		fmt.Fprintf(&b, "- 使用 JSON 版本时把 `format` 改为 `source`，URL 换成 `%s`。\n", jsonFile)
	}
	b.WriteString("- `.srs` 会把 IP 网段合并为更紧凑的等价前缀；`.json` 保留原始网段字符串。\n")
	b.WriteString("- `URL-REGEX`、`USER-AGENT`、`AND` 不会出现在文件中；支持 `process_name`。\n")
	b.WriteString("- sing-box 没有 `no-resolve`，IP 规则按解析后的目标地址匹配。\n")
	fmt.Fprintf(&b, "- `%s` 是出站名称，按需替换。\n", outbound)
	footer(&b)
	return b.String()
}
