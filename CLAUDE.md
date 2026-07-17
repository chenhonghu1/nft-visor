# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 项目概述

`nftables-nat-rust` 是一个基于 nftables 的 Linux NAT 端口转发管理工具。它将人工编辑的配置(传统 CSV 风格或 TOML)翻译为 nftables 规则集,在配置或目标域名解析 IP 发生变化时自动重新应用,并提供一个可选的、基于 JWT 鉴权的 WebUI 用于编辑配置和查看实时规则。

这是一个**仅限 Linux 运行**的工具:守护进程会写入 `/proc/sys/net/ipv4/ip_forward`、调用 `/usr/sbin/nft`,WebUI 还会读取 `/lib/systemd/system/nat.service`。在 Windows(当前开发平台)上可以执行 `cargo build`/`cargo test` 验证逻辑,但无法运行任何一个二进制。

## 常用命令

```bash
cargo build --release                      # 构建两个二进制(workspace)
cargo build -p nat-cli --release           # 仅构建 nat 守护进程
cargo build -p nat-console --release       # 仅构建 WebUI

cargo test                                 # 运行 workspace 全部测试
cargo test -p nat-common                   # 仅测试某个 crate
cargo test -p nat-common test_validate_single_rule   # 运行单个测试
cargo test -p nat-cli redirect_build_tests           # 运行单个测试模块

cargo clippy --all-targets --all-features  # lint(见下文 lint 策略)

# 运行守护进程(仅 Linux,需先通过 setup.sh / setup-console.sh 安装)
nat /etc/nat.conf              # 传统配置模式
nat --toml /etc/nat.toml       # TOML 配置模式
nat-console -u <user> --password <pass> [--host 0.0.0.0] [-p 5533] [-c cert -k key] \
            [--toml-config /etc/nat.toml | --compatible-config /etc/nat.conf]
```

**依赖网络的测试**:`nat-cli/src/ip.rs` 中的测试会进行真实 DNS 解析(如 `www.google.com`),在没有网络时会失败或卡住。其余测试为纯逻辑测试,可在任意平台运行。

**发布**由 `.github/workflows/release.yml` 在向 `release`/`release/*` 分支推送时触发。它通过 `arloor/rust_musl_action`(zigbuild,目标 `x86_64-unknown-linux-gnu.2.17`)交叉编译静态 musl 二进制,并将 `nat`、`nat-console` 以及三个 `setup*.sh` 脚本上传到以 `v<workspace version>` 为标签的 GitHub Release。要发布新版本,只需修改根 `Cargo.toml` 中 `[workspace.package]` 的 `version`。

## Workspace 结构

Cargo workspace,Rust **edition 2024**(需要 Rust 1.85+),包含三个 crate:

- **`nat-common`** —— 共享库。拥有整个配置数据模型及其两套解析器。
- **`nat-cli`** —— 二进制 `nat`。NAT 守护进程:读取配置,在循环中构建并应用 nftables 脚本。
- **`nat-console`** —— 二进制 `nat-console`。基于 Axum 的 WebUI,用于编辑配置和查看实时规则。

### 配置模型(项目核心)

一切都围绕 `NftCell`(`nat-common/src/lib.rs`),这是一个带 tag 的枚举,变体为 `Single`、`Range`、`Redirect`、`Drop`(传统四类),以及 `Dnat`、`Snat`、`Accept`、`Raw`(进阶四类,**仅 TOML 支持**,用于路由器/网关场景):

- **TOML** 使用 `#[serde(tag = "type")]`,因此每个 `[[rules]]` 表会直接反序列化为对应变体(`type = "single"` → `Single`)。
- **传统格式** 是逗号分隔的行(`SINGLE,10443,443,example.com,tcp,ipv4`)。`NftCell::try_from(&str)` 负责解析;注释行/空行返回 `ParseError::Skip`。**传统格式表达力有限,只能表达 `Single`/`Range`/`Redirect`/`Drop`;`Dnat`/`Snat`/`Accept`/`Raw` 只在 TOML 中可用。**
- `NftCell` 的 `Display` 实现渲染的是**传统格式**(进阶变体渲染一段紧凑的只读摘要,仅用于日志和 nft `comment`)。
- `TomlConfig::validate()` / `NftCell::validate()` / `validate_legacy_config()` 负责校验约束(域名非空、端口范围有序、IP/CIDR 合法、Drop 至少含一个过滤条件、`Raw.family` 只能是 `ip`/`ip6`)。WebUI 在保存前调用它们,CLI 在每次循环迭代时调用。**新增校验请集中写在这里(`nat-common`),不要在两个二进制中重复实现。**

辅助类型:`IpVersion { V4, V6, All }`(`All` 优先 IPv4,无 IPv4 时回退 IPv6)、`Protocol { All, Tcp, Udp }`、`Chain { Input, Forward }`、`PortSpec`(单值/范围字符串/集合,`untagged`)、`IpSpec`(单值/集合)、`SnatTarget`(To/Masquerade)、`RawTable`(Filter/Nat)、`Policy`(Accept/Drop)。均有自定义 Serde 实现。

#### 进阶变体的设计要点

- **DNAT 与 SNAT 解耦**(与 `Single` 不同,不自动配 masquerade):`Dnat` 只写 PREROUTING(可选 OUTPUT 链处理本机发起流量);`Snat` 只写 POSTROUTING。需要双向 NAT 时,在 TOML 里同时声明 `Dnat` + `Snat`。
- **IP family 在构建时推断**,不存于变体上:`Dnat` 由 `to_ip` 决定;`Snat` 由 `target.to`/`src`/`dst` 推断;`Accept` 有 IP 条件按其 family、否则按 `ip_version`(`All` ⇒ 同时生成 v4+v6,与 `Drop` 一致)。
- **`Raw` 是逃生舱**:原样下发到 `self-nat`/`self-filter` 表(`family` 只能 `ip`/`ip6`,工具不创建 `inet` 表)。`Raw` 不把规则原文嵌入 `comment`(可能含引号),改用 `comment` 字段或默认 `raw`。
- **base chain 默认策略**:`TomlConfig.filter: FilterPolicy { input, forward }`(默认 `Accept`)。`build_new_script` 据此在 `self-filter` 的 INPUT/FORWARD 链上输出 `policy drop ;`。要复刻"默认拒绝"防火墙,把对应策略设为 `drop` 并配 `Accept` 放行规则(**注意:配错会锁死 SSH/远程连接**)。该策略经 `ParsedConfig.filter_policy` 从 `read_toml_config` 透传到 `build_new_script`。

### nat-cli:守护进程循环

`nat-cli/src/main.rs::handle_loop` 是该工具的核心:

1. 解析配置 → `Vec<RuntimeCell>`(`Rule(NftCell)` 或 `Comment`)。`RuntimeCell` 仅在运行时存在 —— 注释永远不会进入 TOML 模型。
2. `build_new_script` 写入 nftables 表的脚手架,然后对每个 cell 调用 `RuntimeCell::build()`(`config.rs` 中的 `NftCellBuilder` trait)追加规则。
3. **仅在生成的脚本字符串发生变化时才重新应用**(`if script != latest_script`)。配合 60 秒的循环(debug 构建为 5 秒),这正是工具自动检测配置编辑 *以及* 目标域名 IP 漂移的方式 —— `ip.rs` 中的 DNS 解析在每次迭代都会执行。
4. `prepare::check_and_prepare()` 在每次循环中运行,以修复 **Docker v28 兼容性**:Docker 会把 `ip/ip6 filter FORWARD` 链的默认策略设为 `drop`,此处将其重置为 `accept`,确保 NAT 正常工作。它通过类型化的 `NftablesEntry` 枚举解析 `nft -j list ruleset` 的输出。

规则生成逻辑位于 `nat-cli/src/config.rs` —— 请将 nftables 语法相关的细节集中在此处:

- NAT 规则 → 表 `ip self-nat` / `ip6 self-nat`,链 `PREROUTING`(dnat/redirect)+ `POSTROUTING`(snat/masquerade)。除非设置了环境变量 `nat_local_ip` / `nat_local_ipv6`(多网卡场景的自定义 SNAT),否则使用 `masquerade`。
- Drop 规则 → 表 `ip self-filter` / `ip6 self-filter`,链 `INPUT` / `FORWARD`。
- **IP family 在构建时推断,而非存储在 `Drop` 上**:带 `src_ip`/`dst_ip` 的 Drop 规则只在与该 IP 匹配的 family 中生成一条规则;只带端口的 Drop 规则会在*两个* family 中都生成规则。
- `Protocol::All` 渲染为 `meta l4proto { tcp, udp } th`(同时匹配 TCP 和 UDP)—— 这是不太直观的 nft 语法。
- `Single` 指向 `localhost`/`127.0.0.1`/`::1` 时会变成 `redirect to :port`,而不是 dnat。

### nat-console:WebUI

`nat-console/src/server.rs` 组装 Axum 路由。静态 HTML(`static/index.html`、`static/login.html`)通过 `include_str!` 嵌入二进制;`static/` 下的其他内容由 `ServeDir` 提供。鉴权是**混合模式**(`handlers.rs` 中的 `hybrid_auth_middleware`):既接受 `Authorization: Bearer <jwt>` 请求头,也接受 `token` cookie,这样同一个后端既能服务 SPA 又能服务 API/CSRF 流程。密码使用 bcrypt 哈希;登录后签发 JWT。

**配置格式探测**(`config.rs::get_config_info`):CLI 参数 `--toml-config`/`--compatible-config` 优先;否则读取 `/lib/systemd/system/nat.service` 中的 `ExecStart=` 行,并用 `Args::try_parse_from`(nat-common 的 clap 结构)**重新解析**它,从而发现守护进程实际使用的配置路径/格式。随后 WebUI 以该格式校验并保存回去 —— 它会拒绝格式不匹配的请求。实时规则通过调用 `nft list table {ip,ip6} {self-nat,self-filter}` 获取。

## 约定

- **Lint 策略**:`nat-cli/src/main.rs` 和 `config.rs` 带有 `#![deny(warnings)]`、`#![deny(clippy::unwrap_used)]`、`#![deny(clippy::expect_used)]`。不要在其中的非测试代码里引入 `.unwrap()`/`.expect()` —— 请使用 `?`、`map_err` 或显式 match。测试模块用 `#[allow(clippy::unwrap_used)]` 关闭该限制。
- **日志**通过 `nat_common::logger::init` 初始化,release 下设为 `error,<crate>=info`,debug 下设为 `info,<crate>=debug`;格式为 `timestamp LEVEL [module] message`。优先使用 `log::info!`/`log::error!`,而非 `println!`。
- **面向用户的字符串均为中文**(错误信息、WebUI 文案、README),新增提示信息时请保持一致。
- 依赖在根 `Cargo.toml` 的 `[workspace.dependencies]` 中统一声明,各 crate 通过 `.workspace = true` 引用 —— 新增共享依赖请加在那里。
- `.github/prompts/webui.prompt.md` 和 `.github/IMPLEMENTATION_SUMMARY.md` 记录了 WebUI 最初的设计意图。
