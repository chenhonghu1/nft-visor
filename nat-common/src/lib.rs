use clap::Parser;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Display;
use std::num::ParseIntError;
use std::str::FromStr;

pub mod logger;

/// NAT CLI 命令行参数
#[derive(Parser, Debug, Clone)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// 配置文件路径
    #[arg(value_name = "CONFIG_FILE", help = "老版本配置文件")]
    pub compatible_config_file: Option<String>,
    #[arg(long, value_name = "TOML_CONFIG", help = "toml配置文件")]
    pub toml: Option<String>,
}

/// Legacy配置解析错误
#[derive(Debug)]
pub enum ParseError {
    /// 注释或空行，应跳过
    Skip,
    /// 解析错误
    InvalidFormat(String),
}

impl Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Skip => write!(f, "跳过（注释或空行）"),
            ParseError::InvalidFormat(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for ParseError {}

impl From<ParseIntError> for ParseError {
    fn from(e: ParseIntError) -> Self {
        ParseError::InvalidFormat(format!("端口解析失败: {}", e))
    }
}

// IP版本枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpVersion {
    V4,
    V6,
    #[default]
    All, // 优先IPv4，如果IPv4不可用则使用IPv6
}

impl Display for IpVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpVersion::V4 => write!(f, "ipv4"),
            IpVersion::V6 => write!(f, "ipv6"),
            IpVersion::All => write!(f, "all"),
        }
    }
}

impl From<String> for IpVersion {
    fn from(version: String) -> Self {
        match version.to_lowercase().as_str() {
            "ipv4" => IpVersion::V4,
            "ipv6" => IpVersion::V6,
            "all" => IpVersion::All,
            _ => IpVersion::All,
        }
    }
}

impl From<&str> for IpVersion {
    fn from(version: &str) -> Self {
        match version.to_lowercase().as_str() {
            "ipv4" => IpVersion::V4,
            "ipv6" => IpVersion::V6,
            "all" => IpVersion::All,
            _ => IpVersion::All,
        }
    }
}

impl Serialize for IpVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(IpVersion::from(s))
    }
}

// 协议枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protocol {
    #[default]
    All,
    Tcp,
    Udp,
}

// Drop链类型枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Chain {
    #[default]
    Input,
    Forward,
}

impl Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Chain::Input => write!(f, "input"),
            Chain::Forward => write!(f, "forward"),
        }
    }
}

impl From<String> for Chain {
    fn from(chain: String) -> Self {
        match chain.to_lowercase().as_str() {
            "input" => Chain::Input,
            "forward" => Chain::Forward,
            _ => Chain::Input,
        }
    }
}

impl From<&str> for Chain {
    fn from(chain: &str) -> Self {
        match chain.to_lowercase().as_str() {
            "input" => Chain::Input,
            "forward" => Chain::Forward,
            _ => Chain::Input,
        }
    }
}

impl Serialize for Chain {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Chain {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Chain::from(s))
    }
}

impl Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::All => write!(f, "all"),
            Protocol::Tcp => write!(f, "tcp"),
            Protocol::Udp => write!(f, "udp"),
        }
    }
}

impl From<String> for Protocol {
    fn from(protocol: String) -> Self {
        match protocol.to_lowercase().as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => Protocol::All,
        }
    }
}

impl From<&str> for Protocol {
    fn from(protocol: &str) -> Self {
        match protocol.to_lowercase().as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => Protocol::All,
        }
    }
}

impl From<Protocol> for String {
    fn from(protocol: Protocol) -> Self {
        protocol.to_string()
    }
}

impl Serialize for Protocol {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Protocol {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Protocol::from(s))
    }
}

// ============ 过滤链默认策略 ============
/// 过滤链（INPUT/FORWARD）的默认策略
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    #[default]
    Accept,
    Drop,
}

impl Display for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Policy::Accept => write!(f, "accept"),
            Policy::Drop => write!(f, "drop"),
        }
    }
}

/// self-filter 表中 INPUT/FORWARD 链的默认策略
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct FilterPolicy {
    /// INPUT 链默认策略
    #[serde(default)]
    pub input: Policy,
    /// FORWARD 链默认策略
    #[serde(default)]
    pub forward: Policy,
}

// ============ 端口 / IP 规格（支持单值、范围、集合） ============
/// 端口规格：单值 / 范围字符串("1000-2000") / 集合
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    /// 单端口，如 `9999`
    Single(u16),
    /// 端口集合，如 `[9999, 44480]`
    Set(Vec<u16>),
    /// 端口范围字符串，如 `"1000-2000"`
    Range(String),
}

impl Display for PortSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortSpec::Single(p) => write!(f, "{p}"),
            PortSpec::Range(r) => write!(f, "{r}"),
            PortSpec::Set(ports) => {
                write!(f, "{{ ")?;
                for (i, p) in ports.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{p}")?;
                }
                write!(f, " }}")
            }
        }
    }
}

/// IP/CIDR 规格：单值或集合
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IpSpec {
    /// 单个 IP 或 CIDR
    Single(String),
    /// IP/CIDR 集合
    Set(Vec<String>),
}

impl Display for IpSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpSpec::Single(s) => write!(f, "{s}"),
            IpSpec::Set(items) => {
                write!(f, "{{ ")?;
                for (i, s) in items.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{s}")?;
                }
                write!(f, " }}")
            }
        }
    }
}

/// SNAT 目标
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SnatTarget {
    /// `snat to <ip>`
    To {
        /// SNAT 目标 IP
        to: String,
    },
    /// `masquerade`
    Masquerade {
        /// 必须为 true
        masquerade: bool,
    },
}

impl Display for SnatTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnatTarget::To { to } => write!(f, "snat to {to}"),
            SnatTarget::Masquerade { .. } => write!(f, "masquerade"),
        }
    }
}

/// Raw 规则所属的表
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RawTable {
    /// self-filter 表
    Filter,
    /// self-nat 表
    Nat,
}

impl Display for RawTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RawTable::Filter => write!(f, "self-filter"),
            RawTable::Nat => write!(f, "self-nat"),
        }
    }
}

// TOML配置结构定义
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TomlConfig {
    /// 转发/过滤规则列表
    #[serde(default)]
    pub rules: Vec<NftCell>,
    /// self-filter 链的默认策略
    #[serde(default)]
    pub filter: FilterPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum NftCell {
    #[serde(rename = "single")]
    Single {
        #[serde(rename = "sport")]
        sport: u16,
        #[serde(rename = "dport")]
        dport: u16,
        #[serde(rename = "domain")]
        domain: String,
        #[serde(default)]
        protocol: Protocol,
        #[serde(default)]
        ip_version: IpVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(rename = "range")]
    Range {
        #[serde(rename = "port_start")]
        port_start: u16,
        #[serde(rename = "port_end")]
        port_end: u16,
        #[serde(rename = "domain")]
        domain: String,
        #[serde(default)]
        protocol: Protocol,
        #[serde(default)]
        ip_version: IpVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(rename = "redirect")]
    Redirect {
        #[serde(rename = "sport")]
        src_port: u16,
        #[serde(rename = "sport_end", skip_serializing_if = "Option::is_none")]
        src_port_end: Option<u16>,
        #[serde(rename = "dport")]
        dst_port: u16,
        #[serde(default)]
        protocol: Protocol,
        #[serde(default)]
        ip_version: IpVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(rename = "drop")]
    Drop {
        #[serde(default)]
        chain: Chain,
        #[serde(skip_serializing_if = "Option::is_none")]
        src_ip: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dst_ip: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        src_port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        src_port_end: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dst_port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dst_port_end: Option<u16>,
        #[serde(default)]
        protocol: Protocol,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    /// 目的地址转换（DNAT）—— 仅作用于 PREROUTING（可选 OUTPUT），不自动添加 SNAT
    #[serde(rename = "dnat")]
    Dnat {
        /// 入接口名（iifname），None 表示不限
        #[serde(default, skip_serializing_if = "Option::is_none")]
        iif: Option<String>,
        /// 匹配的目标地址（IP 或域名）
        #[serde(rename = "dst_ip")]
        dst_ip: String,
        /// 匹配的目标端口（单值/范围/集合），None 表示不限端口
        #[serde(rename = "dst_port", default, skip_serializing_if = "Option::is_none")]
        dst_port: Option<PortSpec>,
        /// DNAT 目标 IP
        #[serde(rename = "to_ip")]
        to_ip: String,
        /// DNAT 目标端口
        #[serde(rename = "to_port", default, skip_serializing_if = "Option::is_none")]
        to_port: Option<u16>,
        /// 是否同时在 OUTPUT 链添加（本机发起的流量）
        #[serde(default)]
        output: bool,
        #[serde(default)]
        protocol: Protocol,
        #[serde(default)]
        ip_version: IpVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    /// 源地址转换（SNAT）—— 仅作用于 POSTROUTING
    #[serde(rename = "snat")]
    Snat {
        /// 出接口名（oifname）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oif: Option<String>,
        /// 源地址匹配（IP/CIDR）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src: Option<String>,
        /// 目标地址匹配（IP/CIDR 或集合）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dst: Option<IpSpec>,
        /// 目标端口匹配
        #[serde(rename = "dst_port", default, skip_serializing_if = "Option::is_none")]
        dst_port: Option<PortSpec>,
        /// 源地址例外集合（ip saddr != { ... }）
        #[serde(rename = "src_not", default, skip_serializing_if = "Option::is_none")]
        src_not: Option<Vec<String>>,
        /// SNAT 目标
        target: SnatTarget,
        #[serde(default)]
        protocol: Protocol,
        #[serde(default)]
        ip_version: IpVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    /// 过滤放行（ACCEPT）—— 作用于 self-filter 的 INPUT/FORWARD 链
    #[serde(rename = "accept")]
    Accept {
        /// 链类型
        chain: Chain,
        /// 入接口名（iifname，"lo" 同样使用 iifname）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        iif: Option<String>,
        /// 出接口名（oifname）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oif: Option<String>,
        /// 连接状态匹配，如 ["established", "related"]
        #[serde(rename = "ct_state", default, skip_serializing_if = "Option::is_none")]
        ct_state: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src_ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dst_ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src_port: Option<PortSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dst_port: Option<PortSpec>,
        #[serde(default)]
        protocol: Protocol,
        #[serde(default)]
        ip_version: IpVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    /// 原始规则（逃生舱）—— 原样下发到 self-nat / self-filter 表
    #[serde(rename = "raw")]
    Raw {
        /// 所属表
        table: RawTable,
        /// 链名（如 "prerouting"、"input"）
        chain: String,
        /// 协议族："ip" 或 "ip6"
        family: String,
        /// 规则体原文（不含 `add rule ...` 前缀）
        rule: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
}

impl Display for NftCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NftCell::Single {
                sport,
                dport,
                domain,
                protocol,
                ip_version,
                ..
            } => write!(f, "SINGLE,{sport},{dport},{domain},{protocol},{ip_version}"),
            NftCell::Range {
                port_start,
                port_end,
                domain,
                protocol,
                ip_version,
                ..
            } => write!(
                f,
                "RANGE,{port_start},{port_end},{domain},{protocol},{ip_version}"
            ),
            NftCell::Redirect {
                src_port,
                src_port_end,
                dst_port,
                protocol,
                ip_version,
                ..
            } => {
                if let Some(end) = src_port_end {
                    write!(
                        f,
                        "REDIRECT,{src_port}-{end},{dst_port},{protocol},{ip_version}"
                    )
                } else {
                    write!(f, "REDIRECT,{src_port},{dst_port},{protocol},{ip_version}")
                }
            }
            NftCell::Drop {
                chain,
                src_ip,
                dst_ip,
                src_port,
                src_port_end,
                dst_port,
                dst_port_end,
                protocol,
                ..
            } => {
                let mut parts = vec![format!("DROP,{}", chain)];

                if let Some(ip) = src_ip {
                    parts.push(format!("src_ip={}", ip));
                }
                if let Some(ip) = dst_ip {
                    parts.push(format!("dst_ip={}", ip));
                }
                if let Some(port) = src_port {
                    if let Some(end) = src_port_end {
                        parts.push(format!("src_port={}-{}", port, end));
                    } else {
                        parts.push(format!("src_port={}", port));
                    }
                }
                if let Some(port) = dst_port {
                    if let Some(end) = dst_port_end {
                        parts.push(format!("dst_port={}-{}", port, end));
                    } else {
                        parts.push(format!("dst_port={}", port));
                    }
                }
                parts.push(format!("{}", protocol));

                write!(f, "{}", parts.join(","))
            }
            NftCell::Dnat {
                iif,
                dst_ip,
                dst_port,
                to_ip,
                to_port,
                output,
                ..
            } => {
                let iif_s = iif.as_deref().map(|i| format!("{i} ")).unwrap_or_default();
                let dp = dst_port.as_ref().map(|p| format!(":{p}")).unwrap_or_default();
                let tp = to_port.map(|p| format!(":{p}")).unwrap_or_default();
                let out = if *output { " (output)" } else { "" };
                write!(f, "DNAT {iif_s}{dst_ip}{dp} -> {to_ip}{tp}{out}")
            }
            NftCell::Snat {
                oif,
                src,
                dst,
                target,
                ..
            } => {
                let oif_s = oif.as_deref().map(|o| format!("{o} ")).unwrap_or_default();
                let src_s = src.as_deref().map(|s| format!("src {s} ")).unwrap_or_default();
                let dst_s = dst.as_ref().map(|d| format!("dst {d} ")).unwrap_or_default();
                write!(f, "SNAT {oif_s}{src_s}{dst_s}-> {target}")
            }
            NftCell::Accept {
                chain,
                iif,
                oif,
                ct_state,
                dst_port,
                ..
            } => {
                let iif_s = iif.as_deref().map(|i| format!("{i} ")).unwrap_or_default();
                let oif_s = oif.as_deref().map(|o| format!("{o} ")).unwrap_or_default();
                let st = ct_state.as_ref().map(|s| s.join(",")).unwrap_or_default();
                let dp = dst_port.as_ref().map(|p| format!(":{p}")).unwrap_or_default();
                write!(f, "ACCEPT {chain} {iif_s}{oif_s}{st}{dp}")
            }
            NftCell::Raw {
                table,
                chain,
                family,
                rule,
                ..
            } => {
                write!(f, "RAW {family} {table} {chain}: {rule}")
            }
        }
    }
}

impl TomlConfig {
    /// 验证配置是否合法
    pub fn validate(&self) -> Result<(), String> {
        for (idx, rule) in self.rules.iter().enumerate() {
            rule.validate()
                .map_err(|e| format!("规则 {} 验证失败: {}", idx + 1, e))?;
        }
        Ok(())
    }

    /// 从 TOML 字符串解析配置并验证
    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        let config: TomlConfig = toml::from_str(s).map_err(|e| format!("解析TOML失败: {}", e))?;
        config.validate()?;
        Ok(config)
    }

    /// 转换为 TOML 字符串
    pub fn to_toml_string(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| format!("序列化TOML失败: {}", e))
    }
}

impl TryFrom<&str> for NftCell {
    type Error = ParseError;

    /// 从legacy格式行解析NftCell
    /// 注释行和空行返回 Err(ParseError::Skip)
    /// 格式错误返回 Err(ParseError::InvalidFormat)
    fn try_from(line: &str) -> Result<Self, Self::Error> {
        let line = line.trim();

        // 处理注释和空行
        if line.is_empty() || line.starts_with('#') {
            return Err(ParseError::Skip);
        }

        let cells: Vec<&str> = line.split(',').collect();
        let rule_type = cells.first().map(|s| s.trim()).unwrap_or("");

        // 处理DROP类型
        if rule_type == "DROP" {
            if cells.len() < 3 {
                return Err(ParseError::InvalidFormat(format!(
                    "无效的过滤规则: {line}, DROP类型至少需要3个字段"
                )));
            }

            let chain: Chain = cells[1].trim().into();

            let mut src_ip: Option<String> = None;
            let mut dst_ip: Option<String> = None;
            let mut src_port: Option<u16> = None;
            let mut src_port_end: Option<u16> = None;
            let mut dst_port: Option<u16> = None;
            let mut dst_port_end: Option<u16> = None;
            let mut protocol = Protocol::All;

            // 解析key=value对和其他参数
            for cell in cells.iter().skip(2) {
                let cell = cell.trim();

                // 检查是否是协议
                if cell == "tcp" || cell == "udp" || cell == "all" {
                    protocol = cell.into();
                    continue;
                }

                // 解析key=value
                if let Some(eq_pos) = cell.find('=') {
                    let key = &cell[..eq_pos];
                    let value = &cell[eq_pos + 1..];

                    match key {
                        "src_ip" => src_ip = Some(value.to_string()),
                        "dst_ip" => dst_ip = Some(value.to_string()),
                        "src_port" => {
                            if value.contains('-') {
                                let parts: Vec<&str> = value.split('-').collect();
                                if parts.len() != 2 {
                                    return Err(ParseError::InvalidFormat(format!(
                                        "无效的端口范围格式: {value}"
                                    )));
                                }
                                src_port = Some(parts[0].parse::<u16>()?);
                                src_port_end = Some(parts[1].parse::<u16>()?);
                            } else {
                                src_port = Some(value.parse::<u16>()?);
                            }
                        }
                        "dst_port" => {
                            if value.contains('-') {
                                let parts: Vec<&str> = value.split('-').collect();
                                if parts.len() != 2 {
                                    return Err(ParseError::InvalidFormat(format!(
                                        "无效的端口范围格式: {value}"
                                    )));
                                }
                                dst_port = Some(parts[0].parse::<u16>()?);
                                dst_port_end = Some(parts[1].parse::<u16>()?);
                            } else {
                                dst_port = Some(value.parse::<u16>()?);
                            }
                        }
                        _ => {
                            return Err(ParseError::InvalidFormat(format!(
                                "未知的过滤参数: {key}"
                            )));
                        }
                    }
                }
            }

            return Ok(NftCell::Drop {
                chain,
                src_ip,
                dst_ip,
                src_port,
                src_port_end,
                dst_port,
                dst_port_end,
                protocol,
                comment: None,
            });
        }

        // 验证字段数量（对于非DROP类型）
        match rule_type {
            "REDIRECT" => {
                if cells.len() < 3 || cells.len() > 5 {
                    return Err(ParseError::InvalidFormat(format!(
                        "无效的配置行: {line}, REDIRECT类型需要3-5个字段"
                    )));
                }
            }
            "SINGLE" | "RANGE" => {
                if cells.len() < 4 || cells.len() > 6 {
                    return Err(ParseError::InvalidFormat(format!(
                        "无效的配置行: {line}, 字段数量不正确（需要4-6个字段）"
                    )));
                }
            }
            _ => {
                return Err(ParseError::InvalidFormat(format!(
                    "无效的转发规则类型: {}",
                    rule_type
                )));
            }
        }

        // 解析协议
        let protocol: Protocol = if rule_type == "REDIRECT" {
            if cells.len() >= 4 {
                cells[3].trim().into()
            } else {
                Protocol::All
            }
        } else if cells.len() >= 5 {
            cells[4].trim().into()
        } else {
            Protocol::All
        };

        // 解析IP版本
        let ip_version: IpVersion = if rule_type == "REDIRECT" {
            if cells.len() >= 5 {
                cells[4].trim().into()
            } else {
                IpVersion::V4 // 默认IPv4以保持向后兼容
            }
        } else if cells.len() >= 6 {
            cells[5].trim().into()
        } else {
            IpVersion::V4 // 默认IPv4以保持向后兼容
        };

        // 解析类型并创建NftCell
        match rule_type {
            "RANGE" => {
                let port_start = cells[1].trim().parse::<u16>()?;
                let port_end = cells[2].trim().parse::<u16>()?;

                Ok(NftCell::Range {
                    port_start,
                    port_end,
                    domain: cells[3].trim().to_string(),
                    protocol,
                    ip_version,
                    comment: None,
                })
            }
            "SINGLE" => {
                let sport = cells[1].trim().parse::<u16>()?;
                let dport = cells[2].trim().parse::<u16>()?;

                Ok(NftCell::Single {
                    sport,
                    dport,
                    domain: cells[3].trim().to_string(),
                    protocol,
                    ip_version,
                    comment: None,
                })
            }
            "REDIRECT" => {
                let port_field = cells[1].trim();
                let (src_port, src_port_end) = if port_field.contains('-') {
                    let parts: Vec<&str> = port_field.split('-').collect();
                    if parts.len() != 2 {
                        return Err(ParseError::InvalidFormat(format!(
                            "无效的端口范围格式: {port_field}，应为 start-end"
                        )));
                    }
                    let start = parts[0].trim().parse::<u16>()?;
                    let end = parts[1].trim().parse::<u16>()?;
                    (start, Some(end))
                } else {
                    (port_field.parse::<u16>()?, None)
                };

                let dst_port = cells[2].trim().parse::<u16>()?;

                Ok(NftCell::Redirect {
                    src_port,
                    src_port_end,
                    dst_port,
                    protocol,
                    ip_version,
                    comment: None,
                })
            }
            _ => Err(ParseError::InvalidFormat(format!(
                "无效的转发规则类型: {}",
                rule_type
            ))),
        }
    }
}

impl NftCell {
    /// 验证单个规则是否合法
    pub fn validate(&self) -> Result<(), String> {
        match self {
            NftCell::Single {
                sport,
                dport,
                domain,
                ..
            } => {
                if domain.trim().is_empty() {
                    return Err("域名不能为空".to_string());
                }
                validate_port(*sport)?;
                validate_port(*dport)?;
            }
            NftCell::Range {
                port_start,
                port_end,
                domain,
                ..
            } => {
                if domain.trim().is_empty() {
                    return Err("域名不能为空".to_string());
                }
                if port_start >= port_end {
                    return Err(format!(
                        "起始端口 {} 必须小于结束端口 {}",
                        port_start, port_end
                    ));
                }
                validate_port(*port_start)?;
                validate_port(*port_end)?;
            }
            NftCell::Redirect {
                src_port,
                src_port_end,
                dst_port,
                ..
            } => {
                if let Some(end) = src_port_end {
                    if src_port >= end {
                        return Err(format!("起始端口 {} 必须小于结束端口 {}", src_port, end));
                    }
                    validate_port(*end)?;
                }
                validate_port(*src_port)?;
                validate_port(*dst_port)?;
            }
            NftCell::Drop {
                src_ip,
                dst_ip,
                src_port,
                src_port_end,
                dst_port,
                dst_port_end,
                ..
            } => {
                // 至少需要指定一个过滤条件
                if src_ip.is_none() && dst_ip.is_none() && src_port.is_none() && dst_port.is_none()
                {
                    return Err(
                        "至少需要指定一个过滤条件（源IP、目标IP、源端口或目标端口）".to_string()
                    );
                }

                // 验证端口范围
                if let Some(port) = src_port {
                    validate_port(*port)?;
                    if let Some(end) = src_port_end {
                        validate_port(*end)?;
                        if port >= end {
                            return Err(format!("源端口起始 {} 必须小于结束端口 {}", port, end));
                        }
                    }
                }

                if let Some(port) = dst_port {
                    validate_port(*port)?;
                    if let Some(end) = dst_port_end {
                        validate_port(*end)?;
                        if port >= end {
                            return Err(format!("目标端口起始 {} 必须小于结束端口 {}", port, end));
                        }
                    }
                }

                // 验证IP地址格式
                if let Some(ip) = src_ip {
                    if ip.trim().is_empty() {
                        return Err("源IP不能为空".to_string());
                    }
                    validate_ip_address(ip, "源IP")?;
                }

                if let Some(ip) = dst_ip {
                    if ip.trim().is_empty() {
                        return Err("目标IP不能为空".to_string());
                    }
                    validate_ip_address(ip, "目标IP")?;
                }
            }
            NftCell::Dnat {
                dst_ip,
                dst_port,
                to_ip,
                to_port,
                ..
            } => {
                if dst_ip.trim().is_empty() {
                    return Err("目标地址不能为空".to_string());
                }
                if to_ip.trim().is_empty() {
                    return Err("DNAT目标IP不能为空".to_string());
                }
                // to_ip 必须是合法 IP（不能是域名）
                validate_ip_address(to_ip, "DNAT目标IP")?;
                if let Some(p) = dst_port {
                    validate_port_spec(p)?;
                }
                if let Some(p) = to_port {
                    validate_port(*p)?;
                }
            }
            NftCell::Snat {
                src,
                dst,
                dst_port,
                src_not,
                target,
                ..
            } => {
                if let Some(s) = src {
                    if s.trim().is_empty() {
                        return Err("源地址不能为空".to_string());
                    }
                    validate_ip_address(s, "源地址")?;
                }
                if let Some(d) = dst {
                    validate_ip_spec(d, "目标地址")?;
                }
                if let Some(p) = dst_port {
                    validate_port_spec(p)?;
                }
                if let Some(list) = src_not {
                    for ip in list {
                        validate_ip_address(ip, "源地址例外")?;
                    }
                }
                match target {
                    SnatTarget::To { to } => {
                        if to.trim().is_empty() {
                            return Err("SNAT目标IP不能为空".to_string());
                        }
                        validate_ip_address(to, "SNAT目标IP")?;
                    }
                    SnatTarget::Masquerade { masquerade: _ } => {}
                }
            }
            NftCell::Accept {
                iif,
                oif,
                ct_state,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ..
            } => {
                if let Some(p) = src_port {
                    validate_port_spec(p)?;
                }
                if let Some(p) = dst_port {
                    validate_port_spec(p)?;
                }
                if let Some(ip) = src_ip {
                    validate_ip_address(ip, "源IP")?;
                }
                if let Some(ip) = dst_ip {
                    validate_ip_address(ip, "目标IP")?;
                }
                if let Some(name) = iif
                    && name.trim().is_empty()
                {
                    return Err("入接口名不能为空".to_string());
                }
                if let Some(name) = oif
                    && name.trim().is_empty()
                {
                    return Err("出接口名不能为空".to_string());
                }
                if let Some(states) = ct_state
                    && states.is_empty()
                {
                    return Err("ct_state不能为空".to_string());
                }
            }
            NftCell::Raw {
                chain, family, rule, ..
            } => {
                if chain.trim().is_empty() {
                    return Err("链名不能为空".to_string());
                }
                if rule.trim().is_empty() {
                    return Err("规则体不能为空".to_string());
                }
                match family.to_lowercase().as_str() {
                    "ip" | "ip6" => {}
                    _ => {
                        return Err(format!(
                            "Raw规则family只支持 ip/ip6，当前为 {family}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn validate_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("端口号不能为0".to_string());
    }
    Ok(())
}

/// 验证IP地址格式
fn validate_ip_address(ip: &str, field_name: &str) -> Result<(), String> {
    // 尝试解析为 IpNetwork（支持 CIDR 表示法）
    if ipnetwork::IpNetwork::from_str(ip).is_ok() {
        Ok(())
    } else {
        Err(format!("{}地址 '{}' 格式无效", field_name, ip))
    }
}

/// 验证端口规格（单值/范围/集合）
fn validate_port_spec(p: &PortSpec) -> Result<(), String> {
    match p {
        PortSpec::Single(port) => validate_port(*port),
        PortSpec::Set(ports) => {
            for port in ports {
                validate_port(*port)?;
            }
            Ok(())
        }
        PortSpec::Range(r) => {
            let parts: Vec<&str> = r.split('-').collect();
            if parts.len() != 2 {
                return Err(format!("端口范围格式无效: {r}，应为 start-end"));
            }
            let start = parts[0]
                .trim()
                .parse::<u16>()
                .map_err(|e| format!("端口范围起始无效: {e}"))?;
            let end = parts[1]
                .trim()
                .parse::<u16>()
                .map_err(|e| format!("端口范围结束无效: {e}"))?;
            validate_port(start)?;
            validate_port(end)?;
            if start >= end {
                return Err(format!("端口范围起始 {start} 必须小于结束 {end}"));
            }
            Ok(())
        }
    }
}

/// 验证 IP/CIDR 规格（单值或集合）
fn validate_ip_spec(spec: &IpSpec, field: &str) -> Result<(), String> {
    match spec {
        IpSpec::Single(s) => {
            if s.trim().is_empty() {
                return Err(format!("{field}不能为空"));
            }
            validate_ip_address(s, field)
        }
        IpSpec::Set(items) => {
            if items.is_empty() {
                return Err(format!("{field}集合不能为空"));
            }
            for ip in items {
                validate_ip_address(ip, field)?;
            }
            Ok(())
        }
    }
}

/// 验证legacy格式配置内容
/// 返回第一个遇到的错误，跳过注释和空行
pub fn validate_legacy_config(content: &str) -> Result<(), String> {
    for (line_num, line) in content.lines().enumerate() {
        match NftCell::try_from(line) {
            Ok(cell) => {
                cell.validate()
                    .map_err(|e| format!("第 {} 行验证失败: {}", line_num + 1, e))?;
            }
            Err(ParseError::Skip) => continue,
            Err(ParseError::InvalidFormat(msg)) => {
                return Err(format!("第 {} 行解析失败: {}", line_num + 1, msg));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_single_rule() {
        let rule = NftCell::Single {
            sport: 10000,
            dport: 443,
            domain: "example.com".to_string(),
            protocol: Protocol::Tcp,
            ip_version: IpVersion::V4,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_validate_empty_domain() {
        let rule = NftCell::Single {
            sport: 10000,
            dport: 443,
            domain: "".to_string(),
            protocol: Protocol::Tcp,
            ip_version: IpVersion::V4,
            comment: None,
        };
        assert!(rule.validate().is_err());
    }

    #[test]
    fn test_validate_range_rule() {
        let rule = NftCell::Range {
            port_start: 1000,
            port_end: 2000,
            domain: "example.com".to_string(),
            protocol: Protocol::Tcp,
            ip_version: IpVersion::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_validate_invalid_range() {
        let rule = NftCell::Range {
            port_start: 2000,
            port_end: 1000,
            domain: "example.com".to_string(),
            protocol: Protocol::Tcp,
            ip_version: IpVersion::V4,
            comment: None,
        };
        assert!(rule.validate().is_err());
    }

    #[test]
    fn test_parse_and_validate_toml() {
        let toml_str = r#"
[[rules]]
type = "single"
sport = 10000
dport = 443
domain = "example.com"
protocol = "tcp"
ip_version = "ipv4"

[[rules]]
type = "range"
port_start = 1000
port_end = 2000
domain = "example.com"
protocol = "all"
ip_version = "all"
"#;
        let result = TomlConfig::from_toml_str(toml_str);
        assert!(result.is_ok());
    }

    #[test]
    fn test_ip_version_serde() {
        assert_eq!(IpVersion::from("ipv4"), IpVersion::V4);
        assert_eq!(IpVersion::from("ipv6"), IpVersion::V6);
        assert_eq!(IpVersion::from("all"), IpVersion::All);
        assert_eq!(IpVersion::from("unknown"), IpVersion::All);
    }

    #[test]
    fn test_protocol_serde() {
        assert_eq!(Protocol::from("tcp"), Protocol::Tcp);
        assert_eq!(Protocol::from("udp"), Protocol::Udp);
        assert_eq!(Protocol::from("all"), Protocol::All);
        assert_eq!(Protocol::from("unknown"), Protocol::All);
    }

    #[test]
    fn test_nft_cell_display() {
        let cell = NftCell::Single {
            sport: 10000,
            dport: 443,
            domain: "example.com".to_string(),
            protocol: Protocol::Tcp,
            ip_version: IpVersion::V4,
            comment: None,
        };
        assert_eq!(cell.to_string(), "SINGLE,10000,443,example.com,tcp,ipv4");

        let cell = NftCell::Redirect {
            src_port: 8000,
            src_port_end: Some(9000),
            dst_port: 3128,
            protocol: Protocol::All,
            ip_version: IpVersion::All,
            comment: None,
        };
        assert_eq!(cell.to_string(), "REDIRECT,8000-9000,3128,all,all");
    }

    #[test]
    fn test_try_from_single() {
        let line = "SINGLE,10000,443,example.com,tcp,ipv4";
        let cell = NftCell::try_from(line).unwrap();
        match cell {
            NftCell::Single {
                sport,
                dport,
                domain,
                protocol,
                ip_version,
                ..
            } => {
                assert_eq!(sport, 10000);
                assert_eq!(dport, 443);
                assert_eq!(domain, "example.com");
                assert_eq!(protocol, Protocol::Tcp);
                assert_eq!(ip_version, IpVersion::V4);
            }
            _ => panic!("Expected Single variant"),
        }
    }

    #[test]
    fn test_try_from_redirect_range() {
        let line = "REDIRECT,30001-39999,45678,tcp,ipv4";
        let cell = NftCell::try_from(line).unwrap();
        match cell {
            NftCell::Redirect {
                src_port,
                src_port_end,
                dst_port,
                ..
            } => {
                assert_eq!(src_port, 30001);
                assert_eq!(src_port_end, Some(39999));
                assert_eq!(dst_port, 45678);
            }
            _ => panic!("Expected Redirect variant"),
        }
    }

    #[test]
    fn test_try_from_comment() {
        let line = "# This is a comment";
        let result = NftCell::try_from(line);
        assert!(matches!(result, Err(ParseError::Skip)));
    }

    #[test]
    fn test_try_from_empty() {
        let line = "   ";
        let result = NftCell::try_from(line);
        assert!(matches!(result, Err(ParseError::Skip)));
    }

    #[test]
    fn test_try_from_invalid() {
        let line = "INVALID,123,456";
        let result = NftCell::try_from(line);
        assert!(matches!(result, Err(ParseError::InvalidFormat(_))));
    }

    #[test]
    fn test_validate_legacy_config() {
        let content = "# Comment\nSINGLE,10000,443,example.com,tcp,ipv4\nREDIRECT,8000,3128\n";
        assert!(validate_legacy_config(content).is_ok());
    }

    #[test]
    fn test_validate_legacy_config_invalid() {
        let content = "SINGLE,10000,443,example.com\nINVALID,123";
        let result = validate_legacy_config(content);
        assert!(result.is_err());
    }

    #[test]
    fn test_drop_ipv4_with_ipv4_address() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("192.168.1.1".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_drop_with_ipv6_address() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("2001:db8::1".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_drop_ipv4_with_ipv6_address_fails() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("2001:db8::1".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        let result = rule.validate();
        assert!(result.is_err());
        let err_msg = result.unwrap_err();
        assert!(err_msg.contains("IPv6格式"));
        assert!(err_msg.contains("ipv4"));
    }

    #[test]
    fn test_drop_ipv6_with_ipv4_address_fails() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: None,
            dst_ip: Some("192.168.1.1".to_string()),
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        let result = rule.validate();
        assert!(result.is_err());
        let err_msg = result.unwrap_err();
        assert!(err_msg.contains("IPv4格式"));
        assert!(err_msg.contains("ipv6"));
    }

    #[test]
    fn test_drop_all_with_ipv4_address() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("10.0.0.1".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_drop_all_with_ipv6_address() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("fe80::1".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_drop_ipv4_cidr_notation() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("192.168.1.0/24".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_drop_ipv6_cidr_notation() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("2001:db8::/32".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_drop_invalid_ip_address() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("invalid.ip.address".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        let result = rule.validate();
        assert!(result.is_err());
        let err_msg = result.unwrap_err();
        assert!(err_msg.contains("格式无效"));
    }

    #[test]
    fn test_drop_invalid_cidr() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("192.168.1.1/99".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        let result = rule.validate();
        assert!(result.is_err());
        let err_msg = result.unwrap_err();
        assert!(err_msg.contains("格式无效"));
    }

    #[test]
    fn test_drop_valid_ipv6_full() {
        let rule = NftCell::Drop {
            chain: Chain::Input,
            src_ip: Some("2001:0db8:85a3:0000:0000:8a2e:0370:7334".to_string()),
            dst_ip: None,
            src_port: None,
            src_port_end: None,
            dst_port: None,
            dst_port_end: None,
            protocol: Protocol::All,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_dnat_validate_ok() {
        let rule = NftCell::Dnat {
            iif: Some("enp1s0".to_string()),
            dst_ip: "210.22.163.106".to_string(),
            dst_port: None,
            to_ip: "10.42.0.56".to_string(),
            to_port: None,
            output: true,
            protocol: Protocol::All,
            ip_version: IpVersion::V4,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_dnat_validate_bad_to_ip() {
        let rule = NftCell::Dnat {
            iif: None,
            dst_ip: "210.22.163.106".to_string(),
            dst_port: Some(PortSpec::Set(vec![9999, 44480])),
            to_ip: "not-an-ip".to_string(),
            to_port: Some(9999),
            output: false,
            protocol: Protocol::Tcp,
            ip_version: IpVersion::V4,
            comment: None,
        };
        assert!(rule.validate().is_err());
    }

    #[test]
    fn test_port_spec_range_validate() {
        assert!(validate_port_spec(&PortSpec::Range("1000-2000".to_string())).is_ok());
        assert!(validate_port_spec(&PortSpec::Range("2000".to_string())).is_err());
        assert!(validate_port_spec(&PortSpec::Range("2000-1000".to_string())).is_err());
        assert!(validate_port_spec(&PortSpec::Set(vec![9999, 44480])).is_ok());
        assert!(validate_port_spec(&PortSpec::Single(0)).is_err());
    }

    #[test]
    fn test_snat_validate_ok() {
        let rule = NftCell::Snat {
            oif: Some("enp1s0".to_string()),
            src: Some("10.42.0.0/24".to_string()),
            dst: None,
            dst_port: None,
            src_not: Some(vec![
                "10.42.0.56".to_string(),
                "10.42.0.57".to_string(),
            ]),
            target: SnatTarget::Masquerade {
                masquerade: true,
            },
            protocol: Protocol::All,
            ip_version: IpVersion::V4,
            comment: None,
        };
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn test_raw_family_validate() {
        let ok = NftCell::Raw {
            table: RawTable::Nat,
            chain: "prerouting".to_string(),
            family: "ip".to_string(),
            rule: "ip daddr 1.2.3.4 dnat to 10.0.0.1".to_string(),
            comment: None,
        };
        assert!(ok.validate().is_ok());

        let bad = NftCell::Raw {
            table: RawTable::Filter,
            chain: "input".to_string(),
            family: "inet".to_string(),
            rule: "accept".to_string(),
            comment: None,
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_toml_parse_advanced() {
        // 覆盖进阶变体在 TOML 文本中的反序列化：端口集合、IP 集合、src_not、内联 target 表
        let toml_str = r#"
[filter]
input = "drop"
forward = "drop"

[[rules]]
type = "accept"
chain = "input"
ct_state = ["established", "related"]

[[rules]]
type = "accept"
chain = "forward"
iif = "enp103s0f3u1"
oif = "enp1s0"

[[rules]]
type = "dnat"
iif = "enp1s0"
dst_ip = "210.22.163.109"
dst_port = [9999, 44480]
to_ip = "10.42.0.245"
to_port = 9999
protocol = "tcp"
ip_version = "ipv4"
output = true

[[rules]]
type = "dnat"
iif = "enp1s0"
dst_ip = "210.22.163.106"
to_ip = "10.42.0.56"
ip_version = "ipv4"

[[rules]]
type = "snat"
oif = "enp1s0"
src = "10.42.0.0/24"
src_not = ["10.42.0.56", "10.42.0.57"]
ip_version = "ipv4"
target = { masquerade = true }

[[rules]]
type = "snat"
oif = "enp103s0f3u1"
src = "10.42.0.0/24"
dst = ["10.42.0.56", "10.42.0.57"]
ip_version = "ipv4"
target = { to = "10.42.0.1" }

[[rules]]
type = "raw"
table = "nat"
chain = "prerouting"
family = "ip"
rule = "ip saddr 10.42.0.0/24 masquerade"
"#;
        let config = TomlConfig::from_toml_str(toml_str);
        assert!(config.is_ok(), "parse failed: {:?}", config.err());
        let config = config.unwrap();
        assert_eq!(config.filter.input, Policy::Drop);
        assert_eq!(config.filter.forward, Policy::Drop);
        assert_eq!(config.rules.len(), 7);

        // dnat 端口集合 + output
        assert!(matches!(
            &config.rules[2],
            NftCell::Dnat { output: true, dst_port: Some(PortSpec::Set(_)), to_port: Some(9999), .. }
        ));
        // snat masquerade + src_not
        assert!(matches!(
            &config.rules[4],
            NftCell::Snat { src_not: Some(_), target: SnatTarget::Masquerade { .. }, .. }
        ));
        // snat to + dst 集合
        assert!(matches!(
            &config.rules[5],
            NftCell::Snat { dst: Some(IpSpec::Set(_)), target: SnatTarget::To { .. }, .. }
        ));

        // 回环序列化后仍可解析
        let reserialized = config.to_toml_string();
        assert!(reserialized.is_ok(), "serialize failed: {:?}", reserialized.err());
        assert!(TomlConfig::from_toml_str(&reserialized.unwrap()).is_ok());
    }

    #[test]
    fn test_router_example_parses() {
        // 守卫：仓库根的 nat-router.example.toml 必须始终可解析+校验通过
        let toml_str = include_str!("../../nat-router.example.toml");
        let config = TomlConfig::from_toml_str(toml_str);
        assert!(
            config.is_ok(),
            "router example failed to parse: {:?}",
            config.err()
        );
    }

    #[test]
    fn test_trial_110_example_parses() {
        let toml_str = include_str!("../../nat-trial-110.example.toml");
        let config = TomlConfig::from_toml_str(toml_str);
        assert!(
            config.is_ok(),
            "trial-110 example failed to parse: {:?}",
            config.err()
        );
    }

    #[test]
    fn test_full_gateway_example_parses() {
        let toml_str = include_str!("../../nat-full-gateway.example.toml");
        let config = TomlConfig::from_toml_str(toml_str);
        assert!(
            config.is_ok(),
            "full-gateway example failed to parse: {:?}",
            config.err()
        );
    }
}
