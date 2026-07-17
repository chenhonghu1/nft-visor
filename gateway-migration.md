# NAT 网关迁移:107 → 106

把 NAT 网关从 107 迁到 106,改用本工具(nftables-nat-rust)管理。建议**先试运行单条(.110),验证通过后再全量切换**。

配套配置文件:
- 试运行:`nat-trial-110.example.toml`
- 全量:`nat-full-gateway.example.toml`

> 本文档示例用 `<WAN_IF>` 表示 **106 新增的 WAN 网卡名**。加好网卡后用 `ip link` 查(USB 网卡通常是 `enx<MAC>`,PCIe 是 `enpXs0`),执行前全文替换。

---

## 拓扑

**现状(107 为网关)**
- WAN `enp1s0`:公网 /29(210.22.163.104/29),绑定 210.22.163.106–110,上游网关 210.22.163.105
- LAN `enp103s0f3u1`:10.42.0.1/24(LAN 网关)
- 5 个公网 IP 1:1 NAT 到 10.42.0.56–60;另 `210.22.163.109:9999/44480 → 10.42.0.245`

**目标(106 为网关)**
- WAN `<WAN_IF>`:106 新增网卡,接公网 /29
- LAN `enp7s0`:10.42.0.1/24(从 107 接管)
- 规则由本工具的 TOML 管理

---

## ⚠️ 关键约束(动手前必须理解)

1. **WAN 线一拔插到 106,107 就没有上行了** → 107 无法再当 LAN 网关 → **106 必须同时接管 10.42.0.1**,否则整个 LAN 断网。所以这本质上是一次性全量切换,只是规则先只开 .110。
2. **移 WAN 线 = 5 个公网 IP 同时到 106**(同一根线、同一个 /29)。试运行只配 .110,期间 `.106–.109` 会中断。
3. **106 需要两个网口**:WAN(新网卡)+ LAN(`enp7s0`)。若 106 只有一个网口且交换机不支持 VLAN trunk,则无法实施(把 WAN 插进 enp7s0 会断 LAN,再也 ping 不到后端)。

---

## 阶段一:试运行 .110

### 1. 准备(在 106,先不动线)

```bash
# (1) 加好 WAN 网卡、接好到公网 /29 的线,查网卡名
ip link                       # 记下 WAN 网卡名 → 替换 nat-trial-110.example.toml 里所有 <WAN_IF>

# (2) 装 nat(TOML 模式;流程同 VM 验证过的)
bash <(curl -sSLf https://ghproxy.net/https://github.com/chenhonghu1/nft-visor/releases/download/v2.0.0/setup.sh) toml

# (3) 把 nat-trial-110.example.toml 内容(已替换 <WAN_IF>)写入 /etc/nat.toml,先别重启 nat
```

### 2. 切换(选低峰;`.106–.109` 会中断)

```bash
# 在 106 上:绑公网 .110 + 默认路由走上游 .105
ip addr add 210.22.163.110/29 dev <WAN_IF>
ip route add default via 210.22.163.105 dev <WAN_IF>
ping -c2 210.22.163.105       # 确认到上游通

# 106 接管 LAN 网关 10.42.0.1
ip addr add 10.42.0.1/24 dev enp7s0
```

- **把公网线从 107 `enp1s0` 拔下,插到 106 的 `<WAN_IF>`。**
- **让 107 释放 10.42.0.1**:关掉 107 的 `enp103s0f3u1`,或直接关机 107(否则和 106 抢 .1)。

```bash
# 在 106 上启动
systemctl restart nat
journalctl -u nat -f          # 确认 nft -f 退出码 0、stderr 为空
```

### 3. 验证

```bash
# 106 上:规则是否在
nft list table ip self-nat

# 从外部访问 .110 的服务端口 → 应到 10.42.0.60
# 在 10.42.0.60 上测出站源 IP
curl -s https://ifconfig.me   # 应显示 210.22.163.110
```

### 4. 回滚(出错就回,秒级)

1. 公网线拔回 107 `enp1s0`。
2. 107 开机 / 启用 `enp103s0f3u1`(拿回 10.42.0.1),`systemctl restart nat`(107 配置原封不动)。
3. 106:`systemctl stop nat`;`ip addr del 10.42.0.1/24 dev enp7s0`;`ip addr del 210.22.163.110/29 dev <WAN_IF>`。
4. 刷 ARP(上游和后端可能缓存旧 MAC):`arping -U 10.42.0.1`;`arping -U 210.22.163.110`,或等几分钟过期。

---

## 阶段二:全量迁移(.110 验证通过后)

### 1. 替换配置

```bash
# 用 nat-full-gateway.example.toml(已替换 <WAN_IF>)覆盖 /etc/nat.toml
# 60 秒内自动生效;或手动:
systemctl restart nat
journalctl -u nat -n 50 --no-pager
```

### 2. 验证 5 条 1:1 + 端口转发

- `nft list table ip self-nat` 看 .106–.110 的 dnat/snat、.109:9999/44480 的转发都在。
- 逐个公网 IP 从外部访问其服务,确认到对应后端。
- 各后端 `curl ifconfig.me` 确认出站源 IP 是各自的公网 IP(.56→.106, …, .60→.110)。

### 3. 确认无误后收尾 107

- 107 可关机或改作普通 LAN 机器(若保留在 LAN,记得把它从 10.42.0.1 改成别的地址,避免冲突)。

---

## 注意事项

- **SSH 锁死风险**:input 是 policy drop,只放了 22 和 LAN(`enp7s0`)。切换前**确认你能从 LAN 或 .110 之外的途径登 106**;若只能从公网且非 22 端口管理,先把对应端口加进 accept,或试运行期间临时把 `input` 改 `accept`。
- **ARP 缓存**:切换/回滚后,上游 .105 和后端可能缓存旧 MAC 导致短暂不通,用 `arping -U <ip>` 主动通告或等过期。
- **`.106` 自映射**:106 本身就是 10.42.0.56(原公网 .106 的 DNAT 目标)。全量配置里 `.106 → .56` 会指向 106 自己——若 106 保留 .56 可正常工作;若把 .56 让给别的机器,需同步改 `nat-full-gateway.example.toml` 里对应条目。
- **ghproxy 下载**:若 `ghproxy.net` 不通,把安装命令里的 `ghproxy.net` 换成别的代理或自己的反代。
