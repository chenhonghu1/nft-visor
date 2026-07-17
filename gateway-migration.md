# NAT 网关迁移:107 → 106

把 NAT 网关从 107 迁到 106,改用本工具(nftables-nat-rust)管理。**先试运行单条(.110),验证通过后再全量切换。**

配套配置文件:
- 试运行:`nat-trial-110.example.toml`
- 全量:`nat-full-gateway.example.toml`

> `<WAN_IF>` = 106 新增 WAN 网卡名。加好网卡后用 `ip link` 查(USB 网卡通常 `enx<MAC>`,PCIe 是 `enpXs0`),执行前全文替换。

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

## 关键约束(动手前必须理解)

1. **106 需要两个网口**:WAN(新网卡)+ LAN(`enp7s0`)。若只有一个网口且交换机不支持 VLAN trunk,无法实施(把 WAN 插进 enp7s0 会断 LAN)。
2. 试运行有**两种方法**:
   - **方法 A(推荐,零中断)**:光猫新开一个 LAN 口给 106,106 与 107 并行共存,只测 .110,其余 4 条不受影响。
   - **方法 B(备选)**:光猫口不在 /29 时,把 107 的公网线拔插到 106 —— 会一次性带走全部 5 个公网 IP,.106–.109 期间中断,且 106 必须同时接管 10.42.0.1。

---

## 阶段一:试运行 .110

> 试运行配置 `nat-trial-110.example.toml` 两种方法通用,只需替换 `<WAN_IF>`。

### 方法 A(推荐):并行隔离 —— 光猫新开 LAN 口

106 与 107 作为两台并行网关共存,各管各的公网 IP。107 和其余 4 条完全不受影响。

```
光猫(modem)
 ├─ LAN口1 ── 107 enp1s0   (公网 /29:.106–.109;LAN 网关 10.42.0.1 不动)
 └─ LAN口2 ── 106 <WAN_IF> (公网 /29:只绑 .110)   ← 新开的口
交换机(10.42.0.0/24)
 ├─ 107 enp103s0f3u1 (10.42.0.1)
 ├─ 106 enp7s0        (新 IP,如 10.42.0.2,不抢 .1)
 └─ .60 后端          (默认网关改指 10.42.0.2)
```

**前提验证(最关键)**:光猫新开的 LAN 口必须和公网 /29 同二层,106 才能绑 .110、ping 通 .105。先测:
```bash
# 107 先临时摘掉 .110,再在 106 上:
ip addr add 210.22.163.110/29 dev <WAN_IF>
ip route add default via 210.22.163.105
ping -c2 210.22.163.105
curl -s https://ifconfig.me     # 应显示 210.22.163.110
```
- **通** → 方案成立,继续。
- **不通** → 光猫这口没在 /29 上(或 ISP MAC 绑定),改用方法 B。

**步骤**:
1. 准备(106):加 WAN 网卡;装 nat(`bash <(curl -sSLf https://ghproxy.net/https://github.com/chenhonghu1/nft-visor/releases/download/v2.0.0/setup.sh) toml`);把 `nat-trial-110.example.toml`(已替换 `<WAN_IF>`)写入 `/etc/nat.toml`,先不重启。
2. **107 摘 .110**:`ip addr del 210.22.163.110/29 dev enp1s0`(.106–.109 和 10.42.0.1 全部不动)。
3. **106**:WAN 绑 .110 + 默认路由 `ip route add default via 210.22.163.105 dev <WAN_IF>`;LAN 给新 IP `ip addr add 10.42.0.2/24 dev enp7s0`(**不要绑 10.42.0.1**)。
4. **.60 后端**:默认网关改指 `10.42.0.2`(.60 以外的后端不动)。
5. **106 启动**:`systemctl restart nat` → `journalctl -u nat -f`(确认 `nft -f` 退出码 0、stderr 空)。

**验证**:
- `nft list table ip self-nat` 看 .110 的 dnat/snat 在。
- 从外部访问 .110 的服务 → 应到 10.42.0.60。
- .60 上 `curl -s https://ifconfig.me` → 应显示 210.22.163.110。

**回滚**(秒级,107 那边一行就回):
- 107:`ip addr add 210.22.163.110/29 dev enp1s0`(拿回 .110)。
- .60:默认网关改回 10.42.0.1。
- 106:`systemctl stop nat`;`ip addr del 210.22.163.110/29 dev <WAN_IF>`;`ip addr del 10.42.0.2/24 dev enp7s0`。
- 刷 ARP:`arping -U 210.22.163.110`。

**注意**:
- **ISP MAC 绑定**:若 106 绑了 .110 却收不到入站流量,去光猫/运营商后台把 .110 的 MAC 绑定改到 106,或让运营商刷新。
- **ARP 收敛**:107 摘、106 绑后等几秒;不行就 `arping -U 210.22.163.110` 主动通告。

### 方法 B(备选):移 WAN 线 —— 光猫口不在 /29 时用

把 107 `enp1s0` 的公网线拔下插到 106 的 `<WAN_IF>`。**会一次性带走全部 5 个公网 IP,.106–.109 期间中断**;且 107 失去上行后不能再当 LAN 网关,**106 必须同时接管 10.42.0.1**。

**步骤**(选低峰):
```bash
# 106 上:绑 .110 + 默认路由
ip addr add 210.22.163.110/29 dev <WAN_IF>
ip route add default via 210.22.163.105 dev <WAN_IF>
ping -c2 210.22.163.105

# 106 接管 LAN 网关
ip addr add 10.42.0.1/24 dev enp7s0
```
- **公网线从 107 `enp1s0` 拔下,插到 106 `<WAN_IF>`。**
- **让 107 释放 10.42.0.1**:关掉 107 的 `enp103s0f3u1` 或关机 107(否则和 106 抢 .1)。
```bash
systemctl restart nat
journalctl -u nat -f
```
**回滚**:公网线拔回 107 `enp1s0`;107 开机/启用 `enp103s0f3u1`(拿回 10.42.0.1)并 `systemctl restart nat`;106 停 nat 并移除 .1/.110;`arping -U` 刷 ARP。

---

## 阶段二:全量迁移(.110 验证通过后)

用 `nat-full-gateway.example.toml`(已替换 `<WAN_IF>`)覆盖 `/etc/nat.toml`。**走法取决于阶段一用的方法:**

**若走方法 A(推荐,可零中断逐条迁)**:
1. 106 WAN 上把 .106–.109 也绑上(`ip addr add`),107 对应 `ip addr del`。可一条一条迁、全程其余业务不断。
2. 107 释放 10.42.0.1(关 `enp103s0f3u1` 或关机);106 `ip addr add 10.42.0.1/24 dev enp7s0` 接管 LAN 网关。后端默认网关仍是 .1,自动切到 106。
3. 106 换用 `nat-full-gateway.example.toml`,`systemctl restart nat`。
4. 107 关机或改成普通 LAN 机器(地址避开 .1)。

**若走方法 B**:106 此时已接管 10.42.0.1 且 WAN 线已在 106,直接换 `nat-full-gateway.example.toml`,`systemctl restart nat`。

**验证全量**:
- `nft list table ip self-nat` 看 .106–.110 的 dnat/snat、.109:9999/44480 转发都在。
- 逐个公网 IP 从外部访问其服务,确认到对应后端。
- 各后端 `curl -s https://ifconfig.me` 确认出站源 IP 是各自公网(.56→.106,…,.60→.110)。

---

## 注意事项

- **SSH 锁死风险**:input 是 policy drop,只放了 22 和 LAN(`enp7s0`)。切换前**确认你能从 LAN 或 .110 之外的途径登 106**;若只能从公网且非 22 端口管理,先把对应端口加进 accept,或试运行期间临时把 `input` 改 `accept`。
- **ARP 缓存**:切换/回滚后,上游 .105 和后端可能缓存旧 MAC 导致短暂不通,用 `arping -U <ip>` 主动通告或等几分钟过期。
- **`.106` 自映射**:106 这台机器本身就是 10.42.0.56(原公网 .106 的 DNAT 目标)。全量配置里 `.106 → .56` 会指向 106 自己——若 106 保留 .56 可正常工作;若把 .56 让给别的机器,需同步改 `nat-full-gateway.example.toml` 里对应条目。
- **ghproxy 下载**:若 `ghproxy.net` 不通,把安装命令里的 `ghproxy.net` 换成别的代理或自己的反代。
