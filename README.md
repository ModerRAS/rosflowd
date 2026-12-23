# rosflowd v2 — Traffic Flow 低频调节的“连接效率”象流路由控制器

`rosflowd` 在 Linux 上被动接收 RouterOS Traffic Flow 的 IPFIX/UDP，按**远端目的 IP** 计算连接效率，用低频 PID 调整阈值，把高效率目标通过高带宽 WAN F 的 `main` 表 `/32` 静态路由分流出去；其他流量继续走默认的另一条 WAN O。

> 本项目已从 v1（IPFIX 总字节 Top-N + address-list + mangle）**重写为 v2**。配置 schema 与旧版不兼容：不再写 address-list，不需要每轮扫描 conntrack。v0.3.0 新增**可选**的连接固定：只用两条 mangle 规则和两张 WAN 专用路由表把既有连接钉在原 WAN，不创建每目标 address-list。

## 1. 它解决什么问题

高带宽 WAN F 受约 3000 条**总并发连接**限制，但带宽很大；WAN O 承接默认流量。目标是让 F 用尽可能少的并发连接槽承载尽可能多的数据，因此不能按“总下载字节”选目标，而要按**连接效率**：

```text
B_i(W)  窗口 W 内目的 IP i 的下载字节（反向流 D -> 本侧）
S_i(W)  同一窗口内该 IP 的活跃连接秒（流活动区间的时间积分）
CE_i = B_i(W) / S_i(W)    单位：bytes / connection-second
```

`CE_i` 是“每条活跃连接平均贡献多少 bytes/s”。连接很多但流量小的目标 `CE_i` 低，会被过滤在高带宽线之外；少数高吞吐连接的目标 `CE_i` 高，优先走 F。

### 准入效率与历史路由保留（v0.2.10）

`CE` 继续用于并发准入和应急减载，但不再单独决定历史路由池淘汰。另按被动 IPFIX 中**已接受流报告的增量下载字节**为每个目标累积信用，并按墙钟时间连续衰减：

```text
新增字节时：credit = credit × 2^(−Δt / route_credit_half_life) + 新增字节
空闲比较时：当前信用 = credit × 2^(−(now − 上次更新) / route_credit_half_life)
```

- 信用按增量去重计账（同一 epoch 的累计计数器只加差值；遥测清理空闲计数器后新 epoch 从零计），不把滚动 `WindowBytes` 每周期重复相加，不读取 conntrack。默认半衰期 `6h`，可配置，用于策略优先级而非安全保护线。
- **无压力不主动删路由**：`idle_retention`（默认 24h）只用于清理未托管候选观测状态，不再让已托管路由硬过期；空闲历史路由保留作下次连接的缓存，信用继续衰减。
- **路由池真满**（`len(managed) >= max_routes` 且有合格候选等待新增）：只在空闲托管路由中按当前信用从低到高淘汰，够本批新增所需位置即可；信用相等时较久未活跃优先。仅持有少量字节的小快突发先退出，持续大户靠真实传输累积信用。路由退出托管时清零旧信用但保留遥测累计计数基线，避免同一 epoch 再次观测时把历史全量重新加回，只累计之后的新增字节。
- **并发压力按需处理**：`C_F_est >= target_connections` 时冻结新增并收紧准入；持续高占用、满足 `min_dwell` 和 `evict_ticks` 确认的低 CE 托管路由可被撤销（即使仍有活跃连接），恢复低于目标后清除未完成的待淘汰状态。启用 v0.3.0 pinning 后，撤 `/32` 只影响以后新连接；已有连接凭原 WAN connmark 固定在专用表直到自然结束，因此**不会立即降低当前占用**，槽位随既有流关闭释放。未启用 pinning 时旧连接可能随主表重新查路而断流，不能把这一保证外推到旧版配置。
- `C_F_est >= hard_limit_ests` 仍走 `emergency_shed` 紧急保护；本程序仍是纯被动 IPFIX + 路由 REST，不查/不删 conntrack。

控制流程：

1. RouterOS 以 IPFIX 被动推送两条 WAN 的流记录（不采样；无 per-flow 实时查询）。
2. `rosflowd` 用流开始/结束时间戳、增量字节和五元组去重，维护每目的 IP 的窗口 `B_i`、`S_i`、`CE_i` 和估算活跃连接数。
3. 每 **30s**（默认）才做一次控制评估；PID 根据 F 上**被动估算的 conntrack 占用槽** `C_F_est` 调整效率阈值 `cutoff`，不按秒改路由，也不读取 conntrack 表。
4. **短突发也是有效样本**：`eligible` 取决于滚动窗口内的字节、连接槽秒、`CE_i > 0`，不要求控制 tick 那一刻仍有活跃连接。目标连续 `promote_ticks` 个周期满足 `CE_i >= cutoff` 才新增；一条已经下完并关闭的高效率短连接，仍可在下一个 tick 将该目标写入 F，让它的后续连接直接命中。`active_connections` 是短时 IPFIX 活跃流估算，**不是** `C_F_est`，也不作为入选前提。
5. 已有路由有 `keep_factor` 滞回、`evict_ticks` 连续确认、`min_dwell` 最短驻留和每周期新增/撤销上限。并发压力持续时才按低 `CE` 撤销托管路由以阻止未来新连接直接进 F，不等待空闲，也不强杀已有连接；低于目标后取消待淘汰。路由表满时才按衰减后的下载字节信用淘汰空闲历史路由；空闲本身不会触发托管路由删除。
6. 选中目标写入 RouterOS `main` 表：`D/32 -> fast_gateway`，带专属 comment。默认路由必须只走 WAN O。

### 连接级 WAN 固定（v0.3.0 `pinning`，可选）

启用后 `rosflowd` 启动、接受任何路由变更之前先幂等安装并核验：

```text
main 默认 → O；main 的 /32 → F 只负责为新连接选路和打 WAN 标记
connmark wan_ether2 → routing-mark rosflowd-o → O 网关
connmark wan_pppoe  → routing-mark rosflowd-f → pppoe-out1
```

- 复用 RouterOS 已有的 `wan_pppoe`/`wan_ether2` connection-mark（每条出新连接在 postrouting、入站新连接在 prerouting 由 WAN 接口产生）；`rosflowd` 自己**不读/不写 conntrack**，只通过 REST 查表/规则并建两张自定义表、各一条默认路由、各一条 `prerouting mark-routing` 规则。
- 两条 pin 规则限定 `in-interface-list=LAN`、`dst-address-type=!local`、`passthrough=false`，排在原有 `rt_inbound` 规则之后仅处理未被它接管的 LAN 出向包。已有连接带着原 connmark；给某目标加 `/32 -> F` 时旧 O 连接仍走 `rosflowd-o`，新连接经 `/32` 到 F 并打 `wan_pppoe`；删除 `/32` 时旧 F 连接仍走 `rosflowd-f`，新连接走默认 O 并打 `wan_ether2`。
- 默认自定义表 `rosflowd-o`（慢线网关 `pinning.slow_gateway`，示例使用文档保留地址 `198.51.100.1`）与 `rosflowd-f`（`control.fast_gateway`，测试机 `pppoe-out1`）；表内默认路由 distance=1。RouterOS 7.23 新 REST 建表后还须持久化 `fib=false` 才会被 mangle `new-routing-mark` 枚举接受；程序会自动处理。
- 启动预检：要求两张默认路由都已 active、两张表均有 enabled 的 `mark-connection` 规则产生对应 connmark、无同名自有注释重复、自有路由/规则注释不冲突且无外来默认路由占表；先准备二表/二路由并核验，再以 disabled 创建两条规则、配置并读回确认后启用（先慢线后快线）。失败则不启动 daemon、不修改任何流量路由；已创建但未成功的自有规则会被禁用。配置校验拒绝 `pinning.enabled` 与 `dry_run=true` 同时出现。
- 运维边界：此功能需要事先验证 RouterOS 已有 WAN 标记、LAN interface-list、NAT/回程；FastTrack 会绕过 mangle 且只适用于 main，若启用 FastTrack 必须确保不覆盖被 pin 的连接（测试机 FastTrack 为禁用状态）。pinning 不防止 WAN 物理断线、PPPoE 重拨或人为清 conntrack；标记产生规则被停用/改接口导致标记错误也不会被自动猜测修复。停用 pinning 前应等旧连接自然结束或接受旧版风险；程序不会在正常退出时删除 pin 规则/表。

当前测试机 `pinning.enabled=true`，示例配置默认关闭。

## 2. PID 与防抖（默认值保守，可校准）

```text
e = (target_connections - C_F_est) / target_connections
I = clamp(I + e*dt, -integral_limit, +integral_limit)
D = -(C_F_est - C_F_prev)/dt / target_connections
u_raw = kp*e + ki*I + kd*D
u = clamp(prev_u + clamp(u_raw - prev_u, -max_output_step, +max_output_step), -output_limit, output_limit)
cutoff = base_cutoff_bytes_per_conn_sec * exp(-cutoff_scale * u)
```

- `C_F_est < target` → u 增大 → cutoff 降低 → 逐步放宽准入，不因低效或空闲删除已有路由；达到目标时冻结新增并升高阈值，持续高占用才撤销确认低效的托管路由（启用 pinning 后只阻止新连接继续进 F，旧连接保持原 WAN 直到结束；不保证当前占用立即下降）。
- 死区内保持输出；积分抗饱和；遥测不新鲜/不可恢复的序列缺口/无效时间戳时冻结 PID 并停止增删路由。短暂乱序包在重组宽限内不判丢包。
- 默认 `target_connections=2200`、`hard_limit_ests=2700`，为 3000 上限和估算误差留余量。默认增益（kp=0.6, ki=0.002, kd=0.2, cutoff_scale=2.0, max_output_step=0.2）只是保守起点，**必须**用真机流量与 `/status` 校准。
- 防跳变默认：控制周期 30s、窗口 180s、warmup 60s、promote_ticks=2（约 60s 确认）、evict_ticks=3（约 90s）、keep_factor=0.8、min_dwell=5m、route_credit_half_life=6h、每周期最多新增 8/撤销 4、路由写操作限速 5 ops/s burst 10。
- `emergency_shed=true`：估算 `C_F_est >= hard_limit_ests` 时停止新增并按 CE 从低到高撤离活跃托管路由，让未来新连接改走 O；程序不会主动终止已有 conntrack，槽位随既有连接/驻留自然释放；pinning 启用时已建立流仍固定在原 WAN 到结束（未启用时可能有旧连接断流风险）。关闭则只停止新增，没有硬保护触发的路由撤离。

### F conntrack 占用槽估算（v0.2.5 引入，v0.2.6 有界驻留，v0.2.8 改为仿射保护包络）

旧版把「最近一个 active timeout 内报告过的托管目标流」之和当成 `C_F_est`；实测只能看到二十几条，而 F 的真实 `connection-mark` 有约 250 条。原因有两部分：① F 上原有策略路由/路由器自身流量从未计入；② conntrack 中大量 TCP `established` 剩余超时约 24h、UDP 约 3min，即使已无数据包仍占槽，而 IPFIX active-flow 在约 15s 后就判不活跃。

v0.2.5 起只使用被动 IPFIX，不查询连接表：

- Decode `ingressInterface(10)`、`egressInterface(14)`、`tcpControlBits(6)`；把经过 `telemetry.fast_interface_id`（F 的 IPFIX ifIndex，测试机 `pppoe-out1=16`、`ether2=2`，不是 REST `.id`）的**两个方向**记录按远端端点、原本地端口、协议合并成一条 conversation，避免一条双向 NAT 连接算两次。
- 按传输层建立**有界有效驻留**模型：TCP `established`（确认过不带 SYN 的 ACK/data）在未见 FIN/RST 时保留 `slot_tcp_established_hold`（v0.2.6 默认 **15m**）；FIN/RST 后保留 `slot_tcp_closing_hold`（30s）；仅 SYN/SYNACK 的模糊流保留 `slot_tcp_handshake_hold`（10s）；UDP `slot_udp_hold`（30s），ICMP 30s，其他协议 5m，均可配置。
- **v0.2.5 的教训**：最初按 RouterOS 剩余超时把 TCP established 保留 24h，结果 `tcp_established` 从约68单调涨到448，真实F约300、估算保护值却969（约3倍）；因为 Traffic Flow 并不会可靠地为每条关闭连接送出 FIN/RST。v0.2.6 改用由实机对照校准的有限有效驻留（15m等），不再把每条 ACK 流长期累计。调整后观察数分钟 raw 在175～223、guarded在219～279间波动；同时刻实际F280，raw199、系数1.5后约299，略高于真实而非单调漂移。
- `telemetry.slots.raw_total` 是模型原始占用估算；v0.2.8 起 `guarded = ceil(raw_total × slot_safety_factor + slot_guard_margin)`（默认 **1.0 / 208 条**）作为 PID 的 `C_F_est`，`raw_total=0` 时 `guarded=0`。它已包含 F 上所有被动可见流量（含原策略路由），控制器不再把 owned/extra 再相加。
- **v0.2.8 仿射校准（2026-12-18）**：独立临时审计每小时只读一次 conntrack 作对照，25/25 个样本可用，rosflowd 本体始终只读被动 IPFIX。真实 F 251–724、raw 320–1064：Pearson(raw,实际)=**0.733**、Spearman=**0.696**、线性 R²=**0.537**；raw/实际 中位1.17、范围0.84–1.74、CV20.5%、相对跨度76.4%。低/中/高档 raw/实际中位数 **1.53 /1.14 /1.14**，前后半段 **1.36→1.14**，残差随负载/构成变化，**不是恒定比例**，不能只把1.5改小。最小二乘中心关系约 `实际 ≈ 122 + 0.584×raw`（正截距说明完全静默/未被观测到的长驻留基线；纯比例在高 raw 过度放大、低 raw 保护不足）。因此 v0.2.8 将保护线改为增益+绝对余量：`raw_total + 208`（默认增益1.0）；回放25点 guarded 528–1272，全部覆盖实际F，最小余量 **105条（1.16×）**，最大余量548，较旧 `1.5×raw`（480–1596）降低了高 raw 的过度保留、提高了低 raw 的底线。**这是保守保护包络的校准修正，不是把 raw 当精确计数；相关强度仅中等、残差仍大，不能外推到未验证负载或替代 RouterOS 限制。** 旧配置显式写 `slot_safety_factor:1.5` 会与默认208叠加而更保守；迁移到新默认请设 `1.0` 并确认 `slot_guard_margin:208`。审计原始数据见工作区 `artifacts/rosflowd/audit/`。
- `slot_configured=false` 时 `C_F_est` 回退旧估算仅供 dry-run 诊断；**`dry_run=false` 且 `fast_interface_id=0` 会被配置校验拒绝**，避免再次按低估的并发放量。
- 这是面向容量保护的有界启发式估算，**不是 conntrack 精确计数或硬件级上限**：有效驻留是实机统计窗口，不等同 RouterOS 单个连接的 OS timeout；依赖模板导出接口/控制位。NAT 端口重映射可能使双向无法合并而偏保守；完全静默超过有效驻留的连接可能被低估，瞬时新建突发也看不到。先用 `dry_run=true` 对比 `/status.telemetry.slots` 与实际占用并留足余量；修 RouterOS timeout、NAT/接口索引后必须重新校准。

本次测试机：v0.2.5 排查期间曾临时把 `target_connections` 降到 200，确认无偏模型下 PID 能收紧并停止新增；随后已恢复默认 **2200**。当前 `hard_limit_ests=2700`、`dry_run=false`、`max_routes=50000`，v0.2.8 起使用有界驻留 + 仿射保护包络（增益1.0，绝对余量208），v0.2.10 加入流量信用与压力触发的按需淘汰（`route_credit_half_life=6h`）；目标/硬保护仍是软控制，不等于3000硬件保证。

## 3. 路由所有权与安全性

`rosflowd` 只管理同时满足以下条件的路由：

- `routing-table=main`、静态（`!dynamic`）、启用（`!disabled`）、`dst-address=D/32`；
- `comment` **精确等于** `control.route_comment`（默认 `rosflowd:elephant:v1`）；
- `gateway` 等于配置的 `control.fast_gateway`。

新增的 /32 路由使用 `control.route_distance`（默认 **10**，可在配置中改，范围 1..255）。distance 只在相同前缀长度之间比较；`/32` 靠最长前缀匹配优先于默认路由，所以 10 仍会走快线。只有出现同为目的 /32 的其它路由时才比较 distance；已有任何同前缀路由时 rosflowd 会按冲突跳过，不会覆盖。

行为约束：

- 启动时 GET `/ip/route?comment=<标记>&.proplist=...` 接管已有自有路由；每轮只刷新这一小集合，不拉全表。
- 新增前只按 `dst-address=D/32` 查同前缀路由：
  - 已有有效自有路由：不重复添加；
- 已有未标记静态路由且网关已指向 F：视为满足，不再添加（记录在 `extra_on_f`，其流量已计入 F 占用槽估算，但**永不删改它**）；
  - 存在动态路由、其他网关或无标记冲突：跳过并告警，不改动。
- 带标记但网关不符、disabled、非 main、重复等异常只告警，不修改。
- 删除只用查询到的 `.id` 且只删已验证的自有路由；删除失败下轮重试，不算成功。
- 进程退出/崩溃**不清空路由**；路由器上的标记路由保留，下次启动通过 comment 接管。运行前先 `dry_run=true` 只读审计默认路由、已有标记/冲突与遥测。
- 普通低效撤销只在并发压力持续确认后发生，并可作用于活跃路由：目的是阻止未来新连接再绕过门槛进入 F。它不主动断现有 conntrack，已有连接通常自然结束；但 rosflowd 不检查、不修改单连接状态，无法保证所有协议/NAT/重绑定或客户端重试都不受影响，也不承诺立即降低 `C_F_est`。无压力不撤。紧急保护与并发压力撤销是纯路由动作；本版本不做 connmark 无缝迁移。

## 4. RouterOS 7.23.5 前置配置

参考 [deploy/routeros-setup.rsc](deploy/routeros-setup.rsc)（复制后先按注释修改并人工检查，**不会**自动改默认路由或 NAT）：

1. **默认路由只走 WAN O**：检查 `/ip/route print where dst-address=0.0.0.0/0`。WAN F 不要添加默认路由，或加大其 distance；两条等 distance 默认路由会变 ECMP，普通流量也会被分到 F。
2. **WAN F 可达且 NAT 覆盖 F**：确认路由能解析 `fast_gateway`（网关 IP 或 PPPoE 接口名），并有 masquerade 覆盖 F 出口。
3. **Traffic Flow/IPFIX**：
   - `interfaces` 只列两条 WAN 的实际接口名（不是 interface-list 名）；避免 LAN/双接口重复计数；
   - `version=IPFIX`；`packet-sampling=no`（必须）；
   - `active-flow-timeout=15s`、`inactive-flow-timeout=10s`、`cache-entries=16k` 为起点，先在真机观察 CPU 与记录量；
   - 一个 target 指向运行 rosflowd 的 Linux IP:UDP 2055，`src-address` 可指定路由器源 IP；
- 启动后观察一两个模板刷新周期，确认 IPFIX 模板包含必要字段（src/dst IPv4、port、protocol、octetDeltaCount、流时间戳）。RouterOS 7.23.5 实测用 `flowStartSysUpTime(22)` / `flowEndSysUpTime(21)` 和 `systemInitTimeMilliseconds(160)`：程序从路由器 uptime 换算为 Unix 毫秒并处理 32 位毫秒回绕；也支持 flowStart/EndSeconds 与 flowStart/EndMilliseconds 直接字段（直接字段优先）。
4. **REST 用户与 HTTPS**：创建只用于本程序的路由读写用户，启用 `www-ssl`（自签证书时配置 `router.insecure_tls=true`）；建议限制 `www-ssl` 只允许 Linux 主机源地址访问。密码可直接写入权限 0600 的 `router.password`，也可只放 service 环境变量供 `router.password_env` 读取。
5. 确保 RouterOS 与 Linux 的时钟同步（NTP），流记录用路由器侧毫秒时间戳回填窗口。
6. 不需要、也不要为 rosflowd 配置 mangle、address-list 或独立 routing table。

## 5. Linux 安装与首次运行（先 dry_run）

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin rosflowd
sudo install -m 0755 rosflowd-linux-amd64 /usr/local/bin/rosflowd
sudo install -d -m 0755 /etc/rosflowd
sudo install -m 0600 config.example.json /etc/rosflowd/config.json
# 推荐：直接在 /etc/rosflowd/config.json 的 router.password 填 RouterOS 密码
# （配置文件权限保持 0600）。也可改用环境变量：
#   sudo install -m 0600 deploy/rosflowd.env.example /etc/rosflowd/rosflowd.env
#   编辑其中 ROSFLOW_ROUTER_PASSWORD，并保持 config.json 的 router.password 为空、password_env 指向该变量
sudo install -m 0644 deploy/rosflowd.service /etc/systemd/system/rosflowd.service
sudo systemctl daemon-reload
sudo /usr/local/bin/rosflowd -check -config /etc/rosflowd/config.json
sudo systemctl enable --now rosflowd
sudo journalctl -u rosflowd -f
```

示例配置默认 `dry_run: true`：会读路由、接收流、计算 PID 并在 `/status` 的 `pending_add/pending_remove` 展示打算做的操作，但**不写路由器**。先修改：

- `router.url`（https://路由器地址）、`insecure_tls`；
- `control.fast_gateway`（WAN F 的网关 IP 或 PPPoE 接口名）；
- `telemetry.candidate_cidrs`（默认 `0.0.0.0/0` 并排除非公网段；只统计源地址为候选目的 IP 的下载方向流）；
- 其他阈值按流量规模校准。

### Web 控制台（紧凑 SSE 摘要 + 服务端分页）

浏览器打开 `http://<服务器>:<status_listen 端口>/`（示例默认 `http://127.0.0.1:9090/`；对外监听请在配置中改 `status_listen` 并用防火墙限制来源）。页面资源全部内嵌在单二进制里，无 CDN、无外部依赖，带同源 CSP。

控制台包含：快线估算并发 C_F_est 对目标/硬保护进度、当前 cutoff 与 PID 明细、托管路由与同步计数、遥测健康与诊断、并发走势图、默认路由审计、目标 IP 效率排行（搜索/筛选/排序/分页）及明暗主题。

`/status` 与 SSE 只传**紧凑摘要**（KPI、PID、遥测槽、路由同步计数；不包含逐 IP 明细），即使目标池增长到数万 IP，推送仍是 KB 级。目标表改为独立的服务端筛选、排序、分页接口 `/ips`，浏览器一次只取当前页，不再在本地加载或排序完整列表。v0.2.7 前的 `/status` / SSE 每次推送完整 `ips[]`，目标池大时单帧可达数十 MB，会拖死浏览器；升级后诊断脚本若确实需要旧载荷可用 `/status?full=1`（明确 opt-in，勿用于轮询或 SSE）。

页面使用 `EventSource('/events')` 接收 **Server-Sent Events**：连接建立即收到一份当前摘要，之后每次状态更新推送 `event: status` + 单行 JSON `data`，服务端每 15s 发 keepalive 注释。断线由浏览器自动重连；不支持 EventSource 时自动降级为 5s 轮询 `/status`。收到摘要后页面按当前排序/筛选/页码请求一页 `/ips`；“立即刷新”按钮按需拉取 `/status` 与当前页，不拉全量。

```bash
curl -N http://127.0.0.1:9090/events     # SSE 流（紧凑摘要）
curl -s http://127.0.0.1:9090/status | python3 -m json.tool | less
curl -s 'http://127.0.0.1:9090/ips?page=1&page_size=50&sort=efficiency_bytes_per_conn_sec&order=desc&filter=all' | python3 -m json.tool | less
curl -s -i http://127.0.0.1:9090/healthz
```

`GET /ips` 查询参数（仅 GET；错误枚举规范回默认值，分页 clamp 到有效范围）：

- `page` 默认 1；`page_size` 默认 50、范围 1–200；`page` 超过末页时返回末页并在响应 `page` 标实际页。
- `filter=all|managed|eligible|active|pending|unmanaged`（默认 `all`）；`managed` 为托管或 owned，`unmanaged` 为两者皆非，`active` 为 `active_connections > 0`。
- `search=<IP 子串>`；`sort=ip|window_bytes|throughput_bps|efficiency_bytes_per_conn_sec|active_connections|connection_seconds|status|last_active_at`（默认 `efficiency_bytes_per_conn_sec`）；`order=asc|desc`（默认数值倒序、`ip` 正序）。status 优先级：pending(0) < 未入选(1) < 活跃外推(2) < eligible(3) < extra/owned(4) < managed(5)；并列按 IP 地址排序。
- 响应 `{items,total,total_ips,page,page_size,total_pages,sort,order,filter,search}`。`total` 是当前筛选/搜索后的行数，`total_ips` 是全部目标数；无匹配时 `items` 为 `[]`，`total_pages` 至少 1。只复制并序列化当前页。
- `GET /status` 默认省略 `ips` 字段；`GET /status?full=1` 保留完整旧载荷供一次性诊断。`/events` 初始帧与后续更新始终只含紧凑摘要。

关键字段：

- `telemetry.healthy/reasons/diagnostics`：最近流记录、序列缺口、重复/乱序/缺时间戳/无效 F 槽记录计数；`telemetry.slots`：F 占用槽估算（`configured/raw_total/guarded/safety_factor/fast_interface_id` 及按驻留类别拆分）；
- `ips[]`（`/status?full=1` 的完整列表或 `/ips` 的 `items[]`）：每 IP 的 `window_bytes`、`throughput_bps`、`connection_seconds`、`active_connections`、`efficiency_bytes_per_conn_sec`、`eligible`、是否 `owned`/`extra_on_f`、promote/evict 连续计数、是否待淘汰、`credit_bytes`（上次评估时衰减后的下载字节信用）。`eligible` 是滚动窗口内样本合格（含已完成突发）；`active_connections` 是控制时刻的活跃外推，两者独立；
- `pid`：`c_f_est`、目标/硬保护值、误差、积分/微分、`u`、`cutoff_bytes_per_conn_sec`、是否处于并发压力 `pressure`（`C_F_est >= target_connections`）、是否紧急；`runtime.route_credit_half_life_seconds` 为当前信用半衰期；`runtime.pinning_enabled` 及非空的 `pinning_fast_table/slow_table/fast_mark/slow_mark` 暴露连接固定配置；
- `routes`：标记安装数、有效托管数、`extra_on_f`、异常、待增删、默认路由审计、累计计数与最后错误；
- `warming_up`：启动 warmup 内不评估控制。

诊断卡还显示 `telemetry.slots` 的原始占用槽、保护估算、安全系数与 TCP established / closing / handshake-only、UDP/ICMP/其他分解；`/ips` 的 `active_connections` 列明确为短时活跃流估算。
### 日志

默认 `log_level=info` 输出到 stderr（systemd 下用 `journalctl -u rosflowd -f` 查看）。启动会打印版本、router、listen、mode、fast_gateway、route_distance/comment、周期/窗口等；收到首个导出及首批数据、遥测健康/降级/恢复、每个控制周期的 `c_f_est/target/hard/cutoff/u/candidate_ips/eligible_ips/pending_add/pending_remove`、路由新增/移除、冲突、限流失败、紧急撤离都会记录。`debug` 可加更细诊断；密码不会写入日志或 `/status`。

### 真机验收清单（启用写路由之前）

1. 用已知大文件下载核对：目的 IP 的 `window_bytes/throughput` 与接口计数同一数量级、`active_connections` 合理、方向正确；确认模板字段及 NAT 前后地址是否如假设。若方向/字段不符，先按实测适配，不能直接启用。
2. 对比一个“多连接但总流量低”的目标，确认 `efficiency` 明显低于高吞吐目标。
3. 在流量较少的时段下载一个大文件后关闭连接，等 `active_connections` 回落为 0，确认 `eligible` 仍为 true 且窗口内 `efficiency` 保持；下个控制周期该目标应能进入 `pending_add`/新增路由，而不是因“当前不活跃”被丢弃。
4. 校验 `/healthz`、不可恢复的丢包/序列缺口会标 `telemetry.healthy=false` 并冻结决策；恢复一个完整窗口后才重新健康。RouterOS UDP 包偶有乱序，小幅乱序在重组宽限内不会冻结遥测。
5. 备份路由器配置/路由表，人工核对默认路由、自有 comment 与冲突。
    **并确定 F 的 IPFIX 接口索引**：`telemetry.fast_interface_id` 必须指向 `fast_gateway` 的 ifIndex。先在 dry-run 用已知实际占用做一次性对照（`slots.raw_total` 应覆盖原有 F 流量且不至少算一个数量级），再开启写入。升级 RouterOS/重建接口后复核。
6. 将 `dry_run` 改为 `false`，建议先用很小 `max_routes`（如 100）、保守 `target_connections`、低负载测试路由新增/删除和 NAT 回程正常，再逐步放开；观察 RouterOS CPU、路由写入速度、F 的并发连接是否稳定接近目标而非越过 3000。
7. 要停止时直接 systemctl stop：进程不会删路由；需要清理时人工删除带专属 comment 的自有路由（或等以后手工维护，不会自动过期）。

## 6. 配置项

JSON 中 duration 必须是字符串（如 `"30s"`, `"24h"`）。完整示例见 [config.example.json](config.example.json)。

### router / 顶层

| 键 | 默认/示例 | 说明 |
| --- | --- | --- |
| `listen` | `0.0.0.0:2055` | rosflowd 接收 IPFIX 的 UDP 地址 |
| `dry_run` | 示例 true；程序默认 false | true 时永不写路由，只展示打算做的操作 |
| `log_level` | `info` | debug/info/warn/error |
| `status_listen` | `127.0.0.1:9090` | 空字符串关闭状态 HTTP |
| `router.url` | `https://192.168.88.1` | RouterOS 基址，不带路径 |
| `router.username` | `rosflowd` | REST 用户名 |
| `router.password` | `""` | 直接写 RouterOS 密码；非空时优先于环境变量。建议配置文件权限 0600 |
| `router.password_env` | `ROSFLOW_ROUTER_PASSWORD` | 未设置 `router.password` 时读取该环境变量；二者至少一个有效 |
| `router.insecure_tls` | true（自签示例） | 跳过 TLS 证书校验；有可信证书时设 false |
| `router.request_timeout` | `10s` | 单次 REST 超时 |

### telemetry

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `window` | `180s` | B/S/CE 的滑动窗口，应覆盖多个控制周期 |
| `warmup` | `60s` | 启动后只收数不评估控制的时间 |
| `stale_after` | `45s` | 超过则遥测不健康；必须 ≥ active timeout |
| `candidate_cidrs` | 必填，示例 0.0.0.0/0 | 可统计的远端目的源 IP 段，仅 IPv4 |
| `exclude_cidrs` | 非公网段 | 显式 [] 可清空默认排除 |
| `min_window_bytes` | 262144 | 窗口最小下载字节样本门槛 |
| `min_connection_seconds` | 0 | 最小连接槽秒样本门槛；默认不按持续时间淘汰，短突发也计入样本。需要压掉极短噪声时可调高 |
| `expected_flow_active_timeout` | `15s` | 必须与 RouterOS active-flow-timeout 一致；用于活跃连接外推与冻结提示 |
| `expected_flow_inactive_timeout` | `10s` | 与 RouterOS inactive-flow-timeout 一致；用于流状态保留 |
| `fast_interface_id` | 0（示例占位）；live 必填 | F 的 RouterOS IPFIX 接口索引；测试机 pppoe-out1=16。0 在 `dry_run=false` 时校验失败 |
| `slot_udp_hold` | 30s | UDP 静默后估计仍在 conntrack 占槽的**有效**驻留（不是 OS udp-timeout） |
| `slot_tcp_established_hold` | 15m | 未见 FIN/RST 的 TCP established 有效驻留上限；实机校准值，不等同 OS tcp-established-timeout 24h |
| `slot_tcp_closing_hold` | 30s | 已观察到 FIN/RST 的 TCP 释放宽限 |
| `slot_tcp_handshake_hold` | 10s | 仅见 SYN/SYNACK、无法确认 established 的短驻留，防止短握手累计 |
| `slot_icmp_hold` / `slot_other_hold` | 30s / 5m | ICMP 与其他协议占槽保留估算 |
| `slot_safety_factor` | 1.0 | raw 观测槽的增益，范围 1..10；v0.2.8 起与绝对余量一起组成仿射保护线，不再是单独的比例安全系数 |
| `slot_guard_margin` | 208 | 加法余量（连接数，0..10000）；`C_F_est = ceil(raw × factor + margin)`（raw=0时仍为0）。默认值来自25点独立审计，不是硬件上限；换负载/超时后重跑独立校准 |

### control

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `interval` | `30s` | 低频控制周期（不是流接收周期） |
| `target_connections` | 2200 | PID 目标估算并发（<hard） |
| `hard_limit_ests` | 2700 | 估算硬保护线，必须 >target 且 ≤3000 |
| `emergency_shed` | true | 达硬保护线时是否撤离活跃自有路由 |
| `fast_gateway` | 必填（示例 pppoe-outF） | 高带宽 WAN F 网关 IP 或 PPPoE 接口名 |
| `route_comment` | `rosflowd:elephant:v1` | 专属路由标记，1..200 字节，精确匹配所有权 |
| `route_distance` | 10 | 新增托管 /32 路由的 RouterOS distance，范围 1..255，可在配置中修改 |
| `max_routes` | 50000 | 托管路由上限，1..100000；满载有候选等待新增时只按衰减信用淘汰所需数量的空闲历史路由；未满不因信用删规则 |
| `idle_retention` | 24h | 未托管候选观测状态的最长保留；不会令已托管路由硬过期 |
| `route_credit_half_life` | 6h | 已观察下载字节信用的半衰期（必须 >0）；信用只在路由池满时决定空闲路由淘汰次序，是保留策略而非并发安全线，可按实际流量分布校准 |
| `min_dwell` | 5m | 新路由最短驻留，之后在并发压力下才可能撤销 |
| `keep_factor` | 0.8 | 并发压力下已有活跃路由保留阈值 = cutoff × keep_factor |
| `promote_ticks` / `evict_ticks` | 2 / 3 | 连续健康周期确认次数 |
| `max_adds_per_cycle` / `max_removes_per_cycle` | 8 / 4 | 每控制周期最多新增/撤销路由数 |
| `max_route_ops_per_sec` | 5 | 路由写操作令牌桶速率（burst=2×rate） |
| `base_cutoff_bytes_per_conn_sec` | 1048576 | PID 未偏置时的 CE 阈值（bytes/连接槽秒，示例约 8.4Mbps/连接） |

### pinning（v0.3.0，默认关闭）

| 字段 | 默认/测试机 | 说明 |
| --- | --- | --- |
| `enabled` | `false`；测试机 `true` | 启用连接级 WAN 固定；必须 `dry_run=false` |
| `slow_gateway` | 必填（示例 `198.51.100.1`，按实际网关填写） | 慢线 O 专用表的默认网关；已有主默认路由只审计不改写 |
| `fast_mark` / `slow_mark` | `wan_pppoe` / `wan_ether2` | 已有 WAN connmark，必须不同且非 `no-mark`；预检要求各有一条启用的产生规则 |
| `fast_table` / `slow_table` | `rosflowd-f` / `rosflowd-o` | 两张独立自定义路由表名，不得相同或 `main` |
| `interface_list` | `LAN` | 只给从 LAN 进入的既有连接包设置 routing-mark，回程/本地目的不受影响 |

表内托管默认路由注释为 `rosflowd:pin:route:f|o`，pin mangle 规则注释为 `rosflowd:pin:rule:f|o`。不创建任何 address-list；若未来目标集合改用 address-list 需要单独做 50k 容量评估（v0.3.0 不依赖它）。

### pid

`kp`=0.6, `ki`=0.002, `kd`=0.2, `cutoff_scale`=2.0, `deadband`=0.05, `output_limit`=2.0, `integral_limit`=1.0, `max_output_step`=0.2。全部需按实际流量分布校准；`max_output_step` 限制每次阈值变化幅度，避免 PID 过冲导致名单抖动。

## 7. 明确限制（不要误当成硬保证）

- **Traffic Flow 是估算，不是 conntrack 精确表**：流记录要等超时/再次上报才到，短连接可能延迟才见到，UDP 丢包会少计。v0.2.4 起已完成短突发可入选。`active_connections` 只是短时活跃流。v0.2.5 起 `C_F_est` 改用双边流量+有效驻留模型，包含F原有流量和部分空闲槽；v0.2.6 把驻留改为有界校准值并乘1.5，解决长驻留错误累计单调上升。v0.2.8 的25点全天独立审计显示固定比例残差大且方向随负载变化，改用 `raw×1.0+208` 的仿射保守余量，25点均覆盖实际F。它仍不是内核精确3000计数：完全静默超出驻留或被NAT拆分的流可能低估，高流量也可能高估；必须持续用实际对照并保留余量，不能替代 RouterOS 自身限制。
- **可见性**：Traffic Flow 只统计经 RouterOS CPU 的流量；硬件卸载/部分 FastTrack 流量可能看不到。必须用已知下载核对；若关键流量被卸载，本程序统计不到。
- **方向与字段**：假定导出方向为远端 D → 本侧的回复流，源地址 D 为被统计目的 IP；模板必须含可用的流起止时间戳。RouterOS 7.23.5 的实测模板使用 sysUptime + systemInitTimeMilliseconds，已由解码器支持；其它 RouterOS 版本、不同模板或 NAT 配置仍需先 dry-run 核对，不匹配时不应启用写入。
- **时钟**：回填与活跃外推使用流时间戳，路由器与 Linux 应 NTP 同步；时钟偏差会扭曲窗口。
- **UDP 单播与乱序**：仅一个 exporter、一个 rosflowd 实例；重复导出或重复实例会重复计数。RouterOS 的 UDP 导出包可能乱序：程序立即计入收到的记录数据，并按序列号在约 1 秒重组宽限内等待空洞补齐；超过宽限的缺口、异常时间戳或过期数据才使遥测不健康并冻结控制。
- **路由切换与 v0.3.0 pinning**：未启用 pinning 时，新增/撤销 main `/32` 可能让旧连接的后续包改走另一 WAN，NAT/路由失配可导致断流；不提供无缝迁移。启用且预检成功时，已带正确 WAN connmark 的 LAN 出向 TCP/UDP 连接固定在原 WAN，主路由增删只影响新连接；物理 WAN 故障、PPPoE 重连、清 conntrack、非 LAN/路由器自身流量、无标记旧连接、FastTrack 绕过不在保证范围。部署前必须用真实长 TCP/UDP 与 NAT 验证。
- **仅 IPv4**：IPv6 流不参与。
- **低配/内存**：几万条静态路由需要足够 RAM/FIB；虽有 512MB 可用通常可行，但路由批量导入/回收与 RouterOS CPU 需真实硬件测量。本程序只把历史池限制在 `max_routes`，不承诺任意硬件无感。
- **真机验证范围**：v0.2.3 验证模板/时间戳、UDP乱序、过滤与隔离TEST-NET路由增删；v0.2.4 真实Traffic Flow、`dry_run=false`实测高CE目标经`/32 -> pppoe-out1`（distance10）分流。v0.2.5暴露旧活跃流估算低估约10倍后改用被动槽模型；v0.2.6修正其24h驻留泄漏导致单调上升。校准用**一次性授权conntrack快照仅作对照**（运行时完全被动、不读表），Ether2/PPPoE按`connection-mark`分开：有界驻留raw在175～223浮动、系数1.5得约262～335，同刻真实F280；此前泄漏模型曾把真实约300估到969。结果随流量/超时变化，生产前必须备份、dry-run对照并留余量。

## 8. 构建与测试

```bash
gofmt -w cmd internal
go test ./... -count=1
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=0.3.1" -o rosflowd-linux-amd64 ./cmd/rosflowd
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=0.3.1" -o rosflowd-linux-arm64 ./cmd/rosflowd
```

测试覆盖：配置校验；IPFIX 模板/时间戳/序列；流区间字节/连接槽秒/重复报告去重/失序/缺口冻结/窗口滑动；已完成短突发（含亚秒流）在活跃外推归零后仍合格并可被提升；PID 符号、死区、抗饱和、斜率限制、冻结恢复；连续确认/滞回/最短驻留/并发压力才撤销低效路由/容量只驱逐空闲/紧急撤离；自有 comment 与冲突保护、REST 过滤和限速；假 RouterOS REST 与真实 UDP IPFIX 的端到端测试。
测试覆盖补充：IPFIX 接口/控制位解码；双向 F conversation 合并；established/closing/handshake-only/UDP 驻留边界；安全系数取整与非 F 流量排除；无效槽时间戳冻结；总 F guard 替代仅 owned active 估算并触发紧急保护。
v0.2.8 增加：`slot_guard_margin` 配置校验；仿射增益/加法余量与零观测零 guard；25 个独立审计样本的保护包络回归测试（含最小105条余量）。
v0.2.10 增加：被动流报告的增量字节去重/epoch 重置与空闲计数清理；信用半衰期和惰性衰减；无压力保留空闲路由；信用只在池满时为所需名额淘汰（较新低贡献也可先于较旧大户）；并发压力冻结新增、取消恢复后的待淘汰、持续确认后撤销低效托管路由；半衰期及池满名额边界测试。v0.2.10 修正容量淘汰后同一遥测 epoch 仍存活时信用基线丢失导致旧信用复活：退出托管时清零信用但保留增量基线，只累计后续新增字节，并加回归测试。

v0.3.0 增加：可选 `pinning` 配置校验（dry-run 禁止、表/标记/网关约束）；`internal/pinning` 幂等对账、路由表 FIB 激活、connmark 产生规则预检、默认路由 active 等待、外来默认路由冲突保护、失败回滚与自有对象限定清理的假 REST 单测。测试机 RB5009 RouterOS 7.23.5 实测：启用 pinning 后，旧 O TCP 在新增 `/32` 后仍标 `wan_ether2` 并完成 1.5MB/200；旧 F 100MB TCP 在移除 `/32` 后仍标 `wan_pppoe` 并完整完成（HTTP200、约19.1MB/s），同刻新 TCP 标 `wan_ether2` 走 O；控制器重启保持 v0.3.0 健康。另做 50k address-list 压力试验：用 RouterOS 调度器直接装载 49,981 条耗时约200s（逐条 REST 更慢），free-memory 约少22MB；6 并发×25MB 下载合计150MB，未pin基线约32–39MB/s、带50k列表标记路由约43MB/s（WAN波动大，不作提速结论）。该试验对象已全部清理，最终 pinning 实现不使用 address-list，所以 50k 列表不是运行依赖。

v0.3.1：仅发布卫生修正，将 README 与测试夹具中的真实网关、公网/内网观测地址替换为 RFC 5737 文档保留地址；不改变运行时路由、pinning 或并发控制逻辑，不新增凭据。

## 9. CI 与自动发布

`.github/workflows/ci.yml`：

- 推送到 `main`、Pull Request 或手动触发时：检查 `gofmt`、`go vet ./...`、`go test ./... -count=1`，并交叉编译 linux/amd64、linux/arm64 做构建冒烟。
- 推送形如 `v0.3.1` 的 tag 时：测试通过后构建静态二进制，把二进制、README、示例配置、RouterOS 模板、systemd 单元、env 示例和 `checksums.txt` 发布到 GitHub Release。重复推送同一 tag 会更新已有 Release 的资产。

```bash
git tag -a v0.3.1 -m "rosflowd v0.3.1"
git push origin v0.3.1
```

本地 `make dist VERSION=0.2.9` 与 CI 使用相同构建方式；Release 的版本号来自 tag（去掉前缀 `v`），会覆盖 `cmd/rosflowd/main.go` 里的默认版本。

## 10. 文件

- `config.example.json` — v2 示例（dry_run=true）
- `deploy/routeros-setup.rsc` — Traffic Flow 模板 + 默认路由/NAT/REST 检查说明（无 mangle/address-list）
- `deploy/rosflowd.service` — systemd 单元
- `deploy/rosflowd.env.example` — 密码环境变量占位
- `Makefile` — 测试/交叉编译
- `.github/workflows/ci.yml` — CI 与 tag 自动发布
