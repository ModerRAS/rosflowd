# rosflowd v2 — Traffic Flow 低频调节的“连接效率”象流路由控制器

`rosflowd` 在 Linux 上被动接收 RouterOS Traffic Flow 的 IPFIX/UDP，按**远端目的 IP** 计算连接效率，用低频 PID 调整阈值，把高效率目标通过高带宽 WAN F 的 `main` 表 `/32` 静态路由分流出去；其他流量继续走默认的另一条 WAN O。

> 本项目已从 v1（IPFIX 总字节 Top-N + address-list + mangle）**重写为 v2**。配置 schema 与旧版不兼容：不再写 address-list，不再使用 mangle，也不需要每轮扫描 conntrack。

## 1. 它解决什么问题

高带宽 WAN F 受约 3000 条**总并发连接**限制，但带宽很大；WAN O 承接默认流量。目标是让 F 用尽可能少的并发连接槽承载尽可能多的数据，因此不能按“总下载字节”选目标，而要按**连接效率**：

```text
B_i(W)  窗口 W 内目的 IP i 的下载字节（反向流 D -> 本侧）
S_i(W)  同一窗口内该 IP 的活跃连接秒（流活动区间的时间积分）
CE_i = B_i(W) / S_i(W)    单位：bytes / connection-second
```

`CE_i` 是“每条活跃连接平均贡献多少 bytes/s”。连接很多但流量小的目标 `CE_i` 低，会被过滤在高带宽线之外；少数高吞吐连接的目标 `CE_i` 高，优先走 F。

控制流程：

1. RouterOS 以 IPFIX 被动推送两条 WAN 的流记录（不采样；无 per-flow 实时查询）。
2. `rosflowd` 用流开始/结束时间戳、增量字节和五元组去重，维护每目的 IP 的窗口 `B_i`、`S_i`、`CE_i` 和估算活跃连接数。
3. 每 **30s**（默认）才做一次控制评估；PID 根据 F 上托管目标估算并发 `C_F_est` 调整效率阈值 `cutoff`，不按秒改路由。
4. **短突发也是有效样本**：`eligible` 取决于滚动窗口内的字节、连接槽秒、`CE_i > 0`，不要求控制 tick 那一刻仍有活跃连接。目标连续 `promote_ticks` 个周期满足 `CE_i >= cutoff` 才新增；一条已经下完并关闭的高效率短连接，仍可在下一个 tick 将该目标写入 F，让它的后续连接直接命中。`active_connections` 只用于容量估算和安全删路由，不作为入选前提。
5. 已有路由有 `keep_factor` 滞回、`evict_ticks` 连续确认、`min_dwell` 最短驻留和每周期新增/撤销上限；活跃路由绝不因低效被撤（紧急保护除外）。空闲的历史高流量路由保留 `idle_retention`（默认 24h），使路由池可积累大量历史重目标；路由闲置本身不占 F 的连接，只有之后真实流经它的连接才计入。
6. 选中目标写入 RouterOS `main` 表：`D/32 -> fast_gateway`，带专属 comment。默认路由必须只走 WAN O。

## 2. PID 与防抖（默认值保守，可校准）

```text
e = (target_connections - C_F_est) / target_connections
I = clamp(I + e*dt, -integral_limit, +integral_limit)
D = -(C_F_est - C_F_prev)/dt / target_connections
u_raw = kp*e + ki*I + kd*D
u = clamp(prev_u + clamp(u_raw - prev_u, -max_output_step, +max_output_step), -output_limit, output_limit)
cutoff = base_cutoff_bytes_per_conn_sec * exp(-cutoff_scale * u)
```

- `C_F_est < target` → u 增大 → cutoff 降低 → 逐步放宽准入；超过目标则升高阈值、淘汰低效目标。
- 死区内保持输出；积分抗饱和；遥测不新鲜/不可恢复的序列缺口/无效时间戳时冻结 PID 并停止增删路由。短暂乱序包在重组宽限内不判丢包。
- 默认 `target_connections=2200`、`hard_limit_ests=2700`，为 3000 上限和估算误差留余量。默认增益（kp=0.6, ki=0.002, kd=0.2, cutoff_scale=2.0, max_output_step=0.2）只是保守起点，**必须**用真机流量与 `/status` 校准。
- 防跳变默认：控制周期 30s、窗口 180s、warmup 60s、promote_ticks=2（约 60s 确认）、evict_ticks=3（约 90s）、keep_factor=0.8、min_dwell=5m、每周期最多新增 8/撤销 4、路由写操作限速 5 ops/s burst 10。
- `emergency_shed=true`：估算 `C_F_est >= hard_limit_ests` 时停止新增并按 CE 从低到高撤离活跃托管路由，直到估算值回落。这会**中断被撤目标的已建立连接**；关闭则只停止新增，没有硬保护。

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
  - 已有未标记静态路由且网关已指向 F：视为满足，不再添加（保守计入 `extra_on_f` 和 `C_F_est`，但**永不删改它**）；
  - 存在动态路由、其他网关或无标记冲突：跳过并告警，不改动。
- 带标记但网关不符、disabled、非 main、重复等异常只告警，不修改。
- 删除只用查询到的 `.id` 且只删已验证的自有路由；删除失败下轮重试，不算成功。
- 进程退出/崩溃**不清空路由**；路由器上的标记路由保留，下次启动通过 comment 接管。运行前先 `dry_run=true` 只读审计默认路由、已有标记/冲突与遥测。
- 新增或撤销静态 `/32` 路由会影响该目标已建立连接（后续包可能切换 WAN/NAT 而断流），撤销前必须等估算活跃连接为 0（紧急撤离除外）。本版本不做 connmark 无缝迁移。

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

### Web 控制台（内嵌 SSE 实时推送）

浏览器打开 `http://<服务器>:<status_listen 端口>/`（示例默认 `http://127.0.0.1:9090/`；对外监听请在配置中改 `status_listen` 并用防火墙限制来源）。页面资源全部内嵌在单二进制里，无 CDN、无外部依赖，带同源 CSP。

控制台包含：快线估算并发 C_F_est 对目标/硬保护进度、当前 cutoff 与 PID 明细、托管路由与同步计数、遥测健康与诊断、并发走势图、默认路由审计、目标 IP 效率排行（搜索/筛选/排序/分页）及明暗主题。

页面使用 `EventSource('/events')` 接收 **Server-Sent Events**：连接建立即收到一份当前快照，之后每次状态更新推送 `event: status` + 单行 JSON `data`，服务端每 15s 发 keepalive 注释。断线由浏览器自动重连；不支持 EventSource 时自动降级为 5s 轮询 `/status`。“立即刷新”按钮按需拉取当前 JSON。

```bash
curl -N http://127.0.0.1:9090/events     # SSE 流
curl -s http://127.0.0.1:9090/status | python3 -m json.tool | less
curl -s -i http://127.0.0.1:9090/healthz
```

关键字段：

- `telemetry.healthy/reasons/diagnostics`：最近流记录、序列缺口、重复/乱序/缺时间戳计数；
- `ips[]`：每 IP 的 `window_bytes`、`throughput_bps`、`connection_seconds`、`active_connections`、`efficiency_bytes_per_conn_sec`、`eligible`、是否 `owned`/`extra_on_f`、promote/evict 连续计数、是否待淘汰。`eligible` 是滚动窗口内样本合格（含已完成突发）；`active_connections` 是控制时刻的活跃外推，两者独立；
- `pid`：`c_f_est`、目标/硬保护值、误差、积分/微分、`u`、`cutoff_bytes_per_conn_sec`、是否紧急；
- `routes`：标记安装数、有效托管数、`extra_on_f`、异常、待增删、默认路由审计、累计计数与最后错误；
- `warming_up`：启动 warmup 内不评估控制。

### 日志

默认 `log_level=info` 输出到 stderr（systemd 下用 `journalctl -u rosflowd -f` 查看）。启动会打印版本、router、listen、mode、fast_gateway、route_distance/comment、周期/窗口等；收到首个导出及首批数据、遥测健康/降级/恢复、每个控制周期的 `c_f_est/target/hard/cutoff/u/candidate_ips/eligible_ips/pending_add/pending_remove`、路由新增/移除、冲突、限流失败、紧急撤离都会记录。`debug` 可加更细诊断；密码不会写入日志或 `/status`。

### 真机验收清单（启用写路由之前）

1. 用已知大文件下载核对：目的 IP 的 `window_bytes/throughput` 与接口计数同一数量级、`active_connections` 合理、方向正确；确认模板字段及 NAT 前后地址是否如假设。若方向/字段不符，先按实测适配，不能直接启用。
2. 对比一个“多连接但总流量低”的目标，确认 `efficiency` 明显低于高吞吐目标。
3. 在流量较少的时段下载一个大文件后关闭连接，等 `active_connections` 回落为 0，确认 `eligible` 仍为 true 且窗口内 `efficiency` 保持；下个控制周期该目标应能进入 `pending_add`/新增路由，而不是因“当前不活跃”被丢弃。
4. 校验 `/healthz`、不可恢复的丢包/序列缺口会标 `telemetry.healthy=false` 并冻结决策；恢复一个完整窗口后才重新健康。RouterOS UDP 包偶有乱序，小幅乱序在重组宽限内不会冻结遥测。
5. 备份路由器配置/路由表，人工核对默认路由、自有 comment 与冲突。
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
| `max_routes` | 50000 | 托管路由上限，1..100000；满载只淘汰空闲历史 |
| `idle_retention` | 24h | 空闲历史路由保留时间 |
| `min_dwell` | 5m | 新路由最短驻留，之后才可能因低 CE 标待淘汰 |
| `keep_factor` | 0.8 | 已有活跃路由保留阈值 = cutoff × keep_factor |
| `promote_ticks` / `evict_ticks` | 2 / 3 | 连续健康周期确认次数 |
| `max_adds_per_cycle` / `max_removes_per_cycle` | 8 / 4 | 每控制周期最多新增/撤销路由数 |
| `max_route_ops_per_sec` | 5 | 路由写操作令牌桶速率（burst=2×rate） |
| `base_cutoff_bytes_per_conn_sec` | 1048576 | PID 未偏置时的 CE 阈值（bytes/连接槽秒，示例约 8.4Mbps/连接） |

### pid

`kp`=0.6, `ki`=0.002, `kd`=0.2, `cutoff_scale`=2.0, `deadband`=0.05, `output_limit`=2.0, `integral_limit`=1.0, `max_output_step`=0.2。全部需按实际流量分布校准；`max_output_step` 限制每次阈值变化幅度，避免 PID 过冲导致名单抖动。

## 7. 明确限制（不要误当成硬保证）

- **Traffic Flow 是估算，不是 conntrack 精确表**：流记录要等超时/再次上报才到；短连接可能延迟才见到，活跃连接数有外推误差；UDP 丢包会少计。`C_F_est` 不是 RouterOS 内核精确 3000 计数，目标/硬保护值是软控制，不能阻止单个 IP 在采样间隔内突发数千连接。v0.2.4 起已完成短突发可以入选路由，但 `active_connections`/`C_F_est` 仍是 tick 时刻估算：极短连接的峰值并发可能落在两个 tick 之间，不能把软保护当作瞬时硬限流。
- **可见性**：Traffic Flow 只统计经 RouterOS CPU 的流量；硬件卸载/部分 FastTrack 流量可能看不到。必须用已知下载核对；若关键流量被卸载，本程序统计不到。
- **方向与字段**：假定导出方向为远端 D → 本侧的回复流，源地址 D 为被统计目的 IP；模板必须含可用的流起止时间戳。RouterOS 7.23.5 的实测模板使用 sysUptime + systemInitTimeMilliseconds，已由解码器支持；其它 RouterOS 版本、不同模板或 NAT 配置仍需先 dry-run 核对，不匹配时不应启用写入。
- **时钟**：回填与活跃外推使用流时间戳，路由器与 Linux 应 NTP 同步；时钟偏差会扭曲窗口。
- **UDP 单播与乱序**：仅一个 exporter、一个 rosflowd 实例；重复导出或重复实例会重复计数。RouterOS 的 UDP 导出包可能乱序：程序立即计入收到的记录数据，并按序列号在约 1 秒重组宽限内等待空洞补齐；超过宽限的缺口、异常时间戳或过期数据才使遥测不健康并冻结控制。
- **路由切换中断**：新增/撤销 /32 路由可能影响已建立连接；不提供无缝迁移。紧急撤离也会断流。
- **仅 IPv4**：IPv6 流不参与。
- **低配/内存**：几万条静态路由需要足够 RAM/FIB；虽有 512MB 可用通常可行，但路由批量导入/回收与 RouterOS CPU 需真实硬件测量。本程序只把历史池限制在 `max_routes`，不承诺任意硬件无感。
- **真机验证范围**：v0.2.3 在 RouterOS 7.23.5 测试环境验证了模板/时间戳解码、UDP 乱序容忍、`.proplist`/comment 过滤、隔离 comment 与 TEST-NET 合成流的 REST 增删；v0.2.4 在测试路由器上以真实 Traffic Flow、`dry_run=false` 实测了高 CE 目标经 static `/32 -> pppoe-out1`（distance 10）分流及 PID/路由反馈。实际效果取决于流量分布与参数标定；生产启用前仍应备份并先小规模观察，不能把测试环境结果当作所有网络上的容量保证。

## 8. 构建与测试

```bash
gofmt -w cmd internal
go test ./... -count=1
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=0.2.4" -o rosflowd-linux-amd64 ./cmd/rosflowd
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=0.2.4" -o rosflowd-linux-arm64 ./cmd/rosflowd
```

测试覆盖：配置校验；IPFIX 模板/时间戳/序列；流区间字节/连接槽秒/重复报告去重/失序/缺口冻结/窗口滑动；已完成短突发（含亚秒流）在活跃外推归零后仍合格并可被提升；PID 符号、死区、抗饱和、斜率限制、冻结恢复；连续确认/滞回/最短驻留/容量只驱逐空闲/紧急撤离；自有 comment 与冲突保护、REST 过滤和限速；假 RouterOS REST 与真实 UDP IPFIX 的端到端测试。

## 9. CI 与自动发布

`.github/workflows/ci.yml`：

- 推送到 `main`、Pull Request 或手动触发时：检查 `gofmt`、`go vet ./...`、`go test ./... -count=1`，并交叉编译 linux/amd64、linux/arm64 做构建冒烟。
- 推送形如 `v0.2.4` 的 tag 时：测试通过后构建静态二进制，把二进制、README、示例配置、RouterOS 模板、systemd 单元、env 示例和 `checksums.txt` 发布到 GitHub Release。重复推送同一 tag 会更新已有 Release 的资产。

```bash
git tag -a v0.2.4 -m "rosflowd v0.2.4"
git push origin v0.2.4
```

本地 `make dist VERSION=0.2.4` 与 CI 使用相同构建方式；Release 的版本号来自 tag（去掉前缀 `v`），会覆盖 `cmd/rosflowd/main.go` 里的默认版本。

## 10. 文件

- `config.example.json` — v2 示例（dry_run=true）
- `deploy/routeros-setup.rsc` — Traffic Flow 模板 + 默认路由/NAT/REST 检查说明（无 mangle/address-list）
- `deploy/rosflowd.service` — systemd 单元
- `deploy/rosflowd.env.example` — 密码环境变量占位
- `Makefile` — 测试/交叉编译
- `.github/workflows/ci.yml` — CI 与 tag 自动发布
