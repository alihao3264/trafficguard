# 流量卫士（TrafficGuard）for 飞牛 fnOS

自研 FPK 应用：支持迅雷上传 / 下载双向精准限速，并保留按账号、应用账号、程序统计上传下载流量与设置上传限速、月上传额度能力，界面采用清爽的浅色飞牛原生风格。

- 当前版本：1.4.1
- 入口：飞牛应用中心 → 流量卫士（网关路径 `/app/trafficguard`，走飞牛登录态，无需额外端口）
- 数据目录：`/var/apps/trafficguard/var/`（`config.json` 规则与迅雷限速配置、`usage.json` 用量）

## 1.4.1 更新内容

- **修复端口冲突**：服务端口由 39090 调整为 39091，避免与同机 CowRefill 默认端口 39090 冲突导致应用启用失败。

## 1.4.0 更新内容

- **全新界面**：整体布局、卡片、配色与交互按「迅雷限速」优化，首页直接管理迅雷上传 / 下载双向限速。
- **迅雷上传限速**：nftables 按迅雷应用账号 `xunlei-app` 标记出站流量，tc HTB 限速。
- **迅雷下载限速**：conntrack 标记迅雷连接，ifb 入站整形按连接限速，不依赖迅雷自带设置。
- **自动恢复与一键全速**：开机、重启或规则丢失时自动重新应用；支持「恢复全速」。
- **完整保留旧功能**：实时监控、用量统计、反代归属账号、通用账号 / 程序上传限速与月额度、环境诊断。
- **规则引擎统一**：迅雷专用通道与普通规则共用同一张 nft 表与 root HTB；迅雷限速生效时自动避开普通规则冲突。

> 升级提示：如 NAS 上同时装过独立版「迅雷限速（xunleiguard）」，请先停用或卸载它再启用 1.4.0 的迅雷限速，避免两套应用同时改同一张网卡的 tc 规则。

## 功能

1. **迅雷限速（首页）**：按上传 / 下载两个方向分别设置 Mbps 限速，支持 0.1 Mbps 步进、实时速率与累计流量、底层规则诊断。
2. **实时监控**：按飞牛账号（uid）与按程序显示当前上传 / 下载速率，内核级 AF_PACKET 抓包统计。
3. **用量统计**：按天存储，可查今天 / 昨天 / 近 7 天 / 近 30 天 / 本月每账号、每程序用量；网页 / 手机 App 经 Nginx 反代的流量可归属到指定账号。
4. **限速规则**：可给单个账号、应用账号或单个程序设置上传限速、月上传额度、超额降速或断网。
5. **环境诊断**：一键查看 tc / nft / cgroup2 / ifb / 网卡等底层状态。

## 实现原理

- **统计**：AF_PACKET 抓取出入包，按五元组反查套接字 inode 归属 pid/prog 与 uid，按秒聚合。
- **迅雷上传限速**：nftables `meta skuid <xunlei-app uid> meta mark set 0x64` 打标 → tc HTB class `1:100`。
- **迅雷下载限速**：nftables 打 `ct mark 0x64`，主网卡 ingress 重定向到 `ifbxl0`，ifb 上按 `ct mark` 分流到 HTB class `1:200`。
- **普通账号限速**：nftables `meta skuid <uid> meta mark set <200+idx>` → tc HTB class `1:<200+idx>` / `drop` 断网。
- **程序限速**：匹配进程移入 cgroup v2 `tg_<id>`，nftables `socket cgroupv2 level 1` 打标 → tc HTB。
- 清理：卸载时 `trafficguard -cleanup` 清理 nft 表、root qdisc、ifb 与入站重定向。

## 已知边界

- 迅雷专用限速按 `xunlei-app` 应用账号生效；通过其他账号运行的迅雷不会命中专用通道（仍可用普通规则单独限制）。
- 「断网」针对整个 uid 生效，建议优先用「降速」。
- 仅统计经过默认出口网卡（如 enp1s0）的流量；容器网桥、VPN 等无法归属到具体进程的流量归到「未识别流量」。

## 源码与构建

- 源码：`C:\Users\L\dev\trafficguard\src\`（Go，纯标准库）
- 交叉编译：`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist\trafficguard .`
- 打包：拷贝二进制到 `pkg\app\bin\trafficguard`，在 `pkg` 目录运行 `fnpack.exe build` 生成签名 FPK
