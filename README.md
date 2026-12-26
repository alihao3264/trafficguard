# 流量卫士（TrafficGuard）for 飞牛 fnOS

自研 FPK 应用：按账号 / 按程序统计上传下载流量，并对单账号、单程序做上传限速与月流量额度，避免迅雷等程序跑满上传导致家宽被限速或封停。

- 当前版本：1.1.4（已安装在 NAS，状态 running）
- 入口：飞牛应用中心 → 流量卫士（网关路径 `/app/trafficguard`，走飞牛登录态，无需额外端口）
- 数据目录：`/usr/local/apps/@appdata/trafficguard/`（`config.json` 规则、`usage.json` 用量）

## 更新记录

- 1.1.4：无生效规则时彻底删除 nftables 表不留空壳。
- 1.1.3：「未识别流量」不再作为可选限速目标（无法按进程归属）；本应用加中文名。
- 1.1.2：程序下拉按「近期有流量的程序 / 其他运行中的程序」分组；账号名称去重（如 www-data 不再出现两遍）；补全飞牛系统服务的中文名。
- 1.1.1：修复「保存规则后不出现」——`saveConfigLocked` 在已持写锁时又取读锁导致自锁（RWMutex 不可重入），接口请求永久挂起；改为不再重复加锁，并新增 `api` 自检走真实 HTTP 路由验证保存/列出/删除全链路。
- 1.1.0：新增实时进程清单（扫描 /proc）作为「单个程序」下拉选项；程序与账号中文化显示（迅雷、qBittorrent、Nginx 网页服务等）；手动输入关键字保存时自动对齐到真实进程名；规则保存加超时与可见提示（toast）。

## 功能

1. **实时监控**：按飞牛账号（uid，含账号名）与按程序（进程名，如 `xunlei-pan-cli`、`mihomo`）显示当前上传/下载速率，内核级 AF_PACKET 抓包统计，不依赖程序自身限速。
2. **用量统计**：按天存储，可查任意日期区间的每账号 / 每程序上传、下载字节数。
3. **限速与月额度**：可给单个账号或单个程序设置
   - 月上传额度（GB）
   - 超限动作：降速到指定速率（默认 128 kbps）或断网（block）
   - 立即生效，每 30 秒自动重新校验并应用；重启后规则从 `config.json` 恢复。
4. **环境诊断**：一键查看 tc / nft / cgroup2 / 网卡 / 内核模块状态，便于排障。

## 实现原理

- **统计**：AF_PACKET 抓取出入包，按五元组反查套接字 inode 归属 pid/prog 与 uid，按秒聚合。
- **账号限速**：nftables `meta skuid <uid> meta mark set 0x64` 打标 → tc HTB 限速 / `drop` 断网。
- **程序限速**：把匹配进程移入 cgroup v2 `tg_<id>`，nftables `socket cgroupv2 level 1` 打标 → tc HTB。
- 清理：卸载时 `trafficguard -cleanup` 恢复原状（删除 nft 表与 tc qdisc）。

## 已知边界

- 仅限**上传方向**（下载限速暂未实现）。
- 仅统计经过默认出口网卡（enp1s0）的流量；容器内 NAT 流量归属到对应程序/容器，但可能显示为「未识别」。
- 「断网」针对整个 uid 生效（该账号全部连接被 drop），建议优先用「降速」。
- 未签名 FPK，仅限本机安装；升级需先卸载再装（数据目录会保留）。

## 源码与构建

- 源码：`C:\Users\L\dev\trafficguard\src\`（Go，纯标准库）
- 交叉编译：`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist\trafficguard .`
- 打包：拷贝二进制到 `pkg\app\bin\trafficguard`，在 `pkg` 目录运行 `fnpack.exe build --nosign` 生成 `pkg\trafficguard.fpk`
- 安装脚本：`tools\install_via_api.ps1`（未签名包需带 fingerprint 确认）