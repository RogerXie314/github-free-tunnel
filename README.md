# GitHub 自由通道

一个常驻 Windows 托盘的小工具，让浏览器、桌面 AI 客户端、AI 编程工具、命令行在不依赖任何付费代理的前提下访问 GitHub。

不需要订阅、不需要境外服务器、不需要安装规则文件。双击一个 exe 就能用。

## 它解决什么问题

GitHub 在全球有上百个入口 IP（微软 Azure + Fastly 节点）。国内的问题不是"完全连不上"，而是三件事叠加：

1. **DNS 被污染** —— 域名解析到错误地址，浏览器直接报错
2. **部分 IP 被针对性阻断** —— TCP 能连上，但 TLS 握手被重置
3. **封锁是动态的** —— 上午能用的 IP，下午就废了

所以"能 ping 通"不代表"能用"，"用某个 IP 能用"也不代表"十分钟后还能用"。

## 工作原理

1. **DoH 拿真实 IP** —— 通过阿里 / 腾讯的 DNS over HTTPS（国内可达）解析 GitHub 各域名，绕开污染
2. **真实探针筛选** —— 对每个候选 IP 做完整 TLS 握手并真正发一次 HTTP 请求，看首行状态码，把"TCP 能连但握手被重置"的假节点挑掉
3. **本地隧道 + PAC** —— 启动 127.0.0.1:7899 隧道，通过系统 PAC 只接管 GitHub 域名，其他网站直连
4. **运行时自学习** —— 记录每个 IP 的实际传输速率，用指数滑动平均排序，好用的权重上升、差的降权
5. **失败自动换线** —— 连接失败立即让缓存失效并重新优选；15 秒没收到任何数据判定为"假通"直接掐断换 IP
6. **后台轮询** —— 每 5 分钟重新优选一轮，封锁变化时自动跟上

## 快速开始

1. 下载 `GitHub自由通道.exe`（在仓库文件列表里点开，右上角 Download raw file）
2. 双击运行，托盘出现盾牌图标（没有主界面）
3. 浏览器刷新即可；已经在跑的 AI 应用需要退出重开一次
4. 需要用 `git clone / push` 时，右键托盘勾选「给 Git 设置代理」

详细说明见 [使用说明.md](使用说明.md)。

## 常见问题

**第一次双击被 Windows 拦了**
显示"Windows 已保护你的电脑"是因为 exe 没有数字签名。点"更多信息"→"仍要运行"。

**浏览器还是打不开 GitHub**
PAC 有缓存，重启浏览器；或者右键托盘点「测试当前连通性」看当前哪些站点通。

**`git push` 报 `Failure when receiving data from the peer`**
偶发的线路抖动，直接重试一次即可。如果连续失败，临时绕过代理直连：

```powershell
git -c http.proxy= -c https.proxy= push
```

**感觉变慢了**
右键托盘点「立即重新优选线路」。

**日志在哪**
exe 同目录的 `tunnel.log`，每次优选的候选 IP、耗时、失败原因都在里面。判断问题第一步看这个：如果日志里写"全部不通"，那是当前网络封锁，不是工具坏了。

## 哪些软件怎么生效

| 软件类型 | 举例 | 生效方式 |
| --- | --- | --- |
| 浏览器 | Chrome / Edge / Firefox | 系统 PAC，刷新即可 |
| 桌面 AI 聊天客户端 | 豆包、搭子、WorkBuddy 等 | 系统 PAC，重启应用 |
| AI 编程工具 | CodeBuddy、Cursor、VS Code | 环境变量 `HTTPS_PROXY`，重启应用 |
| Git | `git clone / push` | `git config` 全局代理 |
| 命令行 | curl / gh / pip / npm | 环境变量 `HTTPS_PROXY` |

## 能力边界

这个工具做的是"在现有网络条件下尽量抓住可用的那条线"，它不能突破针对 SNI 的定向阻断。

实测中遇到过：某个时段 GitHub 全部 71 个官方入口 IP 的 TLS 握手都被重置，同一个 IP 对 `collector.github.com` 能通、对 `github.com` 不通——这是按域名特征做的定向阻断，任何 IP 方案都无解，只能等它自己恢复（实测约 20 分钟）。

所以：

- 大部分时间它能让你正常用 GitHub
- 极端封锁时段，它会在日志里记录"全部不通"，然后继续重试
- 它不是 VPN，不改变你的出口 IP，也不代理非 GitHub 流量

## 从源码编译

只需要 .NET Framework 4.8 自带的编译器，没有第三方依赖：

```powershell
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$out = 'GitHub自由通道.exe'
$cargs = @(
  '/nologo','/target:winexe','/platform:anycpu','/optimize+',"/out:$out",
  '/reference:System.dll','/reference:System.Core.dll',
  '/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll',
  '/reference:System.Net.Http.dll','/reference:System.Security.dll',
  'GitHubFreeTunnel.cs'
)
& $csc $cargs
```

注意 `csc 4.8` 对应 C# 5 语法，不能用字符串插值 `$""`、空条件运算符 `?.`、`nameof` 等新语法。

## 文件说明

| 文件 | 说明 |
| --- | --- |
| `GitHub自由通道.exe` | 主程序，单文件，无外部依赖 |
| `GitHubFreeTunnel.cs` | 完整源码 |
| `使用说明.md` | 详细使用文档、实测数据、故障排查 |
| `tunnel.log` | 运行时生成，记录每次优选结果与失败原因（不入库） |

## 系统改动一览

想卸载或确认它动了什么，看这里：

- 系统代理：`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 的 `AutoConfigURL`（退出时还原）
- 开机自启：`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 的 `GithubFreeTunnel`
- Git 代理（需手动勾选）：`git config --global http.proxy / https.proxy`
- 环境变量（需手动勾选）：用户级 `HTTP_PROXY` / `HTTPS_PROXY`

托盘菜单「退出（恢复系统代理）」会把系统代理设置还原。