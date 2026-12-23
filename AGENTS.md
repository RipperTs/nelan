# nelan 开发约定与工程约束

## 强制工作流规范

- **MyGo 开发与原生适配**：涉及到 MyGo 框架的开发、维护或原生能力适配时，必须使用 `$mygo-maintenance` 和 `$mygo-native-modules` 技能。
- **E2E 与截图验证**：可以使用 MyGo `plugins/automation`（`-tags e2e`）实现自动化测试与真实窗口截图验证。
- **及时提交**：每次完成改动并通过验证后，立即创建清晰的 git commit。
- **发版与 Release 更新日志**：发版时除更新 `mygo.json` 与 `CHANGELOG.md` 并推送 `v*` 标签外，必须在对应的 GitHub Release 正文中写入当前版本的更新日志（优先由 `.github/workflows/release.yml` 从 `CHANGELOG.md` 自动提取，必要时通过 `gh release edit <tag>` 补充或同步）。
- **fork 发版**：`release.yml` 仅在 `mygo.json` 的 `updates.github` 所指仓库中使用签名密钥与 `-upload`；其他仓库只构建 dmg 与 Windows 安装包并上传到自己的 Release，不生成更新清单，也不附带会从 `updates.github` 下载的 `install.sh` / `install.ps1`。

## 构建、检查与 E2E 自动化

- 常用检查（仓库根目录执行）：
  - `CGO_ENABLED=0 go test ./...`
  - `go tool mygo vet .`
  - `go tool mygo vet internal/ui`
- E2E 真窗口自动化测试：
  - `go test -tags e2e -v .`（设置 `NELAN_SCREENSHOT_DIR` 可导出测试截图）
- E2E 已知坑点（见 `automation_e2e.go`、`e2e_automation_test.go`）：
  - 必须带 `-tags e2e` 编译/运行，才会链接 `automation_e2e.go` 中的 `github.com/egoist/mygo/plugins/automation`。
  - 始终通过 `NELAN_CONFIG_DIR` 指向临时目录以隔离用户真实配置。
  - Windows 受 `AF_UNIX` `sun_path` 长度限制，`MYGO_AUTOMATION` 必须使用极短路径（如 `filepath.Join(os.MkdirTemp("", "mg-"), "a.sock")`）。

## 网络、路由与持久化不变量

- **`internal/vpn`**：
  - `zju-connect` 上游刷新在会话过期时会直接终止进程，禁止随意依赖其自动刷新；会话保活由 `internal/vpn/atrust_health.go` 承担。
  - 网关校验（`parseGatewayPort`）拒绝 IPv6 字面量，仅接受域名或 IPv4。
  - 若 `tun.Supported()` 为真，underlay dialer 必须调用 `transport.ExcludeIP(tun.InterfaceAddress().AsSlice())` 防止流量回环。
- **`internal/tun`**：
  - 基于 `sing-tun`（`MTU=1400`，虚拟接口前缀 `198.18.0.1/30`）+ gVisor IPv4 TCP 协议栈，仅承载 TCP。
  - Windows 创建 TUN 网卡后、安装路由前必须先通过 `netsh` 清除网卡 DNS（`clearInterfaceDNS`），避免将查询指向无监听器的虚拟地址。
- **`internal/platform`**：
  - macOS 的 TUN 特权操作只能经 `tunhelper_darwin.go` 的 root 助手执行：`AuthorizeTUN` 首次弹出系统密码框，将 nelan 自身复制到 `/Library/PrivilegedHelperTools` 并注册 launchd 按需任务，之后经 Unix socket 收发请求并传回 utun 描述符。主程序不得以 root 运行，助手不得新增通用命令执行能力，且 `main` 必须最先调用 `RunTUNHelper`。以 root 运行程序文件前必须先复制到仅 root 可写的目录并校验 SHA-256；助手文件与套接字按用户 ID 区分；`helperMaxAddresses` 限制可接管的地址总量，不得放宽到能覆盖全部 IPv4；关闭 TUN 不得请求授权。
  - 已安装的助手不随应用更新；改动助手的请求格式或行为时必须递增 `tunHelperVersion`（用户会再输入一次密码）。
  - 内网域名接管（`Names`，仅 macOS）：`/etc/resolver` 只能由助手写入，域名必须等于 `routing.InternalZone` 的结果，DNS 只能指向 `127.0.0.1` 的非特权端口；文件以 `resolverMark` 标识归属，不得覆盖或删除不带本用户标识的文件；助手在连接断开时必须清除自己写入的文件，断电残留由开机运行一次的 `cleanup` 任务清除（端口仍有服务时不得清除）。某个域名已有其他软件的文件时只跳过该域名（`ZoneConflictError`），其余照常接管。系统代理忽略列表的条目须先写入 `internal-names.json` 再修改，还原时只删除日志中记录的条目；日志按网络位置区分，`networksetup` 只能读写当前位置，其他位置的记录必须保留到切换回去时再还原。
  - 真机验证 macOS TUN 全流程：先在 nelan 中启用一次 TUN 以安装助手，再运行 `NELAN_TEST_TUN=1 go test -count=1 -run TestInstalledHelper -v ./internal/tun`。
  - 修改系统代理或路由前必须先写入预写式恢复日志（`system-proxy.json`、`tun-routes.json`），以便正常关闭或崩溃重启后自动还原。
  - 严格非破坏性：发现第三方代理、PAC 脚本或冲突路由时直接拒绝接管并保留原设置。
- **`internal/network` 与 `internal/app`**：
  - 忽略列表只有在域名确属网关所在组织时才放行整个可注册域（`InternalZone.Owned`：与网关同域，或已下发的主机名解析到私有地址），否则只放行网关下发的主机名，避免 `scholar.google.com` 之类的资源让整个 `google.com` 绕过用户的代理。
  - TUN 只能看到 IP：仅按域名下发的资源由 `tunNames.lookup` 动态添加 `/32` 路由，并由 `Reachable` 记录 IP 对应的域名供 `DialTUNContext` 匹配。TUN 运行期间路由只增不减，停用的应用必须由 nelan 拒绝，不得改走其他线路。
  - `TunMode.stop` 仅在 TUN 仍运行或设备关闭失败时返回错误；域名设置还原失败只记日志，路由移除失败时必须重新启动域名接管。
  - SOCKS5（`ListenSOCKS`）仅允许回环地址绑定，且通过注入的 `Dial` 回调建连；必须保留原始域名不提前解析，以确保 `routing` 域名匹配生效。
  - `ProxyMode` 与 `TunMode` 通过 `app.LinkModes` 强制互斥；`SOCKSManager` 独立于二者运行。
  - 域名匹配失败时由 `Service.LookupInternal` 用接入点 DNS 解析后再按 IP 匹配，仅限 `InternalZones` 内的域名，避免把无关域名泄露给内网 DNS；接入点网关自身的域名必须排除，否则隧道断开后无法重连；「整个域名后缀」覆写同理，须先为网关生成 `DIRECT` 规则。解析失败会短暂缓存；接入点重新登录期间保留其域名并返回 `routing.ErrOffline`，不得当作域名不存在。
- **`internal/store`**：
  - `Save` 必须使用同目录临时文件 + `Sync` + `Rename` 原子写入。
  - 密码与会话凭据统一存入 `mygo.Secrets`，严禁写入 `config.json`；超过 `mygo.MaxSecretSize`（2560B）的值由 `SecretStore` 使用保存在 `mygo.Secrets` 中的主密钥以 AES-256-GCM 加密写入 `<appDir>/secrets`，仍严禁写入 `config.json`。

## MyGo UI 与资源约束

- **响应式与生命周期**：
  - 视图函数只在挂载时运行一次；条件分支与集合渲染使用 `ui.Show`、`ui.For`（稳定 ID key）与 `ui.DynamicOn`；切片/map 信号使用 `ui.NewSignalFunc` 并遵循写时复制。
  - 严禁在 goroutine 中读取 `ui.Current()` 或写入信号；须在 UI 线程捕获 `c := ui.Current()`，在 `ui.OnCleanup` 注册取消逻辑，并通过 `c.Post(...)` 回到主线程更新信号。
  - `Draw` 回调内仅通过 `.Peek()` 读取信号，并由 `ui.Watch` 或 `ui.Effect` 调用 `Repaint()` 驱动重绘。
- **布局与控件规范（`internal/ui`、`internal/ui/kit`）**：
  - 虚拟化 `ui.List` 必须位于有界弹性容器（`style.Grow(1), style.MinHeight(0)`）中，严禁放入 `ui.ScrollView`。
  - `style.LightDark` 颜色对总数须保持精简，远低于 MyGo 的 224 对上限。
  - `Button`/`IconButton`/`Select`/`TextField` 统一固定高度档位：`SizeSM`（`32`）、`SizeMD`（`36`，默认）、`SizeLG`（`40`），通过 `kit.ControlHeight` 维护单一真源。
  - 自定义标题栏在 `main.go` 使用 `mygo.TitleBarHiddenInset`（Windows 设 `TitleBarHeight: 32`，macOS 设 `TrafficLightPosition: &mygo.Point{X: 14, Y: 10}`），布局配合 `c.TitleBar()` 响应式安全区与 `.DragWindow()`。
- **UI 测试与图标资源**：
  - `ui.NewTester` 测试须使用 `assertCleanUI` / `assertCleanReactiveGraph` 断言 `Untracked()`、`StaticEffects()`、`OwnedWrites()` 均为空，并用 `tt.Advance(...)` 推进时钟而非 `time.Sleep`。
  - 系统图标（`resources/icon.png` 与 `internal/assets/*.png`）须为四角透明（`alpha == 0`）、中心不透明（`alpha == 0xffff`）的 32-bit RGBA PNG。
  - `resources/icon.png` 为铺满画布的版本，供 Windows / Linux 使用；macOS 由 `mygo.json` 的 `macos.icon` 指定 `packaging/macos/AppIcon.icns`，主体须为 1024 画布中居中的 824×824（四周各留白 100），修改图标时两者须同步更新。严禁在 macOS 运行时调用 `mygo.App.Dock.SetIcon` 传入铺满的 PNG，否则 Dock 图标会比其他应用大。
  - macOS 菜单栏图标使用 `assets.TrayTemplatePNG`（36×36 黑色透明底，`IconIsTemplate: true`，由系统着色）；Windows / Linux 使用彩色 `assets.TrayIconPNG`。
