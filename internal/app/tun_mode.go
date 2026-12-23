package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"nelan/internal/platform"
	"nelan/internal/tun"
)

// tunStopTimeout bounds undoing the name settings, and then the routes.
const tunStopTimeout = 10 * time.Second

type tunContextError struct {
	msg string
	err error
}

func (e tunContextError) Error() string { return e.msg }
func (e tunContextError) Unwrap() error { return e.err }

// Mode is the toggle surface shared by nelan's mutually exclusive network
// modes: the system proxy and the TUN plane. Each mode refuses to start while
// its peer is active; the loopback SOCKS5 entry point runs independently.
type Mode interface {
	Active() bool
	Set(ctx context.Context, enabled bool) error
	Close(ctx context.Context) error
}

// TunDevice is the running TUN data plane surface TunMode needs. *tun.Tunnel
// satisfies it, so tests can substitute a fake.
type TunDevice interface {
	InterfaceName() string
	Close() error
}

// TunStarter starts the TUN data plane. Passing nil to NewTunMode uses
// startTUN; tests substitute a fake.
type TunStarter func(ctx context.Context, routes []netip.Prefix, dial tun.Dial) (TunDevice, error)

// RouteManager installs and removes system routes that direct resource
// addresses to the TUN interface.
type RouteManager interface {
	Install(context.Context, string, []netip.Prefix) error
	Remove(context.Context) error
}

func startTUN(ctx context.Context, routes []netip.Prefix, dial tun.Dial) (TunDevice, error) {
	tunnel, err := tun.Start(ctx, routes, dial)
	if err != nil {
		return nil, err
	}
	return tunnel, nil
}

// TunMode owns the TUN device and the system routes that point to it.
type TunMode struct {
	mu           sync.Mutex
	enableMu     *sync.Mutex
	routes       func() []netip.Prefix
	start        TunStarter
	dial         tun.Dial
	peer         Mode
	systemRoutes RouteManager
	authorize    func(context.Context) error
	nameManager  NameManager
	nameSource   NameSource
	names        *tunNames
	router       *tunRouter
	tunnel       TunDevice
	cancel       context.CancelFunc
	logs         *LogStore
	closed       bool
}

// NewTunMode builds the TUN mode controller. routes reports the service's
// current IPv4 TCP route set and dial is the service's DialTUNContext. start may
// be nil to use tun.Start.
func NewTunMode(routes func() []netip.Prefix, dial tun.Dial, start TunStarter) *TunMode {
	if start == nil {
		start = startTUN
	}
	return &TunMode{routes: routes, dial: dial, start: start}
}

// LinkModes serializes enable requests for the paired modes. Call it before
// either mode is used.
func LinkModes(proxy *ProxyMode, tunnel *TunMode) {
	gate := new(sync.Mutex)
	proxy.enableMu, tunnel.enableMu = gate, gate
	proxy.peer, tunnel.peer = tunnel, proxy
}

// WithRoutes configures the system route manager used with the TUN data plane.
func (m *TunMode) WithRoutes(routes RouteManager) { m.systemRoutes = routes }

// WithAuthorizer sets a function that obtains the privileges TUN needs, asking
// the user when necessary. Call it before the mode is used.
func (m *TunMode) WithAuthorizer(authorize func(context.Context) error) { m.authorize = authorize }

// WithNames makes the system resolve the internal names of source while the
// mode is active. Call it before the mode is used.
func (m *TunMode) WithNames(manager NameManager, source NameSource) {
	m.nameManager, m.nameSource = manager, source
}

// WithLogger attaches an optional LogStore to record TUN mode lifecycle events.
func (m *TunMode) WithLogger(logs *LogStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = logs
}

// Set starts or stops the data plane. The tunnel outlives this call: only
// stopping or Close cancels it. Starting again while active is a no-op. When
// only internal names could not be set up, Set returns an error with the mode
// active, as connections to addresses work.
func (m *TunMode) Set(ctx context.Context, enabled bool) error {
	// Stopping never asks: declining would leave the user stuck with TUN on.
	if enabled && (m.peer == nil || !m.peer.Active()) {
		if err := m.Authorize(ctx); err != nil {
			return err
		}
	}
	if enabled && m.enableMu != nil {
		m.enableMu.Lock()
		defer m.enableMu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !enabled {
		return m.stop(ctx)
	}
	if m.closed {
		return errors.New("客户端正在退出")
	}
	if m.tunnel != nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return describeContextError(err)
	}
	if m.peer != nil && m.peer.Active() {
		return errors.New("系统代理正在使用，请先关闭系统代理再启用 TUN")
	}
	routes := m.routes()
	if len(routes) == 0 {
		return errors.New("没有可用的 IPv4 TCP 路由，请先连接接入点并启用应用")
	}
	tunnelCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	device, err := m.start(tunnelCtx, routes, m.dial)
	if err != nil {
		cancel()
		m.logs.Addf(LogError, "启用 TUN 失败：%v", err)
		return fmt.Errorf("启用 TUN 失败：%w", err)
	}
	if m.systemRoutes != nil {
		if err := m.systemRoutes.Install(ctx, device.InterfaceName(), routes); err != nil {
			rollback, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer stop()
			m.logs.Addf(LogError, "启用 TUN 系统路由失败：%v", err)
			closed, cleanupErr := m.teardown(rollback, device, cancel)
			// The device can still forward traffic while cleanup is pending.
			if !closed {
				m.tunnel, m.cancel = device, cancel
				return errors.Join(fmt.Errorf("启用 TUN 系统路由失败：%w", err), fmt.Errorf("仍有路由待清理，请关闭 TUN 重试：%w", cleanupErr))
			}
			return errors.Join(fmt.Errorf("启用 TUN 系统路由失败：%w", err), cleanupErr)
		}
	}
	m.tunnel, m.cancel = device, cancel
	m.router = newTunRouter(device, m.systemRoutes, routes, m.logs)
	m.logs.Addf(LogInfo, "TUN 已启用（接口 %s，%d 条路由）", device.InterfaceName(), len(routes))
	if m.nameManager != nil {
		if m.names, err = startTunNames(ctx, m.nameManager, m.nameSource, m.router, m.logs); err != nil {
			return fmt.Errorf("TUN 已启用，但内网域名暂时无法解析：%w", err)
		}
	}
	return nil
}

// Authorize obtains the privileges TUN needs before anything else changes, so
// callers can leave the system proxy on while a password dialog is open. It
// holds no lock meanwhile: Active, Close and the system proxy must not wait for
// the user. It does nothing when Set would not start the data plane anyway.
func (m *TunMode) Authorize(ctx context.Context) error {
	m.mu.Lock()
	needed := m.authorize != nil && !m.closed && m.tunnel == nil
	logs := m.logs
	m.mu.Unlock()
	if !needed || ctx.Err() != nil || len(m.routes()) == 0 {
		return nil
	}
	err := m.authorize(ctx)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return describeContextError(ctx.Err())
	}
	logs.Addf(LogWarn, "TUN 授权未完成：%v", err)
	return err
}

func describeContextError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return tunContextError{msg: "启用 TUN 超时，请重试", err: err}
	}
	if errors.Is(err, context.Canceled) {
		return tunContextError{msg: "已取消启用 TUN", err: err}
	}
	return err
}

// Active reports whether the TUN data plane is running.
func (m *TunMode) Active() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunnel != nil
}

// InterfaceName is the system interface the tunnel runs on, or "" while
// stopped. The platform layer installs the route CIDRs on it.
func (m *TunMode) InterfaceName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnel == nil {
		return ""
	}
	return m.tunnel.InterfaceName()
}

// Close stops the data plane and refuses further toggles.
func (m *TunMode) Close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return m.stop(ctx)
}

// stop returns an error only when TUN is still running or its device failed to
// close. Name settings that could not be undone are logged: callers would take
// the error for TUN still being on, and the next start undoes them.
func (m *TunMode) stop(ctx context.Context) error {
	if m.tunnel == nil {
		return nil
	}
	// Each step gets its own time, so a slow one cannot fail the next. They
	// undo system settings and must not be cut short.
	ctx = context.WithoutCancel(ctx)
	if m.names != nil {
		namesCtx, cancel := context.WithTimeout(ctx, tunStopTimeout)
		if err := m.names.stop(namesCtx); err != nil {
			m.logs.Addf(LogWarn, "%v，下次启用 TUN 或启动 nelan 时会重试", err)
		}
		cancel()
		m.names = nil
	}
	routesCtx, cancel := context.WithTimeout(ctx, tunStopTimeout)
	defer cancel()
	closed, err := m.teardown(routesCtx, m.tunnel, m.cancel)
	if !closed {
		m.logs.Addf(LogError, "移除 TUN 系统路由失败：%v", err)
		if m.nameManager != nil && m.router != nil && !m.closed {
			// TUN goes on, so internal names have to work as well.
			namesCtx, cancel := context.WithTimeout(ctx, tunStopTimeout)
			defer cancel()
			m.names, _ = startTunNames(namesCtx, m.nameManager, m.nameSource, m.router, m.logs)
		}
		return fmt.Errorf("移除 TUN 系统路由失败，TUN 仍保持运行：%w", err)
	}
	m.tunnel, m.cancel, m.router = nil, nil, nil
	if err != nil {
		m.logs.Addf(LogWarn, "关闭 TUN 设备时出现错误：%v", err)
	} else {
		m.logs.Add(LogInfo, "TUN 已关闭")
	}
	return err
}

// teardown removes the system routes and then closes device. It reports false
// and leaves device running when routes remain. Without the macOS helper nobody
// can remove them one by one, but there they disappear with the interface.
func (m *TunMode) teardown(ctx context.Context, device TunDevice, cancel context.CancelFunc) (closed bool, err error) {
	orphaned := false
	if m.systemRoutes != nil {
		err := m.systemRoutes.Remove(ctx)
		if orphaned = errors.Is(err, platform.ErrTUNHelperUnavailable); err != nil && !orphaned {
			return false, err
		}
	}
	cancel()
	err = device.Close()
	if orphaned {
		// Only the recovery journal is left to clear.
		err = errors.Join(err, m.systemRoutes.Remove(ctx))
	}
	return true, err
}
