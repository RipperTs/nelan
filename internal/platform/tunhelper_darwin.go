package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Creating a utun interface and changing routes need root on macOS, while the
// app itself must keep running as the user (Keychain, config, windows). So the
// first use of TUN asks for an administrator password with the system dialog and
// installs a copy of nelan as a launchd job that only serves the requests below.
// launchd starts it when the app connects to its socket and it exits with that
// connection, so no root process stays around while TUN is unused.

const (
	tunHelperFlag      = "--tun-helper"
	tunHelperServe     = "serve"
	tunHelperInstall   = "install"
	tunHelperUninstall = "uninstall"
	tunHelperCleanup   = "cleanup"

	// tunHelperVersion identifies the requests and behavior of the helper. App
	// updates keep using the installed copy; raise this when they need a new
	// one, which asks for the password once more.
	tunHelperVersion = 3

	helperOpen   = "open"
	helperAdd    = "add"
	helperDelete = "delete"
	helperPing   = "ping"
	helperNames  = "names"

	helperStartTimeout = 5 * time.Second
	helperCallTimeout  = 15 * time.Second
	helperRouteTimeout = 10 * time.Second
	helperMaxMessage   = 32 << 10

	// helperMaxAddresses bounds what all routes added by helpers cover together.
	// Any program of the user can reach the helper, so it must not be able to
	// take over the whole IPv4 traffic; four /8 networks leave ample room for
	// all private ranges.
	helperMaxAddresses = 4 << 24
)

// helperFiles is one user's helper. Each user of the Mac has their own, so
// installing or updating one never breaks another.
type helperFiles struct {
	label, binary, plist, socket string
	// A second job runs once at startup and undoes what a power failure left.
	cleanupLabel, cleanupPlist string
}

func helperFilesFor(uid int) helperFiles {
	label := fmt.Sprintf("top.voemp.nelan.tunhelper.%d", uid)
	return helperFiles{
		label:  label,
		binary: "/Library/PrivilegedHelperTools/" + label,
		plist:  "/Library/LaunchDaemons/" + label + ".plist",
		socket: "/var/run/" + label + ".sock",

		cleanupLabel: label + ".cleanup",
		cleanupPlist: "/Library/LaunchDaemons/" + label + ".cleanup.plist",
	}
}

const (
	installPrompt   = "nelan 需要安装或更新 TUN 网络助手，用于创建虚拟网卡、设置路由和解析内网域名。之后启用 TUN 无需再输入密码。"
	uninstallPrompt = "nelan 需要管理员授权才能移除 TUN 网络助手。"
)

// authorizeScript runs the shell program in its first argument as root, with the
// arguments after the prompt. "quoted form of" keeps them from being script text.
const authorizeScript = `on run argv
	set command to "/bin/sh -c " & quoted form of item 1 of argv & " nelan"
	repeat with argument in items 3 thru -1 of argv
		set command to command & " " & quoted form of argument
	end repeat
	do shell script command with prompt (item 2 of argv) with administrator privileges
end run`

// The app's executable is writable by the user, so another program could swap it
// while the password dialog is open. This runs a copy only root can change, after
// checking that it still is the executable nelan hashed before asking.
const authorizedProgram = `set -e
umask 022
dir=$(/usr/bin/mktemp -d /var/root/nelan.XXXXXX)
trap '/bin/rm -rf "$dir"' EXIT
/bin/cat "$1" > "$dir/nelan"
if ! echo "$2  $dir/nelan" | /usr/bin/env -i /usr/bin/shasum -a 256 -c --status; then
	echo "nelan 程序文件在授权期间发生了变化，已中止" >&2
	exit 1
fi
/bin/chmod 700 "$dir/nelan"
/usr/bin/env -i "$dir/nelan" ` + tunHelperFlag + ` "$3" "$4"
`

// Only the user who installed the helper can open the socket.
const tunHelperPlistFormat = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%[2]s</string>
	<key>AssociatedBundleIdentifiers</key>
	<string>top.voemp.nelan</string>
	<key>ProgramArguments</key>
	<array>
		<string>%[3]s</string>
		<string>` + tunHelperFlag + `</string>
		<string>` + tunHelperServe + `</string>
		<string>%[1]d</string>
	</array>
	<key>Sockets</key>
	<dict>
		<key>Listener</key>
		<dict>
			<key>SockPathName</key>
			<string>%[4]s</string>
			<key>SockPathOwner</key>
			<integer>%[1]d</integer>
			<key>SockPathMode</key>
			<integer>384</integer>
		</dict>
	</dict>
	<key>inetdCompatibility</key>
	<dict>
		<key>Wait</key>
		<false/>
	</dict>
</dict>
</plist>
`

const tunHelperCleanupPlistFormat = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%[2]s</string>
	<key>AssociatedBundleIdentifiers</key>
	<string>top.voemp.nelan</string>
	<key>ProgramArguments</key>
	<array>
		<string>%[3]s</string>
		<string>` + tunHelperFlag + `</string>
		<string>` + tunHelperCleanup + `</string>
		<string>%[1]d</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`

func (f helperFiles) cleanupPlistContent(owner int) string {
	return fmt.Sprintf(tunHelperCleanupPlistFormat, owner, f.cleanupLabel, f.binary)
}

func (f helperFiles) plistContent(owner int) string {
	return fmt.Sprintf(tunHelperPlistFormat, owner, f.label, f.binary, f.socket)
}

type helperRequest struct {
	Op        string       `json:"op"`
	Prefix    netip.Prefix `json:"prefix"`
	Interface string       `json:"interface,omitempty"`
	Zones     []string     `json:"zones,omitempty"`
	Port      int          `json:"port,omitempty"`
}

type helperResponse struct {
	Error     string `json:"error,omitempty"`
	Errno     int    `json:"errno,omitempty"`
	Interface string `json:"interface,omitempty"`
	Version   int    `json:"version,omitempty"`
}

// helperClient is the app's end of the connection to the root helper.
type helperClient struct {
	launchMu sync.Mutex // serializes password prompts
	mu       sync.Mutex // guards conn and one request at a time
	conn     *net.UnixConn
	dial     func() (*net.UnixConn, error)
}

var tunHelper = helperClient{dial: dialTUNHelper}

// AuthorizeTUN makes sure privileged TUN operations can run. The first time, or
// when an update needs another helper, it asks for an administrator password to
// install the helper. It blocks while the system dialog is open; cancelling ctx
// dismisses it. Declining returns ErrElevationCanceled.
func AuthorizeTUN(ctx context.Context) error {
	if IsElevated() {
		return nil
	}
	tunHelper.launchMu.Lock()
	defer tunHelper.launchMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if tunHelper.connect() == nil {
		return nil
	}
	if err := runAuthorized(ctx, tunHelperInstall, installPrompt); err != nil {
		return err
	}
	deadline := time.Now().Add(helperStartTimeout)
	for {
		err := tunHelper.connect()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w，请在「系统设置 > 通用 > 登录项与扩展」中允许 nelan 后重试", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ConnectTUNHelper reaches the installed helper and never asks the user.
func ConnectTUNHelper() error {
	if IsElevated() {
		return nil
	}
	return tunHelper.connect()
}

// TUNHelperInstalled reports whether AuthorizeTUN installed the helper.
func TUNHelperInstalled() bool {
	_, err := os.Lstat(helperFilesFor(os.Getuid()).plist)
	return err == nil
}

// UninstallTUNHelper removes everything AuthorizeTUN installed, after asking
// for an administrator password. TUN must be off.
func UninstallTUNHelper(ctx context.Context) error {
	tunHelper.launchMu.Lock()
	defer tunHelper.launchMu.Unlock()
	if err := runAuthorized(ctx, tunHelperUninstall, uninstallPrompt); err != nil {
		return err
	}
	tunHelper.mu.Lock()
	defer tunHelper.mu.Unlock()
	tunHelper.drop()
	return nil
}

// OpenTUN creates the TUN interface, configures its address and MTU, and
// returns its name and descriptor. The caller owns the descriptor; closing it
// removes the interface together with its routes.
func OpenTUN() (string, int, error) {
	if IsElevated() {
		return openUTUN()
	}
	response, fd, err := tunHelper.call(helperRequest{Op: helperOpen})
	if err != nil {
		return "", -1, err
	}
	if fd < 0 {
		return "", -1, errors.New("TUN 网络助手未返回网卡描述符")
	}
	return response.Interface, fd, nil
}

// changeRoute adds or deletes one route on the TUN interface.
func changeRoute(ctx context.Context, op string, entry Route) error {
	if IsElevated() {
		return runRouteCommand(ctx, op, entry)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, _, err := tunHelper.call(helperRequest{Op: op, Prefix: entry.Prefix, Interface: entry.Interface})
	return err
}

// changeResolvers replaces the zones the system resolves with the DNS server on
// port of the loopback address. The helper drops them when its connection ends,
// so they do not outlive a crash of the app.
func changeResolvers(zones []string, port int) error {
	if IsElevated() {
		return setSystemResolvers(os.Getuid(), zones, port)
	}
	_, _, err := tunHelper.call(helperRequest{Op: helperNames, Zones: zones, Port: port})
	return err
}

// runAuthorized runs this executable as root for one helper action.
func runAuthorized(ctx context.Context, action, prompt string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("定位可执行文件失败：%w", err)
	}
	sum, err := fileSHA256(exe)
	if err != nil {
		return fmt.Errorf("校验可执行文件失败：%w", err)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", authorizeScript,
		authorizedProgram, prompt, exe, sum, action, strconv.Itoa(os.Getuid()))
	if output, err := cmd.CombinedOutput(); err != nil {
		return authorizeError(ctx, err, string(output))
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func dialTUNHelper() (*net.UnixConn, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: helperFilesFor(os.Getuid()).socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if uid, ok := peerUID(conn); !ok || uid != 0 {
		conn.Close()
		return nil, errors.New("套接字不属于系统服务")
	}
	return conn, nil
}

func authorizeError(ctx context.Context, err error, output string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// The message is localized, the AppleScript error number is not.
	if strings.Contains(output, "(-128)") {
		return ErrElevationCanceled
	}
	return fmt.Errorf("管理员操作失败：%w（%s）", err, strings.TrimSpace(output))
}

// connect makes sure a helper of the right version answers.
func (c *helperClient) connect() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		if _, _, err := c.exchange(helperRequest{Op: helperPing}); err == nil {
			return nil
		}
	}
	return c.reconnect()
}

func (c *helperClient) reconnect() error {
	c.drop()
	conn, err := c.dial()
	if err != nil {
		return fmt.Errorf("%w：%w", ErrTUNHelperUnavailable, err)
	}
	c.conn = conn
	response, _, err := c.exchange(helperRequest{Op: helperPing})
	if err != nil {
		c.drop()
		return err
	}
	if response.Version != tunHelperVersion {
		c.drop()
		return fmt.Errorf("%w：版本不匹配", ErrTUNHelperUnavailable)
	}
	return nil
}

func (c *helperClient) drop() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}

// call sends one request, connecting first when there is no connection. A
// broken connection is dropped, which also ends the helper behind it.
func (c *helperClient) call(request helperRequest) (helperResponse, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		if err := c.reconnect(); err != nil {
			return helperResponse{}, -1, err
		}
	}
	return c.exchange(request)
}

func (c *helperClient) exchange(request helperRequest) (helperResponse, int, error) {
	var response helperResponse
	fd := -1
	err := c.conn.SetDeadline(time.Now().Add(helperCallTimeout))
	if err == nil {
		err = writeHelperMessage(c.conn, request, -1)
	}
	if err == nil {
		fd, err = readHelperMessage(c.conn, &response)
	}
	if err != nil {
		c.drop()
		return helperResponse{}, -1, fmt.Errorf("%w：%w", ErrTUNHelperUnavailable, err)
	}
	if response.Error != "" {
		closeFD(fd)
		if response.Errno != 0 {
			return response, -1, fmt.Errorf("%s：%w", response.Error, syscall.Errno(response.Errno))
		}
		return response, -1, errors.New(response.Error)
	}
	return response, fd, nil
}

// RunTUNHelper runs a helper action when args ask for one, and reports whether
// they did: serving a connection from launchd, or as root, installing and
// uninstalling the helper.
func RunTUNHelper(args []string) (bool, error) {
	if len(args) == 0 || args[0] != tunHelperFlag {
		return false, nil
	}
	if len(args) != 3 {
		return true, errors.New("TUN 网络助手参数无效")
	}
	owner, err := strconv.Atoi(args[2])
	if err != nil || owner < 0 {
		return true, errors.New("TUN 网络助手用户无效")
	}
	switch args[1] {
	case tunHelperServe:
		return true, serveInherited(owner)
	case tunHelperInstall:
		return true, installTUNHelper(owner)
	case tunHelperUninstall:
		return true, uninstallTUNHelper(owner)
	case tunHelperCleanup:
		return true, removeStaleResolvers(owner)
	}
	return true, errors.New("不支持的 TUN 网络助手操作")
}

// serveInherited serves the connection launchd accepted and passed as stdin.
func serveInherited(owner int) error {
	inherited, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer inherited.Close()
	conn, ok := inherited.(*net.UnixConn)
	if !ok {
		return errors.New("标准输入不是 Unix 套接字")
	}
	if uid, ok := peerUID(conn); !ok || uid != owner && uid != 0 {
		return errors.New("拒绝其他用户的连接")
	}
	serveTUNHelper(conn, helperOps{
		open: openUTUN, route: runRouteCommand, owns: isTUNInterface, covered: coveredAddresses,
		names: func(zones []string, port int) error { return setSystemResolvers(owner, zones, port) },
	})
	return nil
}

func installTUNHelper(owner int) error {
	if !IsElevated() {
		return errors.New("安装 TUN 网络助手需要 root")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	source, err := os.Open(exe)
	if err != nil {
		return err
	}
	defer source.Close()
	files := helperFilesFor(owner)
	if err := installFile(files.binary, 0755, source); err != nil {
		return err
	}
	if err := installFile(files.plist, 0644, strings.NewReader(files.plistContent(owner))); err != nil {
		return err
	}
	if err := installFile(files.cleanupPlist, 0644, strings.NewReader(files.cleanupPlistContent(owner))); err != nil {
		return err
	}
	if err := loadJob(files.cleanupLabel, files.cleanupPlist); err != nil {
		return err
	}
	return loadJob(files.label, files.plist)
}

// loadJob replaces a loaded version of the job.
func loadJob(label, plist string) error {
	// Fails when no earlier version is loaded.
	_ = launchctl("bootout", "system/"+label)
	if err := launchctl("enable", "system/"+label); err != nil {
		return err
	}
	// bootout may still be finishing, which fails bootstrap for a moment.
	for attempt := 0; ; attempt++ {
		err := launchctl("bootstrap", "system", plist)
		if err == nil || attempt == 20 {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func uninstallTUNHelper(owner int) error {
	if !IsElevated() {
		return errors.New("移除 TUN 网络助手需要 root")
	}
	files := helperFilesFor(owner)
	// Fails when the job is not loaded; the files go either way.
	_ = launchctl("bootout", "system/"+files.label)
	_ = launchctl("bootout", "system/"+files.cleanupLabel)
	var failed []error
	if err := setSystemResolvers(owner, nil, 0); err != nil {
		failed = append(failed, err)
	}
	for _, path := range []string{files.plist, files.cleanupPlist, files.binary, files.socket} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// installFile replaces path atomically. The new file belongs to the caller,
// root, and its directory only lets root replace it.
func installFile(path string, mode os.FileMode, content io.Reader) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".nelan-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = io.Copy(file, content)
	if err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func launchctl(args ...string) error {
	if output, err := exec.Command("/bin/launchctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl %s 失败：%w（%s）", args[0], err, strings.TrimSpace(string(output)))
	}
	return nil
}

// helperOps are the privileged operations, replaced by fakes in tests.
type helperOps struct {
	open    func() (string, int, error)
	route   func(context.Context, string, Route) error
	owns    func(string) bool
	covered func() (uint64, error)
	names   func(zones []string, port int) error
}

func serveTUNHelper(conn *net.UnixConn, ops helperOps) {
	named := false
	defer func() {
		if named {
			_ = ops.names(nil, 0)
		}
	}()
	for {
		var request helperRequest
		fd, err := readHelperMessage(conn, &request)
		closeFD(fd)
		if err != nil {
			return
		}
		response, fd := ops.handle(request)
		if request.Op == helperNames {
			named = len(request.Zones) > 0
		}
		err = writeHelperMessage(conn, response, fd)
		// The app holds the only reference, so the interface goes with it.
		closeFD(fd)
		if err != nil {
			return
		}
	}
}

func (ops helperOps) handle(request helperRequest) (helperResponse, int) {
	switch request.Op {
	case helperPing:
		return helperResponse{Version: tunHelperVersion}, -1
	case helperOpen:
		name, fd, err := ops.open()
		if err != nil {
			return failedResponse(err), -1
		}
		return helperResponse{Interface: name}, fd
	case helperNames:
		if err := validateResolvers(request.Zones, request.Port); err != nil {
			return failedResponse(err), -1
		}
		if err := ops.names(request.Zones, request.Port); err != nil {
			return failedResponse(err), -1
		}
		return helperResponse{}, -1
	case helperAdd, helperDelete:
		if !validRoutePrefix(request.Prefix) || request.Prefix != request.Prefix.Masked() {
			return helperResponse{Error: "路由前缀无效"}, -1
		}
		if !ops.owns(request.Interface) {
			return helperResponse{Error: fmt.Sprintf("接口 %q 不是 nelan 的 TUN 网卡", request.Interface)}, -1
		}
		if request.Op == helperAdd {
			covered, err := ops.covered()
			if err != nil {
				return failedResponse(err), -1
			}
			if covered+prefixAddresses(request.Prefix) > helperMaxAddresses {
				return helperResponse{Error: fmt.Sprintf("路由 %s 使 TUN 接管的网段超出上限（合计最多相当于 4 个 /8 网段）", request.Prefix)}, -1
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), helperRouteTimeout)
		defer cancel()
		if err := ops.route(ctx, request.Op, Route{Prefix: request.Prefix, Interface: request.Interface}); err != nil {
			return failedResponse(err), -1
		}
		return helperResponse{}, -1
	}
	return helperResponse{Error: "不支持的请求"}, -1
}

func failedResponse(err error) helperResponse {
	response := helperResponse{Error: err.Error()}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		response.Errno = int(errno)
	}
	return response
}

// Messages are single JSON lines; fd travels with them when it is not -1.
func writeHelperMessage(conn *net.UnixConn, message any, fd int) error {
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	var rights []byte
	if fd >= 0 {
		rights = unix.UnixRights(fd)
	}
	data = append(data, '\n')
	n, _, err := conn.WriteMsgUnix(data, rights, nil)
	if err == nil && n < len(data) {
		_, err = conn.Write(data[n:])
	}
	return err
}

// readHelperMessage returns the descriptor sent with the message, or -1.
func readHelperMessage(conn *net.UnixConn, message any) (fd int, err error) {
	fd = -1
	defer func() {
		if err != nil {
			closeFD(fd)
			fd = -1
		}
	}()
	var data []byte
	buf, oob := make([]byte, helperMaxMessage), make([]byte, unix.CmsgSpace(4))
	for !bytes.HasSuffix(data, []byte{'\n'}) {
		n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
		if oobn > 0 {
			for _, received := range parseRights(oob[:oobn]) {
				closeFD(fd)
				fd = received
			}
		}
		if err != nil {
			return fd, err
		}
		if n == 0 {
			return fd, io.EOF
		}
		if data = append(data, buf[:n]...); len(data) > helperMaxMessage {
			return fd, errors.New("消息过长")
		}
	}
	return fd, json.Unmarshal(data, message)
}

func parseRights(oob []byte) []int {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	var fds []int
	for i := range messages {
		if received, err := unix.ParseUnixRights(&messages[i]); err == nil {
			fds = append(fds, received...)
		}
	}
	return fds
}

func closeFD(fd int) {
	if fd >= 0 {
		_ = unix.Close(fd)
	}
}

// peerUID returns the user at the other end; for a launchd socket that is root.
func peerUID(conn *net.UnixConn) (uid int, ok bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	err = raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); err == nil {
			uid, ok = int(cred.Uid), true
		}
	})
	return uid, ok && err == nil
}

func isTUNInterface(name string) bool {
	if !strings.HasPrefix(name, "utun") {
		return false
	}
	iface, err := net.InterfaceByName(name)
	// Other TUN software uses the same address, but not with this MTU.
	if err != nil || iface.MTU != TUNMTU {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.Equal(net.IP(TUNPrefix.Addr().AsSlice())) {
			return true
		}
	}
	return false
}

func prefixAddresses(prefix netip.Prefix) uint64 { return 1 << (32 - prefix.Bits()) }

// coveredAddresses counts the addresses routed to nelan's TUN interfaces. It
// reads the routing table because every connection has a helper process of its own.
func coveredAddresses() (uint64, error) {
	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return 0, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return 0, err
	}
	ours := make(map[int]bool)
	var covered uint64
	for _, message := range messages {
		row, ok := message.(*route.RouteMessage)
		if !ok || row.Flags&unix.RTF_LLINFO != 0 {
			continue
		}
		prefix := darwinRoutePrefix(row)
		if !validRoutePrefix(prefix) {
			continue
		}
		owned, known := ours[row.Index]
		if !known {
			iface, err := net.InterfaceByIndex(row.Index)
			owned = err == nil && isTUNInterface(iface.Name)
			ours[row.Index] = owned
		}
		if owned {
			covered += prefixAddresses(prefix)
		}
	}
	return covered, nil
}

const (
	utunControlName = "com.apple.net.utun_control"
	sysprotoControl = 2 // SYSPROTO_CONTROL, sys/sys_domain.h
	utunOptIfname   = 2 // UTUN_OPT_IFNAME, net/if_utun.h
)

// ifAliasReq is struct ifaliasreq of net/if.h for IPv4 addresses.
type ifAliasReq struct {
	Name    [unix.IFNAMSIZ]byte
	Addr    unix.RawSockaddrInet4
	Dstaddr unix.RawSockaddrInet4
	Mask    unix.RawSockaddrInet4
}

// openUTUN creates the next free utun interface with nelan's address and MTU.
func openUTUN() (name string, fd int, err error) {
	syscall.ForkLock.RLock()
	fd, err = unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return "", -1, os.NewSyscallError("socket", err)
	}
	defer func() {
		if err != nil {
			unix.Close(fd)
			fd = -1
		}
	}()
	info := &unix.CtlInfo{}
	copy(info.Name[:], utunControlName)
	if err = unix.IoctlCtlInfo(fd, info); err != nil {
		return "", fd, os.NewSyscallError("CTLIOCGINFO", err)
	}
	// Unit 0 lets the kernel pick a free interface number.
	if err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id}); err != nil {
		return "", fd, os.NewSyscallError("connect", err)
	}
	if name, err = unix.GetsockoptString(fd, sysprotoControl, utunOptIfname); err != nil {
		return "", fd, os.NewSyscallError("UTUN_OPT_IFNAME", err)
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		return "", fd, os.NewSyscallError("fcntl", err)
	}
	if err = configureUTUN(name); err != nil {
		return "", fd, err
	}
	return name, fd, nil
}

func configureUTUN(name string) error {
	control, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer unix.Close(control)
	mtu := unix.IfreqMTU{MTU: TUNMTU}
	copy(mtu.Name[:], name)
	if err := unix.IoctlSetIfreqMTU(control, &mtu); err != nil {
		return os.NewSyscallError("SIOCSIFMTU", err)
	}
	address := func(ip [4]byte) unix.RawSockaddrInet4 {
		return unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: ip}
	}
	alias := ifAliasReq{
		Addr:    address(TUNPrefix.Addr().As4()),
		Dstaddr: address(TUNPrefix.Addr().As4()),
		Mask:    address([4]byte(net.CIDRMask(TUNPrefix.Bits(), 32))),
	}
	copy(alias.Name[:], name)
	if _, _, errno := unix.Syscall(syscall.SYS_IOCTL, uintptr(control), uintptr(unix.SIOCAIFADDR), uintptr(unsafe.Pointer(&alias))); errno != 0 {
		return os.NewSyscallError("SIOCAIFADDR", errno)
	}
	return nil
}
