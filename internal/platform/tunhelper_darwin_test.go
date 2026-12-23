package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func socketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conns := make([]*net.UnixConn, 2)
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "helper")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = conn.(*net.UnixConn)
	}
	return conns[0], conns[1]
}

// startFakeHelper serves ops over a socket pair, as the root helper would.
func startFakeHelper(t *testing.T, ops helperOps) (*helperClient, <-chan struct{}) {
	t.Helper()
	ours, theirs := socketPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer theirs.Close()
		serveTUNHelper(theirs, ops)
	}()
	t.Cleanup(func() { ours.Close(); <-done })
	return &helperClient{conn: ours, dial: func() (*net.UnixConn, error) {
		return nil, os.ErrNotExist
	}}, done
}

func TestTUNHelperPassesDescriptor(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	client, _ := startFakeHelper(t, helperOps{open: func() (string, int, error) {
		defer writer.Close()
		fd, err := unix.Dup(int(writer.Fd()))
		return "utun9", fd, err
	}})
	response, fd, err := client.call(helperRequest{Op: helperOpen})
	if err != nil || response.Interface != "utun9" || fd < 0 {
		t.Fatalf("打开网卡返回 %+v, fd=%d, %v", response, fd, err)
	}
	// A second round trip guarantees the helper is done with the first one.
	if _, _, err := client.call(helperRequest{Op: helperPing}); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(fd, []byte("ok")); err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
	// EOF after the data proves the helper kept no copy of the descriptor.
	buf := make([]byte, 8)
	if n, err := reader.Read(buf); err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("读取 %q, %v", buf[:n], err)
	}
	if n, err := reader.Read(buf); n != 0 || err == nil {
		t.Fatalf("描述符未完全关闭：n=%d, %v", n, err)
	}
}

func TestTUNHelperKeepsErrno(t *testing.T) {
	client, _ := startFakeHelper(t, helperOps{open: func() (string, int, error) {
		return "", -1, os.NewSyscallError("connect", syscall.EPERM)
	}})
	_, fd, err := client.call(helperRequest{Op: helperOpen})
	if !errors.Is(err, syscall.EPERM) || fd != -1 {
		t.Fatalf("应保留系统错误码，实际 fd=%d, %v", fd, err)
	}
	if _, _, err := client.call(helperRequest{Op: helperPing}); err != nil {
		t.Fatalf("操作失败后助手应继续服务：%v", err)
	}
}

func TestTUNHelperRejectsForeignRoutes(t *testing.T) {
	var changed []string
	client, done := startFakeHelper(t, helperOps{
		owns:    func(name string) bool { return name == "utun9" },
		covered: func() (uint64, error) { return 0, nil },
		route: func(_ context.Context, op string, route Route) error {
			changed = append(changed, fmt.Sprintf("%s %s %s", op, route.Prefix, route.Interface))
			return nil
		},
	})
	valid := netip.MustParsePrefix("192.0.2.0/24")
	for _, request := range []helperRequest{
		{Op: helperAdd, Prefix: valid, Interface: "en0"},
		{Op: helperAdd, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: "utun9"},
		{Op: helperAdd, Prefix: netip.MustParsePrefix("192.0.2.1/24"), Interface: "utun9"},
		{Op: helperAdd, Prefix: netip.MustParsePrefix("2001:db8::/32"), Interface: "utun9"},
		{Op: helperAdd, Interface: "utun9"},
		{Op: "exec", Prefix: valid, Interface: "utun9"},
	} {
		if _, _, err := client.call(request); err == nil {
			t.Errorf("应拒绝请求 %+v", request)
		}
	}
	for _, op := range []string{helperAdd, helperDelete} {
		if _, _, err := client.call(helperRequest{Op: op, Prefix: valid, Interface: "utun9"}); err != nil {
			t.Fatal(err)
		}
	}
	client.conn.Close()
	<-done
	if got := strings.Join(changed, ","); got != "add 192.0.2.0/24 utun9,delete 192.0.2.0/24 utun9" {
		t.Fatalf("执行了意外的路由操作：%s", got)
	}
}

func TestTUNHelperLimitsCoveredAddresses(t *testing.T) {
	var covered uint64
	client, _ := startFakeHelper(t, helperOps{
		owns:    func(string) bool { return true },
		covered: func() (uint64, error) { return covered, nil },
		route: func(_ context.Context, op string, route Route) error {
			if op == helperAdd {
				covered += prefixAddresses(route.Prefix)
			}
			return nil
		},
	})
	request := func(op, prefix string) error {
		_, _, err := client.call(helperRequest{Op: op, Prefix: netip.MustParsePrefix(prefix), Interface: "utun9"})
		return err
	}
	if err := request(helperAdd, "0.0.0.0/1"); err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("应拒绝过大的网段，实际 %v", err)
	}
	for _, prefix := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "11.0.0.0/8", "12.0.0.0/8"} {
		if err := request(helperAdd, prefix); err != nil {
			t.Fatalf("应允许 %s：%v", prefix, err)
		}
	}
	// Splitting the range must not get around the limit.
	if err := request(helperAdd, "13.0.0.0/8"); err == nil {
		t.Fatal("合计超出上限时应拒绝")
	}
	if err := request(helperDelete, "10.0.0.0/8"); err != nil {
		t.Fatalf("超出上限不应影响删除：%v", err)
	}
}

func TestCoveredAddressesReadsRoutingTable(t *testing.T) {
	if _, err := coveredAddresses(); err != nil {
		t.Fatal(err)
	}
}

func TestTUNHelperStopsWithApp(t *testing.T) {
	client, done := startFakeHelper(t, helperOps{})
	client.conn.Close()
	<-done // The helper returned, so its process would exit.
	if _, _, err := client.call(helperRequest{Op: helperPing}); !errors.Is(err, ErrTUNHelperUnavailable) {
		t.Fatalf("连接断开后应报告助手不可用，实际 %v", err)
	}
	if client.conn != nil {
		t.Fatal("断开的连接应被丢弃，以便重新授权")
	}
}

func TestTUNHelperReconnects(t *testing.T) {
	first, done := startFakeHelper(t, helperOps{})
	second, _ := startFakeHelper(t, helperOps{})
	dials := 0
	client := &helperClient{conn: first.conn, dial: func() (*net.UnixConn, error) {
		dials++
		return second.conn, nil
	}}
	if err := client.connect(); err != nil || dials != 0 {
		t.Fatalf("可用的连接应被复用：%v，重连 %d 次", err, dials)
	}
	first.conn.Close()
	<-done
	if err := client.connect(); err != nil || dials != 1 {
		t.Fatalf("断开后应自动重连：%v，重连 %d 次", err, dials)
	}
}

func TestTUNHelperRejectsOtherVersion(t *testing.T) {
	ours, theirs := socketPair(t)
	go func() {
		defer theirs.Close()
		var request helperRequest
		if _, err := readHelperMessage(theirs, &request); err == nil {
			_ = writeHelperMessage(theirs, helperResponse{Version: tunHelperVersion + 1}, -1)
		}
	}()
	client := &helperClient{dial: func() (*net.UnixConn, error) { return ours, nil }}
	if err := client.connect(); !errors.Is(err, ErrTUNHelperUnavailable) || client.conn != nil {
		t.Fatalf("版本不同时应要求重新安装，实际 %v", err)
	}
}

func TestTUNHelperPlist(t *testing.T) {
	files := helperFilesFor(501)
	if files == helperFilesFor(502) {
		t.Fatal("不同用户的助手文件不应相同")
	}
	path := filepath.Join(t.TempDir(), "helper.plist")
	if err := installFile(path, 0644, strings.NewReader(files.plistContent(501))); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("文件权限不正确：%v, %v", info, err)
	}
	output, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", path).CombinedOutput()
	if err != nil {
		t.Fatalf("plist 无效：%v（%s）", err, output)
	}
	var plist struct {
		Label            string
		ProgramArguments []string
		Sockets          struct {
			Listener struct {
				SockPathName  string
				SockPathOwner int
				SockPathMode  os.FileMode
			}
		}
	}
	if err := json.Unmarshal(output, &plist); err != nil {
		t.Fatal(err)
	}
	listener := plist.Sockets.Listener
	if plist.Label != files.label || listener.SockPathName != files.socket || listener.SockPathOwner != 501 || listener.SockPathMode != 0600 {
		t.Fatalf("套接字必须只允许安装者访问：%+v", listener)
	}
	if got := strings.Join(plist.ProgramArguments, " "); got != files.binary+" --tun-helper serve 501" {
		t.Fatalf("启动参数不正确：%s", got)
	}
}

func TestTUNHelperCleanupPlist(t *testing.T) {
	files := helperFilesFor(501)
	path := filepath.Join(t.TempDir(), "cleanup.plist")
	if err := os.WriteFile(path, []byte(files.cleanupPlistContent(501)), 0644); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", path).CombinedOutput()
	if err != nil {
		t.Fatalf("plist 无效：%v（%s）", err, output)
	}
	var plist struct {
		Label            string
		ProgramArguments []string
		RunAtLoad        bool
	}
	if err := json.Unmarshal(output, &plist); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plist.ProgramArguments, " "); plist.Label != files.cleanupLabel || plist.Label == files.label || !plist.RunAtLoad || got != files.binary+" --tun-helper cleanup 501" {
		t.Fatalf("开机清理任务不正确：%+v", plist)
	}
}

func TestAuthorizeErrorRecognizesCancel(t *testing.T) {
	failed := errors.New("exit status 1")
	if err := authorizeError(t.Context(), failed, "0:1: execution error: 用户已取消。 (-128)\n"); !errors.Is(err, ErrElevationCanceled) {
		t.Fatalf("应识别取消授权，实际 %v", err)
	}
	if err := authorizeError(t.Context(), failed, "other"); errors.Is(err, ErrElevationCanceled) || !errors.Is(err, failed) {
		t.Fatalf("其他失败应保留原因，实际 %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := authorizeError(ctx, failed, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回上下文错误，实际 %v", err)
	}
}

// TestAuthorizedProgram runs the real script without the administrator dialog.
func TestAuthorizedProgram(t *testing.T) {
	script := strings.Replace(authorizeScript, " with prompt (item 2 of argv) with administrator privileges", "", 1)
	// mktemp needs a directory this user can write.
	root := filepath.Join(t.TempDir(), "root")
	program := strings.Replace(authorizedProgram, "/var/root", root, 1)
	if script == authorizeScript || program == authorizedProgram {
		t.Fatal("测试需要与授权脚本保持一致")
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	// Quotes in the path must not reach the shell as syntax.
	exe := filepath.Join(t.TempDir(), `it's "nelan" $(x)`)
	marker := filepath.Join(t.TempDir(), "ran")
	content := "#!/bin/sh\necho \"$@\" > '" + marker + "'\n"
	if err := os.WriteFile(exe, []byte(content), 0755); err != nil {
		t.Fatal(err)
	}
	sum, err := fileSHA256(exe)
	if err != nil {
		t.Fatal(err)
	}
	run := func() ([]byte, error) {
		return exec.Command("/usr/bin/osascript", "-e", script, program, "prompt", exe, sum, tunHelperInstall, "501").CombinedOutput()
	}
	if output, err := run(); err != nil {
		t.Fatalf("脚本执行失败：%v（%s）", err, output)
	}
	if got, err := os.ReadFile(marker); err != nil || strings.TrimSpace(string(got)) != "--tun-helper install 501" {
		t.Fatalf("参数传递不正确：%q, %v", got, err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte(content+"# swapped\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if output, err := run(); err == nil || !strings.Contains(string(output), "发生了变化") {
		t.Fatalf("程序被替换后应中止：%v（%s）", err, output)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("不应运行被替换的程序")
	}
	if left, err := os.ReadDir(root); err != nil || len(left) != 0 {
		t.Fatalf("临时文件未清理：%v, %v", left, err)
	}
}

func TestAuthorizeScriptCompiles(t *testing.T) {
	output, err := exec.Command("/usr/bin/osacompile", "-o", filepath.Join(t.TempDir(), "a.scpt"), "-e", authorizeScript).CombinedOutput()
	if err != nil {
		t.Fatalf("授权脚本无法编译：%v（%s）", err, output)
	}
}

func TestRunTUNHelperIgnoresOtherArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"--wait-pid", "1"}, {"x", tunHelperFlag}} {
		if handled, _ := RunTUNHelper(args); handled {
			t.Fatalf("不应将 %v 识别为助手模式", args)
		}
	}
	invalid := [][]string{
		{tunHelperFlag},
		{tunHelperFlag, tunHelperServe, "x"},
		{tunHelperFlag, "exec", "501"},
	}
	if !IsElevated() {
		invalid = append(invalid, []string{tunHelperFlag, tunHelperInstall, "501"}, []string{tunHelperFlag, tunHelperUninstall, "501"})
	}
	for _, args := range invalid {
		if handled, err := RunTUNHelper(args); !handled || err == nil {
			t.Fatalf("%v 应报错且不启动主程序，实际 %v, %v", args, handled, err)
		}
	}
}

func TestOpenUTUNNeedsRoot(t *testing.T) {
	if IsElevated() {
		t.Skip("以 root 运行")
	}
	if _, fd, err := openUTUN(); !errors.Is(err, os.ErrPermission) || fd != -1 {
		t.Fatalf("非 root 应返回权限错误，实际 fd=%d, %v", fd, err)
	}
}
