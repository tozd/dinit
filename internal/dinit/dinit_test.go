package dinit_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"gitlab.com/tozd/dinit/internal/dinit"
)

// logBuffer is a buffer into which loggers can write concurrently with reading it.
type logBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p) //nolint:wrapcheck
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

// withLogger captures output of logger l while f runs and returns it.
func withLogger(t *testing.T, l *log.Logger, f func(logs *logBuffer)) string {
	t.Helper()

	var logs logBuffer
	orgWriter := l.Writer()
	l.SetOutput(&logs)
	defer l.SetOutput(orgWriter)

	dinit.ConfigureLog("info")
	f(&logs)
	return logs.String()
}

// waitForLogs waits until every regexp in expected matches some line in logs.
func waitForLogs(t *testing.T, logs *logBuffer, expected []string) {
	t.Helper()

	rs := make([]*regexp.Regexp, 0, len(expected))
	for _, r := range expected {
		rs = append(rs, regexp.MustCompile(r))
	}
	require.Eventually(t, func() bool {
		lines := strings.Split(logs.String(), "\n")
		for _, r := range rs {
			if !slices.ContainsFunc(lines, r.MatchString) {
				return false
			}
		}
		return true
	}, 5*time.Second, time.Millisecond)
}

// waitForProcess waits until the process with PID pid runs the program with command line cmdline,
// or, if cmdline is empty, until the process is a zombie.
func waitForProcess(t *testing.T, pid int, cmdline string) {
	t.Helper()

	require.Eventually(t, func() bool {
		if cmdline == "" {
			zombie, errE := dinit.IsZombie(pid)
			return errE == nil && zombie
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		return err == nil && strings.ReplaceAll(strings.TrimRight(string(data), "\x00"), "\x00", " ") == cmdline
	}, 5*time.Second, time.Millisecond)
}

func assertLogs(t *testing.T, expected []string, actual string, msgAndArgs ...any) { //nolint:unparam
	t.Helper()

	// We modify expected below.
	expected = slices.Clone(expected)

	lines := strings.Split(actual, "\n")
	require.Len(t, lines, len(expected)+1)
	assert.Empty(t, lines[len(lines)-1])

	rs := []*regexp.Regexp{}
	for _, r := range expected {
		rs = append(rs, regexp.MustCompile(r))
	}

	for _, line := range lines[:len(lines)-1] {
		match := -1
		for i, r := range rs {
			if r.MatchString(line) {
				match = i
				break
			}
		}
		if match != -1 {
			// Remove regexp at index "match".
			rs = append(rs[:match], rs[match+1:]...)
			expected = append(expected[:match], expected[match+1:]...)
		} else {
			rxs := make([]string, 0, len(expected))
			for _, r := range expected {
				rxs = append(rxs, fmt.Sprintf(`"%v"`, r))
			}
			assert.Fail(t, fmt.Sprintf("Expect \"%v\" to match one of %s", line, strings.Join(rxs, ", ")), msgAndArgs...)
		}
	}
}

func TestReparentingTerminate(t *testing.T) { //nolint:paralleltest
	dinit.MainContext, dinit.MainCancel = context.WithCancel(context.Background()) //nolint:fatcontext
	t.Cleanup(dinit.MainCancel)

	l := withLogger(t, log.Default(), func(_ *logBuffer) {
		cmd := exec.Command("/bin/sleep", "infinity") //nolint:noctx
		e := cmd.Start()
		require.NoError(t, e)
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})

		waitForProcess(t, cmd.Process.Pid, "/bin/sleep infinity")

		g, ctx := errgroup.WithContext(dinit.MainContext)

		waiting := make(chan struct{})
		dinit.ProcessPid(ctx, g, dinit.ReparentingTerminate, cmd.Process.Pid, waiting)

		<-waiting

		e = g.Wait()
		require.NoError(t, e)
	})

	assertLogs(t, []string{
		`.+Z dinit: warning: sleep/\d+: terminating reparented child process with PID \d+(: /bin/sleep infinity)?`,
		`.+Z dinit: info: sleep/\d+: sending SIGTERM to PID \d+`,
		`.+Z dinit: info: sleep/\d+: PID \d+ finished with signal 15`,
	}, l)
}

func TestReparentingAdoptCancel(t *testing.T) { //nolint:paralleltest
	dinit.MainContext, dinit.MainCancel = context.WithCancel(context.Background()) //nolint:fatcontext
	t.Cleanup(dinit.MainCancel)

	expected := []string{
		`.+Z dinit: warning: sleep/\d+: adopting reparented child process with PID \d+(: /bin/sleep infinity)?`,
		`.+Z dinit: info: sleep/\d+: terminating`,
		`.+Z dinit: info: sleep/\d+: sending SIGTERM to PID \d+`,
		`.+Z dinit: info: sleep/\d+: PID \d+ finished with signal 15`,
	}

	l := withLogger(t, log.Default(), func(logs *logBuffer) {
		cmd := exec.Command("/bin/sleep", "infinity") //nolint:noctx
		e := cmd.Start()
		require.NoError(t, e)
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})

		waitForProcess(t, cmd.Process.Pid, "/bin/sleep infinity")

		ctx, cancel := context.WithCancel(dinit.MainContext)

		g, ctx := errgroup.WithContext(ctx)

		waiting := make(chan struct{})
		dinit.ProcessPid(ctx, g, dinit.ReparentingAdopt, cmd.Process.Pid, waiting)

		<-waiting

		cancel()

		e = g.Wait()
		require.ErrorIs(t, e, context.Canceled)

		waitForLogs(t, logs, expected)
	})

	assertLogs(t, expected, l)
}

func TestReparentingAdoptFinish(t *testing.T) { //nolint:paralleltest
	dinit.MainContext, dinit.MainCancel = context.WithCancel(context.Background()) //nolint:fatcontext
	t.Cleanup(dinit.MainCancel)

	expected := []string{
		`.+Z dinit: warning: bash/\d+: adopting reparented child process with PID \d+(: /bin/bash -c read; echo end)?`,
		`.+Z dinit: warning: bash/\d+: not JSON stdout: end`,
		`.+Z dinit: info: bash/\d+: PID \d+ finished with status 0`,
	}

	l := withLogger(t, log.Default(), func(logs *logBuffer) {
		stdin, stdinWriter, e := os.Pipe()
		require.NoError(t, e)
		t.Cleanup(func() {
			_ = stdin.Close()
			_ = stdinWriter.Close()
		})

		cmd := exec.Command("/bin/bash", "-c", "read; echo end") //nolint:noctx
		cmd.Stdin = stdin
		e = cmd.Start()
		require.NoError(t, e)
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})

		waitForProcess(t, cmd.Process.Pid, "/bin/bash -c read; echo end")

		g, ctx := errgroup.WithContext(dinit.MainContext)

		waiting := make(chan struct{})
		dinit.ProcessPid(ctx, g, dinit.ReparentingAdopt, cmd.Process.Pid, waiting)

		<-waiting

		_, _ = stdinWriter.WriteString("\n")

		e = g.Wait()
		require.NoError(t, e)

		waitForLogs(t, logs, expected)
	})

	assertLogs(t, expected, l)
}

func TestGetProcessInfo(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		Cmd     []string
		Cmdline string
		Name    string
	}{
		{[]string{"/bin/bash", "-c", "sleep infinity"}, "sleep infinity", "sleep"},
		{[]string{"/bin/true"}, "", "true"},
		{[]string{"/bin/sleep", "infinity"}, "/bin/sleep infinity", "sleep"},
	} {
		t.Run(strings.Join(tt.Cmd, " "), func(t *testing.T) {
			t.Parallel()

			cmd := exec.Command(tt.Cmd[0], tt.Cmd[1:]...) //nolint:gosec,noctx
			e := cmd.Start()
			require.NoError(t, e)
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			})

			waitForProcess(t, cmd.Process.Pid, tt.Cmdline)

			cmdline, name, stage, errE := dinit.GetProcessInfo(cmd.Process.Pid)
			require.NoError(t, errE, "% -+#.1v", errE)
			assert.Equal(t, tt.Cmdline, cmdline)
			assert.Equal(t, tt.Name, name)
			assert.Equal(t, strconv.Itoa(cmd.Process.Pid), stage)
		})
	}
}

func TestIsZombie(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		Cmd     []string
		Cmdline string
		Zombie  bool
	}{
		{[]string{"/bin/bash", "-c", "sleep infinity"}, "sleep infinity", false},
		{[]string{"/bin/true"}, "", true},
		{[]string{"/bin/sleep", "infinity"}, "/bin/sleep infinity", false},
	} {
		t.Run(strings.Join(tt.Cmd, " "), func(t *testing.T) {
			t.Parallel()

			cmd := exec.Command(tt.Cmd[0], tt.Cmd[1:]...) //nolint:gosec,noctx
			e := cmd.Start()
			require.NoError(t, e)
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			})

			waitForProcess(t, cmd.Process.Pid, tt.Cmdline)

			z, errE := dinit.IsZombie(cmd.Process.Pid)
			require.NoError(t, errE, "% -+#.1v", errE)
			assert.Equal(t, tt.Zombie, z)
		})
	}
}

func TestProcessAge(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("/bin/sleep", "infinity") //nolint:noctx
	e := cmd.Start()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	waitForProcess(t, cmd.Process.Pid, "/bin/sleep infinity")

	age, errE := dinit.ProcessAge(cmd.Process.Pid)
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.InDelta(t, time.Second, age, float64(time.Second))
}

func TestRedirectJSON(t *testing.T) { //nolint:paralleltest
	l := withLogger(t, log.Default(), func(_ *logBuffer) {
		var in bytes.Buffer
		var out bytes.Buffer
		in.WriteString(`{"test":"foo"}`)
		dinit.RedirectJSON("run", "test", []byte("test"), io.NopCloser(&in), &out)

		assert.Regexp(t, `\{"test":"foo","service":test,"stage":"run","logged":".+"\}`, out.String())
	})
	assert.Empty(t, l)

	l = withLogger(t, log.Default(), func(_ *logBuffer) {
		var in bytes.Buffer
		var out bytes.Buffer
		in.WriteString(`test`)
		dinit.RedirectJSON("run", "test", []byte("test"), io.NopCloser(&in), &out)

		assert.Empty(t, out.String())
	})
	assert.Regexp(t, `\d+Z dinit: warning: test/run: not JSON stdout: test\n`, l)
}

func TestRedirectToLogWithPrefix(t *testing.T) { //nolint:paralleltest
	l := withLogger(t, log.Default(), func(_ *logBuffer) {
		var in bytes.Buffer
		var out bytes.Buffer
		outLog := log.New(&out, "", 0)
		in.WriteString(`test`)
		dinit.RedirectToLogWithPrefix(outLog, "run", "test", "stdtest", io.NopCloser(&in))

		assert.Regexp(t, `.+Z test/run: test`, out.String())
	})
	assert.Empty(t, l)
}

func TestRunNoServices(t *testing.T) { //nolint:paralleltest
	dinit.MainContext, dinit.MainCancel = context.WithCancel(context.Background()) //nolint:fatcontext
	t.Cleanup(dinit.MainCancel)

	l := withLogger(t, log.Default(), func(_ *logBuffer) {
		dir := t.TempDir()
		g, ctx := errgroup.WithContext(dinit.MainContext)
		errE := dinit.RunServices(ctx, g, dir)
		require.NoError(t, errE, "% -+#.1v", errE)
		e := g.Wait()
		require.NoError(t, e)
	})
	assert.Regexp(t, `.+Z dinit: warning: no services found, exiting\n`, l)
}

func TestRunServices(t *testing.T) {
	t.Setenv("DINIT_JSON_STDOUT", "0")
	dinit.MainContext, dinit.MainCancel = context.WithCancel(context.Background()) //nolint:fatcontext
	t.Cleanup(dinit.MainCancel)

	expectedStderr := []string{
		`.+Z dinit: info: service1/run: starting`,
		`.+Z dinit: info: service3/run: starting`,
		`.+Z dinit: info: service2/run: starting`,
		`.+Z dinit: info: service1/run: running with PID \d+`,
		`.+Z dinit: info: service2/run: running with PID \d+`,
		`.+Z service1/run: starterr`,
		`.+Z dinit: info: service3/run: running with PID \d+`,
		`.+Z dinit: info: service3/log: starting`,
		`.+Z service2/run: starterr`,
		`.+Z dinit: info: service3/log: running with PID \d+`,
		`.+Z service3/run: starterr`,
		`.+Z service3/log: logerr`,
		`.+Z dinit: info: service1/run: PID \d+ finished with status 0`,
		`.+Z dinit: info: service2/run: terminating`,
		`.+Z dinit: info: service3/run: terminating`,
		`.+Z dinit: info: service3/run: sending SIGTERM to PID \d+`,
		`.+Z dinit: info: service3/run: PID \d+ finished with signal 15`,
		`.+Z dinit: info: service3/log: PID \d+ finished with status 0`,
		`.+Z dinit: info: service2/term: running with PID \d+`,
		`.+Z service2/term: enderr`,
		`.+Z dinit: info: service2/term: PID \d+ finished with status 0`,
		`.+Z dinit: info: service2/run: PID \d+ finished with signal 15`,
	}
	expectedStdout := []string{
		`.+Z service1/run: start`,
		`.+Z service2/run: start`,
		`.+Z service3/run: log`,
		`.+Z service3/run: start`,
		`.+Z service2/term: end`,
	}

	var stdout string
	stderr := withLogger(t, log.Default(), func(stderrLogs *logBuffer) {
		stdout = withLogger(t, dinit.StdOutLog, func(stdoutLogs *logBuffer) {
			dir := t.TempDir()
			e := os.Mkdir(path.Join(dir, "service1"), 0o750)
			require.NoError(t, e)
			e = os.WriteFile(path.Join(dir, "service1", "run"), []byte("#!/bin/sh\necho start\n>&2 echo starterr\nexec sleep 1"), 0o755) //nolint:gosec
			require.NoError(t, e)
			e = os.Mkdir(path.Join(dir, "service2"), 0o750)
			require.NoError(t, e)
			e = os.WriteFile(path.Join(dir, "service2", "run"), []byte("#!/bin/sh\necho start\n>&2 echo starterr\nexec sleep infinity"), 0o755) //nolint:gosec
			require.NoError(t, e)
			e = os.WriteFile(path.Join(dir, "service2", "terminate"), []byte("#!/bin/sh\necho end\n>&2 echo enderr\nkill -TERM $DINIT_PID"), 0o755) //nolint:gosec
			require.NoError(t, e)
			e = os.Mkdir(path.Join(dir, "service3"), 0o750)
			require.NoError(t, e)
			e = os.WriteFile(path.Join(dir, "service3", "run"), []byte("#!/bin/sh\necho start\n>&2 echo starterr\nexec sleep infinity"), 0o755) //nolint:gosec
			require.NoError(t, e)
			e = os.Mkdir(path.Join(dir, "service3", "log"), 0o750)
			require.NoError(t, e)
			e = os.WriteFile(path.Join(dir, "service3", "log", "run"), []byte("#!/bin/sh\necho log\n>&2 echo logerr\nexec cat"), 0o755) //nolint:gosec
			require.NoError(t, e)
			g, ctx := errgroup.WithContext(dinit.MainContext)
			errE := dinit.RunServices(ctx, g, dir)
			require.NoError(t, errE, "% -+#.1v", errE)
			e = g.Wait()
			require.NoError(t, e)

			waitForLogs(t, stderrLogs, expectedStderr)
			waitForLogs(t, stdoutLogs, expectedStdout)
		})
	})
	assertLogs(t, expectedStderr, stderr)
	assertLogs(t, expectedStdout, stdout)
}
