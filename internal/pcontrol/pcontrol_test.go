package pcontrol_test

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	pc "gitlab.com/tozd/go/pcontrol"
	"golang.org/x/sys/unix"

	"gitlab.com/tozd/dinit/internal/pcontrol"
)

func startProcess(t *testing.T) (*exec.Cmd, *os.File, *os.File, *os.File, *os.File, *os.File, *os.File, *os.File) {
	t.Helper()

	stdin, stdinWriter, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = stdinWriter.Close()
	})

	stdout1, stdoutWriter1, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdout1.Close()
		_ = stdoutWriter1.Close()
	})

	stderr1, stderrWriter1, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stderr1.Close()
		_ = stderrWriter1.Close()
	})

	stdout2, stdoutWriter2, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdout2.Close()
		_ = stdoutWriter2.Close()
	})

	stderr2, stderrWriter2, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stderr2.Close()
		_ = stderrWriter2.Close()
	})

	cmd := exec.Command("/bin/bash", "-c", "read; echo end") //nolint:noctx
	cmd.Stdin = stdin
	cmd.Stdout = stdoutWriter1
	cmd.Stderr = stderrWriter1
	e = cmd.Start()
	require.NoError(t, e)

	return cmd, stdinWriter, stdoutWriter1, stderrWriter1, stdoutWriter2, stderrWriter2, stdout2, stderr2
}

func TestReplaceFdForProcessAndChildren(t *testing.T) {
	t.Parallel()

	cmd, stdinWriter, stdoutWriter1, stderrWriter1, stdoutWriter2, stderrWriter2, stdout2, stderr2 := startProcess(t)

	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}

		_ = stdinWriter.Close()
		_ = stdoutWriter1.Close()
		_ = stderrWriter1.Close()
		_ = stdoutWriter2.Close()
		_ = stderrWriter2.Close()
		_ = stdout2.Close()
		_ = stderr2.Close()
	})

	errE := pcontrol.ReplaceFdForProcessAndChildren(false, func(_ string, _ ...any) {}, cmd.Process.Pid, "stdout", stdoutWriter1, stdoutWriter2)
	require.NoError(t, errE, "% -+#.1v", errE)

	_, _ = stdinWriter.WriteString("\n")

	_, _ = cmd.Process.Wait()
	waited = true

	_ = stdoutWriter1.Close()
	_ = stderrWriter1.Close()
	_ = stdoutWriter2.Close()
	_ = stderrWriter2.Close()

	sout, e := io.ReadAll(stdout2)
	require.NoError(t, e)

	serr, e := io.ReadAll(stderr2)
	require.NoError(t, e)

	assert.Equal(t, []byte("end\n"), sout)
	assert.Equal(t, []byte{}, serr)
}

// sameFile returns true if file at path and file descriptor fd refer to the same file.
func sameFile(t *testing.T, path string, fd int) bool {
	t.Helper()

	var stat1, stat2 unix.Stat_t
	e := unix.Stat(path, &stat1)
	require.NoError(t, e)
	e = unix.Fstat(fd, &stat2)
	require.NoError(t, e)
	return stat1.Dev == stat2.Dev && stat1.Ino == stat2.Ino
}

func TestReplaceFdForProcessAndChildrenDescendant(t *testing.T) {
	t.Parallel()

	stdin, stdinWriter, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = stdinWriter.Close()
	})

	stdout1, stdoutWriter1, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdout1.Close()
		_ = stdoutWriter1.Close()
	})

	stdout2, stdoutWriter2, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdout2.Close()
		_ = stdoutWriter2.Close()
	})

	// The child process inherits stdout of the process.
	cmd := exec.Command("/bin/bash", "-c", "sleep infinity & read") //nolint:noctx
	cmd.Stdin = stdin
	cmd.Stdout = stdoutWriter1
	e = cmd.Start()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	pid := cmd.Process.Pid

	childrenPath := fmt.Sprintf("/proc/%d/task/%d/children", pid, pid)
	child := 0
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(childrenPath) //nolint:gosec
		if err != nil {
			return false
		}
		fields := strings.Fields(string(data))
		if len(fields) != 1 {
			return false
		}
		c, err := strconv.Atoi(fields[0])
		if err != nil {
			return false
		}
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", c))
		if err != nil || string(cmdline) != "sleep\x00infinity\x00" {
			return false
		}
		child = c
		return true
	}, 5*time.Second, time.Millisecond)
	t.Cleanup(func() {
		_ = unix.Kill(child, unix.SIGKILL)
	})

	for _, p := range []int{pid, child} {
		require.True(t, sameFile(t, fmt.Sprintf("/proc/%d/fd/1", p), int(stdoutWriter1.Fd())), "PID %d", p)
	}

	errE := pcontrol.ReplaceFdForProcessAndChildren(false, func(_ string, _ ...any) {}, pid, "stdout", stdoutWriter1, stdoutWriter2)
	require.NoError(t, errE, "% -+#.1v", errE)

	for _, p := range []int{pid, child} {
		assert.True(t, sameFile(t, fmt.Sprintf("/proc/%d/fd/1", p), int(stdoutWriter2.Fd())), "PID %d", p)
	}
}

func TestRedirectStdoutStderr(t *testing.T) {
	t.Parallel()

	cmd, stdinWriter, stdoutWriter1, stderrWriter1, stdoutWriter2, stderrWriter2, stdout2, stderr2 := startProcess(t)

	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}

		_ = stdinWriter.Close()
		_ = stdoutWriter1.Close()
		_ = stderrWriter1.Close()
		_ = stdoutWriter2.Close()
		_ = stderrWriter2.Close()
		_ = stdout2.Close()
		_ = stderr2.Close()
	})

	stdoutWriter3, stderrWriter3, errE := pcontrol.RedirectStdoutStderr(false, func(_ string, _ ...any) {}, cmd.Process.Pid, stdoutWriter2, stderrWriter2)
	t.Cleanup(func() {
		_ = stdoutWriter3.Close()
		_ = stderrWriter3.Close()
	})
	require.NoError(t, errE, "% -+#.1v", errE)

	equal, errE := pc.EqualFds(int(stdoutWriter1.Fd()), int(stdoutWriter3.Fd()))
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.True(t, equal)

	equal, errE = pc.EqualFds(int(stderrWriter1.Fd()), int(stderrWriter3.Fd()))
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.True(t, equal)

	_, _ = stdinWriter.WriteString("\n")

	_, _ = cmd.Process.Wait()
	waited = true

	_ = stdoutWriter1.Close()
	_ = stderrWriter1.Close()
	_ = stdoutWriter2.Close()
	_ = stderrWriter2.Close()
	_ = stdoutWriter3.Close()
	_ = stderrWriter3.Close()

	sout, e := io.ReadAll(stdout2)
	require.NoError(t, e)

	serr, e := io.ReadAll(stderr2)
	require.NoError(t, e)

	assert.Equal(t, []byte("end\n"), sout)
	assert.Equal(t, []byte{}, serr)
}

func TestRedirectAllStdoutStderr(t *testing.T) {
	t.Parallel()

	cmd, stdinWriter, stdoutWriter1, stderrWriter1, stdoutWriter2, stderrWriter2, stdout2, stderr2 := startProcess(t)

	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}

		_ = stdinWriter.Close()
		_ = stdoutWriter1.Close()
		_ = stderrWriter1.Close()
		_ = stdoutWriter2.Close()
		_ = stderrWriter2.Close()
		_ = stdout2.Close()
		_ = stderr2.Close()
	})

	stdout3, stderr3, errE := pcontrol.RedirectAllStdoutStderr(false, func(_ string, _ ...any) {}, cmd.Process.Pid)
	t.Cleanup(func() {
		_ = stdout3.Close()
		_ = stderr3.Close()
	})
	require.NoError(t, errE, "% -+#.1v", errE)

	_, _ = stdinWriter.WriteString("\n")

	_, _ = cmd.Process.Wait()
	waited = true

	_ = stdoutWriter1.Close()
	_ = stderrWriter1.Close()
	_ = stdoutWriter2.Close()
	_ = stderrWriter2.Close()

	sout, e := io.ReadAll(stdout3)
	require.NoError(t, e)

	serr, e := io.ReadAll(stderr3)
	require.NoError(t, e)

	assert.Equal(t, []byte("end\n"), sout)
	assert.Equal(t, []byte{}, serr)
}
