package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/tozd/dinit/internal/dinit"
)

// The Docker image with dinit to test. Tests are skipped if it is not set.
const imageEnv = "DINIT_TEST_IMAGE"

// The directory into which coverage data of dinit is copied, if set.
// The Docker image has to be built with coverage enabled for any coverage data to exist.
const coverDirEnv = "DINIT_TEST_COVERDIR"

// How long a container can run before it is killed.
const containerTimeout = 2 * time.Minute

// Where the helper program is available inside containers.
const helperPath = "/usr/local/bin/helper"

// Path to the helper program built by TestMain.
var helperBinary string //nolint:gochecknoglobals

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	if os.Getenv(imageEnv) != "" {
		dir, err := os.MkdirTemp("", "dinit-e2e-")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir) //nolint:errcheck

		helperBinary = filepath.Join(dir, "helper")
		cmd := exec.Command("go", "build", "-o", helperBinary, "./helper") //nolint:noctx,gosec
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		err = cmd.Run()
		if err != nil {
			panic(err)
		}
	}
	return m.Run()
}

// service describes files of a service. Each non-empty field is a shell script.
type service struct {
	Run       string
	Terminate string
	Log       string
}

type scenario struct {
	// Environment variables for dinit.
	Env []string
	// Directory inside the container with services. Default is /etc/service.
	Dir      string
	Services map[string]service
	// Called after the container starts. It can interact with the running container.
	Interact func(t *testing.T, container string)
	ExitCode int
	// Expected stderr lines, normalized (see normalizeStderr), in any order.
	Stderr []string
	// Expected stdout lines, normalized (see normalizeStdout), in any order.
	Stdout []string
}

var (
	timestampRegexp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z `)
	pidRegexp       = regexp.MustCompile(`PID \d+`)
	stageRegexp     = regexp.MustCompile(`/\d+:`)
)

// normalizeLine removes the timestamp prefix and replaces PIDs (also when used as stages) with X.
func normalizeLine(line string) string {
	line = timestampRegexp.ReplaceAllString(line, "")
	line = pidRegexp.ReplaceAllString(line, "PID X")
	return stageRegexp.ReplaceAllString(line, "/X:")
}

func splitLines(data string) []string {
	lines := strings.Split(strings.TrimRight(data, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return []string{}
	}
	return lines
}

func normalizeStderr(data string) []string {
	split := splitLines(data)
	lines := make([]string, 0, len(split))
	for _, line := range split {
		lines = append(lines, normalizeLine(line))
	}
	slices.Sort(lines)
	return lines
}

// normalizeStdout parses lines as JSON objects (if jsonStdout is true), checks the logged field, removes it,
// and replaces numeric stages with X. Lines which are not JSON are normalized like stderr lines.
func normalizeStdout(t *testing.T, data string, jsonStdout bool) []string {
	t.Helper()

	lines := []string{}
	for _, line := range splitLines(data) {
		if !jsonStdout {
			lines = append(lines, normalizeLine(line))
			continue
		}
		var object map[string]any
		e := json.Unmarshal([]byte(line), &object)
		require.NoError(t, e, "stdout line is not JSON: %s", line)
		logged, ok := object["logged"].(string)
		if assert.True(t, ok, "stdout line has no logged field: %s", line) {
			_, e = time.Parse(dinit.RFC3339Milli, logged)
			assert.NoError(t, e, "invalid logged field: %s", line)
		}
		delete(object, "logged")
		if stage, ok := object["stage"].(string); ok && regexp.MustCompile(`^\d+$`).MatchString(stage) {
			object["stage"] = "X"
		}
		// Marshaling a map sorts its keys.
		normalized, e := json.Marshal(object)
		require.NoError(t, e)
		lines = append(lines, string(normalized))
	}
	slices.Sort(lines)
	return lines
}

func docker(t *testing.T, args ...string) string {
	t.Helper()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), "docker", args...) //nolint:gosec
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	e := cmd.Run()
	require.NoError(t, e, "docker %s: %s", strings.Join(args, " "), stderr.String())
	return stdout.String()
}

// writeServices writes services into a new directory and returns it.
func writeServices(t *testing.T, services map[string]service) string {
	t.Helper()

	dir := t.TempDir()
	for name, s := range services {
		files := map[string]string{
			"run":                       s.Run,
			"terminate":                 s.Terminate,
			filepath.Join("log", "run"): s.Log,
		}
		for file, content := range files {
			if content == "" {
				continue
			}
			p := filepath.Join(dir, name, file)
			e := os.MkdirAll(filepath.Dir(p), 0o750)
			require.NoError(t, e)
			e = os.WriteFile(p, []byte("#!/bin/sh\n"+content+"\n"), 0o755) //nolint:gosec
			require.NoError(t, e)
		}
	}
	return dir
}

// runScenario runs dinit in a new container with services from the scenario and returns
// its stdout, stderr, and exit code.
func runScenario(t *testing.T, s scenario) (string, string, int) {
	t.Helper()

	image := os.Getenv(imageEnv)
	if image == "" {
		t.Skipf("%s is not set", imageEnv)
	}
	coverDir := os.Getenv(coverDirEnv)

	container := "dinit-e2e-" + strings.ToLower(rand.Text())
	args := make([]string, 0, 5+2*len(s.Env))
	args = append(args, "create", "--name", container)
	for _, env := range s.Env {
		args = append(args, "--env", env)
	}
	// GOCOVERDIR is always set because dinit built with coverage enabled warns at exit without it.
	args = append(args, "--env", "GOCOVERDIR=/coverage", image)
	docker(t, args...)
	t.Cleanup(func() {
		// We use a new context because the test context is canceled before cleanup functions run.
		_ = exec.CommandContext(context.Background(), "docker", "rm", "--force", container).Run() //nolint:gosec
	})

	dir := s.Dir
	if dir == "" {
		dir = "/etc/service"
	}
	docker(t, "cp", writeServices(t, s.Services)+"/.", container+":"+dir)
	docker(t, "cp", helperBinary, container+":"+helperPath)
	docker(t, "cp", t.TempDir()+"/.", container+":/coverage")

	ctx, cancel := context.WithTimeout(t.Context(), containerTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", "start", "--attach", container) //nolint:gosec
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	e := cmd.Start()
	require.NoError(t, e)
	if s.Interact != nil {
		s.Interact(t, container)
	}
	// Exit code of the container is checked below.
	_ = cmd.Wait()
	require.NoError(t, ctx.Err(), "container did not finish in time:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())

	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("stdout:\n%s", stdout.String())
			t.Logf("stderr:\n%s", stderr.String())
		}
	})

	output := docker(t, "inspect", "--format", "{{.State.ExitCode}}", container)
	exitCode, e := strconv.Atoi(strings.TrimSpace(output))
	require.NoError(t, e)

	if coverDir != "" {
		docker(t, "cp", container+":/coverage/.", coverDir)
	}

	return stdout.String(), stderr.String(), exitCode
}

func testScenario(t *testing.T, s scenario) {
	t.Helper()

	stdout, stderr, exitCode := runScenario(t, s)

	jsonStdout := !slices.Contains(s.Env, "DINIT_JSON_STDOUT=0")
	expectedStderr := slices.Clone(s.Stderr)
	slices.Sort(expectedStderr)
	expectedStdout := slices.Clone(s.Stdout)
	slices.Sort(expectedStdout)

	assert.Equal(t, s.ExitCode, exitCode, "exit code")
	assert.Equal(t, expectedStderr, normalizeStderr(stderr), "stderr")
	assert.Equal(t, expectedStdout, normalizeStdout(t, stdout, jsonStdout), "stdout")
}

// lifecycle returns lines dinit logs for a service which is running until dinit terminates it with SIGTERM.
func lifecycle(name string) []string {
	return []string{
		"dinit: info: " + name + "/run: starting",
		"dinit: info: " + name + "/run: running with PID X",
		"dinit: info: " + name + "/run: terminating",
		"dinit: info: " + name + "/run: sending SIGTERM to PID X",
		"dinit: info: " + name + "/run: PID X finished with signal 15",
	}
}

// finish returns lines dinit logs for the finish service, which finishes by itself successfully
// and which scenarios use to end dinit once other services reach the expected state.
func finish() []string {
	return []string{
		"dinit: info: finish/run: starting",
		"dinit: info: finish/run: running with PID X",
		"dinit: info: finish/run: PID X finished with status 0",
	}
}

func lines(groups ...[]string) []string {
	return slices.Concat(groups...)
}

func TestTerminatePolicy(t *testing.T) {
	t.Parallel()

	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Env: []string{"DINIT_LOG_LEVEL=debug"},
		Services: map[string]service{
			"out": { //nolint:exhaustruct_v5
				Run: `echo '{"msg":"json"}'
echo 'not json'
echo 'stderr line' >&2
helper touch /tmp/out
exec sleep infinity`,
			},
			"logged": { //nolint:exhaustruct_v5
				Run: `echo 'line 1'
echo 'line 2'
helper touch /tmp/logged
exec sleep infinity`,
				Log: `echo 'log stderr' >&2
exec regex2json '(?P<msg>.+)'`,
			},
			"terminated": { //nolint:exhaustruct_v5
				Run: `helper touch /tmp/terminated
exec sleep infinity`,
				Terminate: `echo 'terminate file' >&2
kill -TERM "$DINIT_PID"`,
			},
			"disabled": { //nolint:exhaustruct_v5
				Run: `exit 115`,
				Log: `exec cat`,
			},
			"daemon": { //nolint:exhaustruct_v5
				Run: `helper orphan /tmp/orphan serve
exec sleep infinity`,
			},
			"zombie": { //nolint:exhaustruct_v5
				Run: `helper zombie /tmp/zombie
exec sleep infinity`,
			},
			"finish": { //nolint:exhaustruct_v5
				Run: `helper wait-file /tmp/out /tmp/logged /tmp/terminated
helper wait-gone /tmp/orphan /tmp/zombie`,
			},
		},
		ExitCode: 0,
		Stderr: lines(
			lifecycle("out"),
			[]string{
				"dinit: warning: out/run: not JSON stdout: not json",
				"out/run: stderr line",
			},
			lifecycle("logged"),
			[]string{
				"dinit: info: logged/log: starting",
				"dinit: info: logged/log: running with PID X",
				"logged/log: log stderr",
				"dinit: info: logged/log: PID X finished with status 0",
			},
			[]string{
				"dinit: info: terminated/run: starting",
				"dinit: info: terminated/run: running with PID X",
				"dinit: info: terminated/run: terminating",
				"dinit: info: terminated/term: running with PID X",
				"terminated/term: terminate file",
				"dinit: info: terminated/term: PID X finished with status 0",
				"dinit: info: terminated/run: PID X finished with signal 15",
			},
			[]string{
				"dinit: info: disabled/run: starting",
				"dinit: info: disabled/run: running with PID X",
				"dinit: info: disabled/run: PID X finished and disabled itself",
				"dinit: info: disabled/log: starting",
				"dinit: info: disabled/log: running with PID X",
				"dinit: info: disabled/log: PID X finished with status 0",
			},
			lifecycle("daemon"),
			[]string{
				"dinit: warning: helper/X: terminating reparented child process with PID X: " + helperPath + " serve",
				"dinit: info: helper/X: sending SIGTERM to PID X",
				"dinit: info: helper/X: PID X finished with signal 15",
			},
			lifecycle("zombie"),
			[]string{
				"dinit: warning: helper/X: reaping process with PID X",
				"dinit: info: helper/X: PID X finished with status 0",
			},
			finish(),
			[]string{
				"dinit: info: dinit exiting with status 0",
			},
		),
		Stdout: []string{
			`{"msg":"json","service":"out","stage":"run"}`,
			`{"msg":"line 1","service":"logged","stage":"run"}`,
			`{"msg":"line 2","service":"logged","stage":"run"}`,
		},
	})
}

func TestAdoptPolicy(t *testing.T) {
	t.Parallel()

	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Env: []string{"DINIT_LOG_LEVEL=debug", "DINIT_REPARENTING_POLICY=adopt"},
		Services: map[string]service{
			"daemon": { //nolint:exhaustruct_v5
				Run: `helper orphan /tmp/adoptee adoptee /tmp/adopted
exec sleep infinity`,
			},
			"finish": { //nolint:exhaustruct_v5
				Run: `helper wait-file /tmp/adopted`,
			},
		},
		ExitCode: 0,
		Stderr: lines(
			lifecycle("daemon"),
			[]string{
				"dinit: warning: helper/X: adopting reparented child process with PID X: " + helperPath + " adoptee /tmp/adopted",
				"dinit: warning: helper/X: not JSON stdout: adopted stdout",
				"helper/X: adopted stderr",
				"dinit: info: helper/X: terminating",
				"dinit: info: helper/X: sending SIGTERM to PID X",
				"dinit: info: helper/X: PID X finished with signal 15",
			},
			finish(),
			[]string{
				"dinit: info: dinit exiting with status 0",
			},
		),
		Stdout: []string{
			`{"adopted":true,"service":"helper","stage":"X"}`,
		},
	})
}

func TestAdoptPolicyFinish(t *testing.T) {
	t.Parallel()

	// When an adopted process finishes, dinit terminates all services.
	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Env: []string{"DINIT_LOG_LEVEL=debug", "DINIT_REPARENTING_POLICY=adopt"},
		Services: map[string]service{
			"daemon": { //nolint:exhaustruct_v5
				Run: `helper orphan /tmp/adoptee adoptee /tmp/adopted /tmp/release
exec sleep infinity`,
			},
			"release": { //nolint:exhaustruct_v5
				Run: `helper wait-file /tmp/adopted
helper touch /tmp/release
exec sleep infinity`,
			},
		},
		ExitCode: 0,
		Stderr: lines(
			lifecycle("daemon"),
			lifecycle("release"),
			[]string{
				"dinit: warning: helper/X: adopting reparented child process with PID X: " + helperPath + " adoptee /tmp/adopted /tmp/release",
				"dinit: warning: helper/X: not JSON stdout: adopted stdout",
				"helper/X: adopted stderr",
				"dinit: info: helper/X: PID X finished with status 0",
			},
			[]string{
				"dinit: info: dinit exiting with status 0",
			},
		),
		Stdout: []string{
			`{"adopted":true,"service":"helper","stage":"X"}`,
		},
	})
}

func TestIgnorePolicy(t *testing.T) {
	t.Parallel()

	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Env: []string{"DINIT_LOG_LEVEL=debug", "DINIT_REPARENTING_POLICY=ignore"},
		Services: map[string]service{
			"daemon": { //nolint:exhaustruct_v5
				Run: `helper orphan /tmp/orphan serve
helper zombie /tmp/zombie
helper touch /tmp/daemon
exec sleep infinity`,
			},
			"finish": { //nolint:exhaustruct_v5
				// We give dinit time in which it would otherwise have handled reparented processes.
				Run: `helper wait-file /tmp/daemon
sleep 2
helper check-running /tmp/orphan
helper check-zombie /tmp/zombie`,
			},
		},
		ExitCode: 0,
		Stderr: lines(
			lifecycle("daemon"),
			finish(),
			[]string{
				"dinit: info: dinit exiting with status 0",
			},
		),
		Stdout: []string{},
	})
}

func TestNoJSONStdout(t *testing.T) {
	t.Parallel()

	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Env: []string{"DINIT_LOG_LEVEL=debug", "DINIT_JSON_STDOUT=0", "DINIT_DIR=/srv/services"},
		Dir: "/srv/services",
		Services: map[string]service{
			"out": { //nolint:exhaustruct_v5
				Run: `echo '{"msg":"json"}'
echo 'not json'
echo 'stderr line' >&2
helper touch /tmp/out
exec sleep infinity`,
			},
			"finish": { //nolint:exhaustruct_v5
				Run: `helper wait-file /tmp/out`,
			},
		},
		ExitCode: 0,
		Stderr: lines(
			lifecycle("out"),
			[]string{
				"out/run: stderr line",
			},
			finish(),
			[]string{
				"dinit: info: dinit exiting with status 0",
			},
		),
		Stdout: []string{
			`out/run: {"msg":"json"}`,
			`out/run: not json`,
		},
	})
}

// waitRunning waits for the container to be running.
func waitRunning(t *testing.T, container string) {
	t.Helper()

	require.Eventually(t, func() bool {
		output, e := exec.CommandContext(t.Context(), "docker", "inspect", "--format", "{{.State.Running}}", container).Output() //nolint:gosec
		return e == nil && strings.TrimSpace(string(output)) == "true"
	}, containerTimeout, 10*time.Millisecond)
}

func TestTerminateSignal(t *testing.T) {
	t.Parallel()

	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Env: []string{"DINIT_LOG_LEVEL=debug"},
		Services: map[string]service{
			"out": { //nolint:exhaustruct_v5
				Run: `helper touch /tmp/out
exec sleep infinity`,
			},
			"terminated": { //nolint:exhaustruct_v5
				Run: `helper touch /tmp/terminated
exec sleep infinity`,
				Terminate: `echo 'terminate file' >&2
kill -TERM "$DINIT_PID"`,
			},
		},
		Interact: func(t *testing.T, container string) {
			t.Helper()

			waitRunning(t, container)
			docker(t, "exec", container, "helper", "wait-file", "/tmp/out", "/tmp/terminated")
			docker(t, "kill", "--signal", "TERM", container)
		},
		ExitCode: 0,
		Stderr: lines(
			[]string{
				"dinit: info: got signal 15, terminating services",
			},
			lifecycle("out"),
			[]string{
				"dinit: info: terminated/run: starting",
				"dinit: info: terminated/run: running with PID X",
				"dinit: info: terminated/run: terminating",
				"dinit: info: terminated/term: running with PID X",
				"terminated/term: terminate file",
				"dinit: info: terminated/term: PID X finished with status 0",
				"dinit: info: terminated/run: PID X finished with signal 15",
			},
			[]string{
				"dinit: info: dinit exiting with status 0",
			},
		),
		Stdout: []string{},
	})
}

func TestServiceFailure(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		Name     string
		Run      string
		Finished string
	}{
		{"status", "exit 1", "dinit: info: fail/run: PID X finished with status 1"},
		{"signal", "kill -KILL $$", "dinit: info: fail/run: PID X finished with signal 9"},
	} {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testScenario(t, scenario{ //nolint:exhaustruct_v5
				Env: []string{"DINIT_LOG_LEVEL=debug"},
				Services: map[string]service{
					"other": { //nolint:exhaustruct_v5
						Run: `helper touch /tmp/other
exec sleep infinity`,
					},
					"fail": { //nolint:exhaustruct_v5
						Run: "helper wait-file /tmp/other\n" + tt.Run,
					},
				},
				ExitCode: 3,
				Stderr: lines(
					lifecycle("other"),
					[]string{
						"dinit: info: fail/run: starting",
						"dinit: info: fail/run: running with PID X",
						tt.Finished,
						"dinit: info: dinit exiting with status 3",
					},
				),
				Stdout: []string{},
			})
		})
	}
}

func TestKillTimeout(t *testing.T) {
	t.Parallel()

	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Env: []string{"DINIT_LOG_LEVEL=debug", "DINIT_KILL_TIMEOUT=1"},
		Services: map[string]service{
			"daemon": { //nolint:exhaustruct_v5
				Run: `helper orphan /tmp/orphan serve ignore-term
exec sleep infinity`,
			},
			"finish": { //nolint:exhaustruct_v5
				Run: `helper wait-gone /tmp/orphan`,
			},
		},
		ExitCode: 0,
		Stderr: lines(
			lifecycle("daemon"),
			[]string{
				"dinit: warning: helper/X: terminating reparented child process with PID X: " + helperPath + " serve ignore-term",
				"dinit: info: helper/X: sending SIGTERM to PID X",
				"dinit: info: helper/X: sending SIGKILL to PID X",
				"dinit: info: helper/X: PID X finished with signal 9",
			},
			finish(),
			[]string{
				"dinit: info: dinit exiting with status 0",
			},
		),
		Stdout: []string{},
	})
}

func TestNoServices(t *testing.T) {
	t.Parallel()

	// The default log level is warn, so info messages are not logged.
	testScenario(t, scenario{ //nolint:exhaustruct_v5
		Services: map[string]service{},
		ExitCode: 0,
		Stderr: []string{
			"dinit: warning: no services found, exiting",
		},
		Stdout: []string{},
	})
}

func TestInvalidConfiguration(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		Env   string
		Error string
	}{
		{"DINIT_LOG_LEVEL=bogus", "dinit: error: invalid log level bogus"},
		{"DINIT_KILL_TIMEOUT=bogus", "dinit: error: invalid kill timeout bogus"},
		{"DINIT_REPARENTING_POLICY=bogus", "dinit: error: invalid reparenting policy bogus"},
	} {
		t.Run(tt.Env, func(t *testing.T) {
			t.Parallel()

			testScenario(t, scenario{ //nolint:exhaustruct_v5
				Env:      []string{tt.Env},
				Services: map[string]service{},
				ExitCode: 1,
				Stderr: []string{
					tt.Error,
				},
				Stdout: []string{},
			})
		})
	}
}
