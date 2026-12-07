// Helper is a program which services in dinit's end-to-end tests run inside a container.
//
// It provides deterministic building blocks for test services: making reparented (orphaned)
// and zombie processes, waiting for files and for processes to finish, and a process which
// waits until dinit adopts it.
//
// Usage:
//
//	helper touch <file>...
//	helper wait-file <file>...
//	helper wait-gone <pidfile>...
//	helper check-running <pidfile>
//	helper check-zombie <pidfile>
//	helper orphan <pidfile> <command> [<arg>...]
//	helper zombie <pidfile>
//	helper serve [ignore-term]
//	helper adoptee <file> [<release>]
//	helper exit
package main

import (
	"bytes"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gitlab.com/tozd/go/errors"
	"golang.org/x/sys/unix"
)

// How long to wait for a condition before failing.
const waitTimeout = 60 * time.Second

// How often to check a condition while waiting for it.
const pollInterval = 10 * time.Millisecond

// Permissions of files and directories helper makes.
const (
	dirMode  = 0o755
	fileMode = 0o644
)

// The environment variable through which orphan tells its child which file
// to create once the child is ready to be reparented.
const readyEnv = "HELPER_READY"

var (
	errMissingArguments = errors.Base("missing arguments")
	errUnknownCommand   = errors.Base("unknown command")
	errTimeout          = errors.Base("timeout")
	errNotRunning       = errors.Base("process is not running")
	errNotZombie        = errors.Base("process is not a zombie")
)

func main() {
	errE := run(os.Args[1:])
	if errE != nil {
		_, _ = os.Stderr.WriteString("helper: " + errE.Error() + "\n")
		os.Exit(1)
	}
}

func run(args []string) errors.E {
	if len(args) == 0 {
		return errors.WithStack(errMissingArguments)
	}
	command, args := args[0], args[1:]
	switch command {
	case "touch":
		return touch(args)
	case "wait-file":
		return waitFiles(args)
	case "wait-gone":
		return waitGone(args)
	case "check-running":
		return checkState(args, func(state string) bool { return state != "Z" }, errNotRunning)
	case "check-zombie":
		return checkState(args, func(state string) bool { return state == "Z" }, errNotZombie)
	case "orphan":
		return orphan(args)
	case "zombie":
		return zombie(args)
	case "serve":
		return serve(args)
	case "adoptee":
		return adoptee(args)
	case "exit":
		return nil
	default:
		return errors.WithDetails(errUnknownCommand, "command", command)
	}
}

// waitFor calls condition until it returns true or an error, or until waitTimeout passes.
func waitFor(condition func() (bool, errors.E)) errors.E {
	deadline := time.Now().Add(waitTimeout)
	for {
		ok, errE := condition()
		if errE != nil {
			return errE
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.WithStack(errTimeout)
		}
		time.Sleep(pollInterval)
	}
}

func touch(files []string) errors.E {
	if len(files) == 0 {
		return errors.WithStack(errMissingArguments)
	}
	for _, file := range files {
		err := os.MkdirAll(filepath.Dir(file), dirMode) //nolint:gosec
		if err != nil {
			return errors.WithStack(err)
		}
		err = os.WriteFile(file, nil, fileMode) //nolint:gosec
		if err != nil {
			return errors.WithStack(err)
		}
	}
	return nil
}

func fileExists(file string) (bool, errors.E) {
	_, err := os.Stat(file) //nolint:gosec
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, errors.WithStack(err)
	}
	return true, nil
}

func waitFiles(files []string) errors.E {
	if len(files) == 0 {
		return errors.WithStack(errMissingArguments)
	}
	for _, file := range files {
		errE := waitFor(func() (bool, errors.E) {
			return fileExists(file)
		})
		if errE != nil {
			errors.Details(errE)["file"] = file
			return errE
		}
	}
	return nil
}

func readPid(pidfile string) (int, errors.E) {
	errE := waitFiles([]string{pidfile})
	if errE != nil {
		return 0, errE
	}
	data, err := os.ReadFile(pidfile) //nolint:gosec
	if err != nil {
		return 0, errors.WithStack(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, errors.WithStack(err)
	}
	return pid, nil
}

func writePid(pidfile string, pid int) errors.E {
	// We write to a temporary file and rename it, so that readers never see a partially written file.
	err := os.WriteFile(pidfile+".tmp", []byte(strconv.Itoa(pid)), fileMode) //nolint:gosec
	if err != nil {
		return errors.WithStack(err)
	}
	return errors.WithStack(os.Rename(pidfile+".tmp", pidfile)) //nolint:gosec
}

// processState returns the state of the process with PID pid, or an empty string if it does not exist.
func processState(pid int) (string, errors.E) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", errors.WithStack(err)
	}
	// The state follows the command name, which is in parentheses and can contain spaces.
	fields := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
	if len(fields) == 0 {
		return "", nil
	}
	return fields[0], nil
}

func waitGone(pidfiles []string) errors.E {
	if len(pidfiles) == 0 {
		return errors.WithStack(errMissingArguments)
	}
	for _, pidfile := range pidfiles {
		pid, errE := readPid(pidfile)
		if errE != nil {
			return errE
		}
		errE = waitFor(func() (bool, errors.E) {
			state, errE2 := processState(pid)
			return state == "", errE2
		})
		if errE != nil {
			errors.Details(errE)["pid"] = pid
			return errE
		}
	}
	return nil
}

func checkState(args []string, check func(state string) bool, base error) errors.E {
	if len(args) != 1 {
		return errors.WithStack(errMissingArguments)
	}
	pid, errE := readPid(args[0])
	if errE != nil {
		return errE
	}
	state, errE := processState(pid)
	if errE != nil {
		return errE
	}
	if state == "" || !check(state) {
		return errors.WithDetails(base, "pid", pid, "state", state)
	}
	return nil
}

// orphan starts this program with arguments as a child process, waits for the child to be ready,
// writes the child's PID to pidfile, and returns. Once this process exits, the child is reparented.
func orphan(args []string) errors.E {
	if len(args) < 2 { //nolint:mnd
		return errors.WithStack(errMissingArguments)
	}
	pidfile := args[0]
	executable, err := os.Executable()
	if err != nil {
		return errors.WithStack(err)
	}
	ready := pidfile + ".ready"
	cmd := exec.Command(executable, args[1:]...) //nolint:gosec,noctx
	cmd.Env = append(os.Environ(), readyEnv+"="+ready)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err = cmd.Start()
	if err != nil {
		return errors.WithStack(err)
	}
	// The child signals it is ready by creating the ready file, so that it is never reparented
	// (and seen by dinit) before it has finished its setup.
	errE := waitFiles([]string{ready})
	if errE != nil {
		return errE
	}
	return writePid(pidfile, cmd.Process.Pid)
}

// signalReady creates the file orphan waits for, if this process has been started by orphan.
func signalReady() errors.E {
	ready := os.Getenv(readyEnv)
	if ready == "" {
		return nil
	}
	return touch([]string{ready})
}

// zombie starts this program as a child process which exits immediately, waits for the child
// to become a zombie, writes its PID to pidfile, and returns. Once this process exits,
// the zombie is reparented.
func zombie(args []string) errors.E {
	if len(args) != 1 {
		return errors.WithStack(errMissingArguments)
	}
	executable, err := os.Executable()
	if err != nil {
		return errors.WithStack(err)
	}
	cmd := exec.Command(executable, "exit") //nolint:gosec,noctx
	err = cmd.Start()
	if err != nil {
		return errors.WithStack(err)
	}
	pid := cmd.Process.Pid
	// We do not wait for the child, so it stays a zombie until reparented and reaped by dinit.
	errE := waitFor(func() (bool, errors.E) {
		state, errE := processState(pid)
		return state == "Z", errE
	})
	if errE != nil {
		errors.Details(errE)["pid"] = pid
		return errE
	}
	return writePid(args[0], pid)
}

func sleepForever() {
	for {
		time.Sleep(time.Hour)
	}
}

// serve runs until it is terminated. With ignore-term it ignores SIGTERM.
func serve(args []string) errors.E {
	if len(args) > 0 && args[0] == "ignore-term" {
		signal.Ignore(unix.SIGTERM)
	}
	errE := signalReady()
	if errE != nil {
		return errE
	}
	sleepForever()
	return nil
}

func statFd(fd int) (unix.Stat_t, errors.E) {
	var stat unix.Stat_t
	err := unix.Fstat(fd, &stat)
	return stat, errors.WithStack(err)
}

// adoptee waits until its stdout and stderr have been redirected (which dinit does when it adopts
// the process), then writes to both and creates file. Then it runs until it is terminated or, if release
// is provided, until the release file exists, when it exits.
func adoptee(args []string) errors.E {
	if len(args) != 1 && len(args) != 2 {
		return errors.WithStack(errMissingArguments)
	}
	stdout, errE := statFd(1)
	if errE != nil {
		return errE
	}
	stderr, errE := statFd(2) //nolint:mnd
	if errE != nil {
		return errE
	}
	errE = signalReady()
	if errE != nil {
		return errE
	}
	errE = waitFor(func() (bool, errors.E) {
		newStdout, errE2 := statFd(1)
		if errE2 != nil {
			return false, errE2
		}
		newStderr, errE2 := statFd(2) //nolint:mnd
		if errE2 != nil {
			return false, errE2
		}
		return newStdout.Ino != stdout.Ino && newStderr.Ino != stderr.Ino, nil
	})
	if errE != nil {
		return errE
	}
	_, err := os.Stdout.WriteString("adopted stdout\n" + `{"adopted":true}` + "\n")
	if err != nil {
		return errors.WithStack(err)
	}
	_, err = os.Stderr.WriteString("adopted stderr\n")
	if err != nil {
		return errors.WithStack(err)
	}
	errE = touch(args[:1])
	if errE != nil {
		return errE
	}
	if len(args) == 2 { //nolint:mnd
		return waitFiles(args[1:])
	}
	sleepForever()
	return nil
}
