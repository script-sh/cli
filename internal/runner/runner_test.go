package runner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const playbook = `set -euo pipefail
for i in 1 2 3; do
  printf 'script.sh: [%s/3] step %s\n' "$i" "$i" >&2
  if [ -n "${SCRIPTSH_CHECK:-}" ] && [ "$FAKE_HOST" = drift ] && [ "$i" = 2 ]; then
    printf 'script.sh: [2/3] would change\n' >&2
  fi
  if [ "$FAKE_HOST" = fail ] && [ "$i" = 2 ]; then
    printf 'script.sh: stopped at step 2 of 3 (exit 7)\n' >&2
    exit 7
  fi
done
echo "secret=${SECRET:-}"
sleep "${NAP:-0}"
if [ -n "${SCRIPTSH_CHECK:-}" ] && [ "$FAKE_HOST" = drift ]; then exit 3; fi
printf 'script.sh: done, 3 steps\n' >&2
`

func run(t *testing.T, hosts []string, options Options) ([]Result, string) {
	t.Helper()
	fakeDir := t.TempDir()
	t.Setenv("FAKE_SSH_DIR", fakeDir)
	ssh, _ := filepath.Abs("testdata/ssh")
	options.SSH = ssh
	options.LogDir = t.TempDir()
	options.Terminal = io.Discard
	if options.Parallel == 0 {
		options.Parallel = 4
	}
	var parsed []Host
	for _, text := range hosts {
		host, err := parseHost(text)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, host)
	}
	control := Control{Stop: context.Background(), Kill: context.Background()}
	return Run(control, []byte(playbook), parsed, options), fakeDir
}

func TestEachHostSaysWhereItStopped(t *testing.T) {
	results, _ := run(t, []string{"ok", "fail", "down"}, Options{})

	got := map[string]Result{}
	for _, result := range results {
		got[result.Host.Destination] = result
	}
	if got["ok"].Outcome != OK || got["ok"].Total != 3 {
		t.Errorf("ok: %+v", got["ok"])
	}
	if f := got["fail"]; f.Outcome != Failed || f.Step != 2 || f.Total != 3 || f.Exit != 7 {
		t.Errorf("fail: %+v", f)
	}
	if d := got["down"]; d.Outcome != Unreachable || !strings.Contains(d.Problem, "Connection refused") {
		t.Errorf("down: %+v", d)
	}
	if code := ExitCode(results); code != 1 {
		t.Errorf("exit code %d", code)
	}
}

func TestACheckNamesTheDriftedStepsAndExitsThree(t *testing.T) {
	results, _ := run(t, []string{"ok", "drift"}, Options{Check: true, Variables: []Variable{{"SCRIPTSH_CHECK", "1"}}})

	if results[0].Outcome != Clean {
		t.Errorf("ok: %+v", results[0])
	}
	if results[1].Outcome != Drift || !slices.Equal(results[1].Drifted, []int{2}) {
		t.Errorf("drift: %+v", results[1])
	}
	if code := ExitCode(results); code != 3 {
		t.Errorf("exit code %d", code)
	}
}

func TestVariablesReachTheScriptButNeverTheCommandLine(t *testing.T) {
	secret := `it's $(not) "run"`
	results, fakeDir := run(t, []string{"ok"}, Options{Variables: []Variable{{"SECRET", secret}}})

	log, _ := os.ReadFile(results[0].Log)
	argv, _ := os.ReadFile(filepath.Join(fakeDir, "ok.argv"))
	if !strings.Contains(string(log), "secret="+secret+"\n") {
		t.Errorf("log:\n%s", log)
	}
	if strings.Contains(string(argv), "not") || strings.Contains(string(argv), "SECRET") {
		t.Errorf("argv:\n%s", argv)
	}
}

func TestParallelIsABound(t *testing.T) {
	hosts := []string{"a", "b", "c", "d"}
	_, fakeDir := run(t, hosts, Options{Parallel: 2, Variables: []Variable{{"NAP", "0.3"}}})

	type event struct {
		at    int64
		delta int
	}
	var events []event
	for _, host := range hosts {
		for name, delta := range map[string]int{".start": 1, ".end": -1} {
			data, err := os.ReadFile(filepath.Join(fakeDir, host+name))
			if err != nil {
				t.Fatal(err)
			}
			at, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
			events = append(events, event{at, delta})
		}
	}
	slices.SortFunc(events, func(a, b event) int {
		if a.at != b.at {
			return int(a.at - b.at)
		}
		return a.delta - b.delta
	})
	running, most := 0, 0
	for _, e := range events {
		running += e.delta
		most = max(most, running)
	}
	if most != 2 {
		t.Fatalf("at most %d ran at once, want 2", most)
	}
}

func TestHostsFromFlagsAndAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts.txt")
	os.WriteFile(file, []byte("# web\nweb1\n\nroot@web2:2222  # db\nweb1\n"), 0o600)

	hosts, err := ParseHosts([]string{"web3,web1"}, file)

	if err != nil {
		t.Fatal(err)
	}
	want := []Host{{"web3", ""}, {"web1", ""}, {"root@web2", "2222"}}
	if !slices.Equal(hosts, want) {
		t.Fatalf("%v", hosts)
	}
	if _, err := ParseHosts([]string{"-oProxyCommand=evil"}, ""); err == nil {
		t.Fatal("an option passed as a host")
	}
}
