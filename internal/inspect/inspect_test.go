package inspect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root string, parts ...string) {
	t.Helper()
	path := filepath.Join(append([]string{root}, parts[:len(parts)-1]...)...)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(parts[len(parts)-1]), 0o644); err != nil {
		t.Fatal(err)
	}
}

func process(t *testing.T, root string, pid int, comm string, ppid int, ticks, rssPages int) {
	t.Helper()
	stat := fmt.Sprintf("%d (%s) S %d 1 1 0 -1 0 0 0 0 0 %d 0 0 0 20 0 3 0 500 1000 %d 0", pid, comm, ppid, ticks, rssPages)
	write(t, root, "proc", fmt.Sprint(pid), "stat", stat)
	write(t, root, "proc", fmt.Sprint(pid), "status", "Name:\t"+comm+"\nUid:\t1000\t1000\t1000\t1000\n")
}

func host(root string) Host {
	return Host{
		Root:  root,
		Sleep: func(context.Context, int) {},
		Command: func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("not expected")
		},
	}
}

func run(t *testing.T, h Host, name, params string) (map[string]any, error) {
	t.Helper()
	out, err := Run(context.Background(), h, name, json.RawMessage(params))
	if err != nil {
		return nil, err
	}
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded, nil
}

func TestAProcessNamedLikeAnAttackReadsAsItsOwnNameAndCpuIsTheDifferenceOfTwoSamples(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc", "passwd", "app:x:1000:1000::/home/app:/bin/sh\n")
	process(t, root, 10, "my (app) x", 1, 100, 250)
	process(t, root, 11, "idle", 1, 5, 10)
	h := host(root)
	h.Sleep = func(context.Context, int) { process(t, root, 10, "my (app) x", 1, 150, 250) }

	result, err := run(t, h, "top_processes", `{"sort":"cpu","limit":1}`)

	if err != nil {
		t.Fatal(err)
	}
	rows := result["processes"].([]any)
	top := rows[0].(map[string]any)
	if len(rows) != 1 || top["comm"] != "my (app) x" || top["user"] != "app" {
		t.Fatalf("%v", rows)
	}
	if top["cpu_percent"].(float64) != 50 || top["rss_mb"].(float64) != 250.0*4/1024 {
		t.Fatalf("%v", top)
	}
}

func TestParametersTheAgentDidNotExpectAreRefusedNotIgnored(t *testing.T) {
	h := host(t.TempDir())
	for name, params := range map[string]string{
		"an unknown field":  `{"sort":"cpu","limit":5,"shell":"id"}`,
		"a limit too high":  `{"limit":31}`,
		"another sort":      `{"sort":"name"}`,
		"trailing data":     `{"limit":5} {"limit":6}`,
		"a tree with param": `{"x":1}`,
	} {
		inspection := "top_processes"
		if name == "a tree with param" {
			inspection = "process_tree"
		}
		if _, err := run(t, h, inspection, params); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := run(t, h, "reverse_shell", `{}`); !errors.Is(err, ErrUnknown) {
		t.Fatalf("%v", err)
	}
}

func TestATreeCountsEveryDescendantInItsAncestorAndSurvivesALoop(t *testing.T) {
	root := t.TempDir()
	process(t, root, 1, "init", 0, 0, 100)
	process(t, root, 20, "nginx", 1, 0, 300)
	process(t, root, 21, "worker", 20, 0, 50)
	process(t, root, 22, "loop-a", 23, 0, 1)
	process(t, root, 23, "loop-b", 22, 0, 1)

	result, err := run(t, host(root), "process_tree", `{}`)

	if err != nil {
		t.Fatal(err)
	}
	totals := map[int]float64{}
	for _, node := range result["nodes"].([]any) {
		entry := node.(map[string]any)
		totals[int(entry["pid"].(float64))] = entry["total_rss_kb"].(float64)
	}
	if totals[20] != (300+50)*4 || totals[1] != (100+300+50)*4 || totals[21] != 50*4 {
		t.Fatalf("%v", totals)
	}
}

func TestAUnitNameCannotBecomeAnOptionOrAShellAndNeverReachesJournalctlThen(t *testing.T) {
	called := false
	h := host(t.TempDir())
	h.Command = func(context.Context, string, ...string) ([]byte, error) {
		called = true
		return nil, nil
	}
	for _, unit := range []string{"--vacuum-size=1", "-f", "nginx;id", "a b", "$(id)", "", "../x"} {
		body, _ := json.Marshal(map[string]any{"unit": unit})
		if _, err := run(t, h, "service_log", string(body)); err == nil {
			t.Errorf("accepted %q", unit)
		}
	}
	if called {
		t.Fatal("journalctl was started for a refused unit")
	}
}

func TestEveryJournalLineIsRedactedAndCutBeforeItLeavesTheMachine(t *testing.T) {
	h := host(t.TempDir())
	journal := strings.Join([]string{
		`{"__REALTIME_TIMESTAMP":"1795000000000000","PRIORITY":"3","MESSAGE":"login failed password=hunter2 for bob"}`,
		`{"__REALTIME_TIMESTAMP":"1795000001000000","PRIORITY":"4","MESSAGE":"connect postgres://app:s3cret@db:5432/x"}`,
		`{"__REALTIME_TIMESTAMP":"1795000002000000","PRIORITY":"6","MESSAGE":"Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"}`,
		`{"__REALTIME_TIMESTAMP":"1795000003000000","PRIORITY":"6","MESSAGE":"` + strings.Repeat("é", 800) + `"}`,
		`not json`,
	}, "\n")
	var arguments []string
	h.Command = func(_ context.Context, name string, args ...string) ([]byte, error) {
		arguments = append([]string{name}, args...)
		return []byte(journal), nil
	}

	result, err := run(t, h, "service_log", `{"unit":"nginx.service","lines":50,"priority":"err"}`)

	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(arguments, " ") != "journalctl -u nginx.service -n 50 -p 3 -o json --no-pager" {
		t.Fatalf("%v", arguments)
	}
	encoded, _ := json.Marshal(result)
	for _, leaked := range []string{"hunter2", "s3cret", "abcdefghijklmnop"} {
		if strings.Contains(string(encoded), leaked) {
			t.Fatalf("%s leaked: %s", leaked, encoded)
		}
	}
	lines := result["lines"].([]any)
	if len(lines) != 4 || len(lines[3].(map[string]any)["message"].(string)) > maxMessage {
		t.Fatalf("%d lines", len(lines))
	}
}

func disks(t *testing.T, root string) {
	t.Helper()
	write(t, root, "proc", "self", "mounts", "rootfs / ext4 rw 0 0\nproc /proc proc rw 0 0\nsysfs /sys sysfs rw 0 0\n")
}

func TestADiskWalkRefusesPseudoFilesystemsAndPathsThatCouldEscape(t *testing.T) {
	root := t.TempDir()
	disks(t, root)
	h := host(root)
	for _, path := range []string{"/proc", "/proc/1", "/sys/kernel", "var/log", "/var/../etc", "/var/log/", "/var//log", ""} {
		body, _ := json.Marshal(map[string]any{"path": path})
		if _, err := run(t, h, "disk_usage", string(body)); err == nil {
			t.Errorf("accepted %q", path)
		}
	}
}

func TestADiskWalkSumsEachDirectoryIntoItsAncestorsDownToTheAskedDepth(t *testing.T) {
	root := t.TempDir()
	disks(t, root)
	data := t.TempDir()
	write(t, data, "a", "b", "c", strings.Repeat("x", 50000))
	write(t, data, "a", "small", "y")
	write(t, data, "z", strings.Repeat("x", 20000))
	h := host(root)
	h.Root = root
	mountsFile := fmt.Sprintf("rootfs / ext4 rw 0 0\nproc /proc proc rw 0 0\n")
	write(t, root, "proc", "self", "mounts", mountsFile)

	result, err := run(t, h, "disk_usage", fmt.Sprintf(`{"path":%q,"depth":1}`, data))

	if err != nil {
		t.Fatal(err)
	}
	sizes := map[string]float64{}
	for _, item := range result["entries"].([]any) {
		entry := item.(map[string]any)
		sizes[entry["path"].(string)] = entry["bytes"].(float64)
	}
	if _, deep := sizes[filepath.Join(data, "a", "b")]; deep {
		t.Fatalf("a directory below the depth was listed: %v", sizes)
	}
	if sizes[filepath.Join(data, "a")] < 50000 || sizes[filepath.Join(data, "a")] <= sizes[filepath.Join(data, "z")] {
		t.Fatalf("%v", sizes)
	}
	if sizes[data] < sizes[filepath.Join(data, "a")]+sizes[filepath.Join(data, "z")] {
		t.Fatalf("the top does not include its children: %v", sizes)
	}
}

func TestConnectionsSplitInboundFromOutboundBySocketsThisMachineListensOn(t *testing.T) {
	root := t.TempDir()
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	write(t, root, "proc", "net", "tcp", header+
		"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1\n"+
		"   1: 0100000A:1F90 6400000A:C350 01 00000000:00000000 00:00000000 00000000 0 0 2\n"+
		"   2: 0100000A:1F90 6400000A:C351 01 00000000:00000000 00:00000000 00000000 0 0 3\n"+
		"   3: 0100000A:D2F0 0A00000A:1538 01 00000000:00000000 00:00000000 00000000 0 0 4\n"+
		"   4: 0100007F:D2F1 0100007F:1538 01 00000000:00000000 00:00000000 00000000 0 0 5\n"+
		"   5: 0100000A:D2F2 0A00000A:1538 06 00000000:00000000 00:00000000 00000000 0 0 6\n")
	write(t, root, "proc", "net", "tcp6", header+
		"   0: 0000000000000000FFFF00000100000A:D2F3 0000000000000000FFFF00000A00000A:1538 01 00000000:00000000 00:00000000 00000000 0 0 7\n"+
		"garbage line\n")

	result, err := run(t, host(root), "connections", `{}`)

	if err != nil {
		t.Fatal(err)
	}
	incoming := result["incoming"].([]any)
	if len(incoming) != 1 {
		t.Fatalf("incoming %v", incoming)
	}
	only := incoming[0].(map[string]any)
	if only["peer"] != "10.0.0.100" || only["port"] != float64(8080) || only["count"] != float64(2) {
		t.Fatalf("two sockets from one peer to one listening port are one entry of two: %v", only)
	}
	outgoing := result["outgoing"].([]any)
	if len(outgoing) != 1 {
		t.Fatalf("outgoing %v", outgoing)
	}
	first := outgoing[0].(map[string]any)
	if first["peer"] != "10.0.0.10" || first["port"] != float64(5432) || first["count"] != float64(2) {
		t.Fatalf("a v4 and a mapped v6 connection to the same peer are one entry of two: %v", first)
	}
	if own := result["addresses"].([]any); len(own) != 1 || own[0] != "10.0.0.1" {
		t.Fatalf("a machine's addresses are the non-loopback local ends of its sockets: %v", own)
	}
	if ports := result["listening"].([]any); len(ports) != 1 || ports[0] != float64(8080) {
		t.Fatalf("listening %v", ports)
	}
}
