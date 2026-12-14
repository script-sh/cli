package facts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOSReleaseQuotesAreStripped(t *testing.T) {
	got := ParseOSRelease("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n")

	if got != (OS{ID: "debian", VersionID: "12", PrettyName: "Debian GNU/Linux 12 (bookworm)"}) {
		t.Fatalf("%+v", got)
	}
}

func TestOnlyInstalledDebianPackagesCount(t *testing.T) {
	got := ParseDpkg([]byte("nginx\t1.22.1-9\tinstalled\nold\t1.0\tconfig-files\nlibc6\t2.36-9\tinstalled\n"))

	if len(got.Items) != 2 || got.Items["nginx"] != "1.22.1-9" || got.Items["old"] != "" {
		t.Fatalf("%+v", got.Items)
	}
}

func TestAnAlpineNameWithDashesKeepsItsDashes(t *testing.T) {
	got := ParseApk([]byte("musl-utils-1.2.5-r10 x86_64 {musl} (MIT) [installed]\nbuild-base-0.5-r3 x86_64 {build-base} (MIT) [installed]\n"))

	if got.Items["musl-utils"] != "1.2.5-r10" || got.Items["build-base"] != "0.5-r3" {
		t.Fatalf("%+v", got.Items)
	}
}

func TestTooManyPackagesAreTruncatedAndSaySo(t *testing.T) {
	var lines strings.Builder
	for i := range maxPackages + 5 {
		fmt.Fprintf(&lines, "p%05d\t1\tinstalled\n", i)
	}

	got := ParseDpkg([]byte(lines.String()))

	if len(got.Items) != maxPackages || !got.Truncated {
		t.Fatalf("%d items, truncated %v", len(got.Items), got.Truncated)
	}
}

func TestSystemdTemplatesAreLeftOutAndActiveIsRead(t *testing.T) {
	files := []byte("nginx.service enabled enabled\ngetty@.service enabled enabled\nssh.service disabled enabled\n")
	active := []byte("nginx.service loaded active running A high performance web server\n")

	got := ParseSystemd(files, active)

	want := []Service{{Name: "nginx", Active: true, Enabled: true}, {Name: "ssh"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%+v", got)
	}
}

func TestTheHashIgnoresWhatChangesEveryMinute(t *testing.T) {
	a := Facts{Schema: 1, Hostname: "web", UptimeSeconds: 10, CollectedAt: time.Unix(1, 0), Disks: []Disk{{"/", 100, 50}}}
	b := a
	b.UptimeSeconds, b.CollectedAt, b.Disks = 20, time.Unix(2, 0), []Disk{{"/", 100, 49}}
	c := a
	c.Hostname = "db"

	if a.Hash() != b.Hash() || a.Hash() == c.Hash() {
		t.Fatal("the hash must change with what the machine is, not with the clock")
	}
}

func TestListeningSocketsAreDecodedPublicOnlyOffLoopbackAndOwnedByName(t *testing.T) {
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n" +
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 2\n" +
		"   2: 0100007F:1F90 0100007F:C000 01 00000000:00000000 00:00000000 00000000   33        0 3\n"
	owners := map[int]string{0: "root", 33: "www-data"}

	got := ParseNetSockets("tcp", tcp, owners)

	if len(got) != 2 || got[0].Port != 22 || !got[0].Public || got[0].Address != "0.0.0.0" || got[0].User != "root" {
		t.Fatalf("ssh on every interface: %+v", got)
	}
	if got[1].Port != 8080 || got[1].Public || got[1].Address != "127.0.0.1" || got[1].User != "www-data" {
		t.Fatalf("loopback is not public, an established peer is not listening: %+v", got)
	}
	v6 := ParseNetSockets("tcp6", "h\n 0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 1\n", nil)
	if len(v6) != 1 || v6[0].Address != "::1" || v6[0].Public {
		t.Fatalf("an ipv6 loopback: %+v", v6)
	}
}

func TestSudoComesFromAGroupOrUidZeroAndPrimaryGroupCounts(t *testing.T) {
	passwd := "root:x:0:0:r:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\nops:x:1002:27::/home/ops:/bin/sh\n"
	group := "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\n"

	users := ParsePasswd(passwd, group)
	sudo := map[string]bool{}
	for _, user := range users {
		sudo[user.Name] = user.Sudo
	}

	if !sudo["root"] || !sudo["alice"] || sudo["bob"] || !sudo["ops"] {
		t.Fatalf("sudo by uid 0, supplementary group or primary group: %v", sudo)
	}
}

func TestAServiceWithoutFailureStaysUnmarkedUntilSchemaTwoAsksForIt(t *testing.T) {
	marked := MarkFailed([]Service{{Name: "nginx"}, {Name: "cron"}}, []byte("● nginx.service loaded failed failed A web server\n"))

	if marked[0].Failed == nil || !*marked[0].Failed || marked[1].Failed == nil || *marked[1].Failed {
		t.Fatalf("failed flags: %+v", marked)
	}
	plain, _ := json.Marshal(Service{Name: "cron"})
	if strings.Contains(string(plain), "failed") {
		t.Fatalf("a schema 1 service must serialise as before: %s", plain)
	}
}

func TestPackagesAreCollectedAgainOnlyWhenThePackageDatabaseChanged(t *testing.T) {
	root := t.TempDir()
	database := filepath.Join(root, "var/lib/dpkg/status")
	if err := os.MkdirAll(filepath.Dir(database), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(database, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	queries := 0
	collector := NewCollector(Source{
		Root: root,
		Now:  time.Now,
		Run: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name != "dpkg-query" {
				return nil, errors.New("absent")
			}
			queries++
			return []byte("nginx\t1.0\tinstalled\n"), nil
		},
	})

	collector.Collect(context.Background(), 1)
	collector.Collect(context.Background(), 1)
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(database, later, later); err != nil {
		t.Fatal(err)
	}
	collector.Collect(context.Background(), 1)

	if queries != 2 {
		t.Fatalf("dpkg-query ran %d times: once at the start and once after the database moved", queries)
	}
}

func TestAMachineWithoutAPackageDatabaseIsNeverServedAStalePackageList(t *testing.T) {
	queries := 0
	collector := NewCollector(Source{
		Root: t.TempDir(),
		Now:  time.Now,
		Run: func(context.Context, string, ...string) ([]byte, error) {
			queries++
			return nil, errors.New("absent")
		},
	})

	collector.Collect(context.Background(), 1)
	collector.Collect(context.Background(), 1)

	if queries < 4 {
		t.Fatalf("with no database to stamp the collector must keep asking, asked %d times", queries)
	}
}
