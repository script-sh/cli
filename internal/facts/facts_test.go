package facts

import (
	"fmt"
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

	want := []Service{{"nginx", true, true}, {"ssh", false, false}}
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
