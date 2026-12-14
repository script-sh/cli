package inventory

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataAFileOwnedByALocalUserCannotForgeAnotherPackage(t *testing.T) {
	text := "Metadata-Version: 2.1\nName: requests\nVersion: 2.25.0\n" +
		"Summary: " + strings.Repeat("x", 10_000) + "\n\nName: evil\nVersion: 9.9.9\n"

	name, version := ParseMetadata(text)

	if name != "requests" || version != "2.25.0" {
		t.Fatalf("got %q %q: the body after the blank line must not be read", name, version)
	}
	if name, _ := ParseMetadata("Metadata-Version: 2.1\n\nName: evil\nVersion: 9.9.9\n"); name != "" {
		t.Fatalf("a Name in the body was taken as a header: %q", name)
	}
	longVersion := "Name: a\nVersion: " + strings.Repeat("9", 5000) + "\n"
	if _, cut := ParseMetadata(longVersion); len(cut) > maxFieldLen {
		t.Fatalf("a 5000 character version survived: %d", len(cut))
	}
}

func TestMetadataWithAnUnsafeNameIsDropped(t *testing.T) {
	if name, _ := ParseMetadata("Name: ../../etc\nVersion: 1\n"); name != "" {
		t.Fatalf("an unsafe name was kept: %q", name)
	}
}

func TestReadRegularNeverBlocksOnAFifoAndNeverFollowsALink(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "METADATA")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadRegular(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a fifo was read")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reading a fifo blocked")
	}

	target := filepath.Join(dir, "real")
	write(t, target, "secret")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(link); err == nil {
		t.Fatal("a symlink was followed")
	}
}

func TestReadRegularStopsAt64KiBOfAHugeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "huge")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	file.Close()

	data, err := ReadRegular(path)

	if err != nil || len(data) != maxFileBytes {
		t.Fatalf("read %d bytes, err %v", len(data), err)
	}
}

func venv(t *testing.T, root, name string, packages map[string]string) {
	t.Helper()
	write(t, filepath.Join(root, name, "pyvenv.cfg"), "home = /usr/bin\n")
	site := filepath.Join(root, name, "lib", "python3.12", "site-packages")
	for pkg, version := range packages {
		info := filepath.Join(site, pkg+"-"+version+".dist-info")
		write(t, filepath.Join(info, "METADATA"), "Name: "+pkg+"\nVersion: "+version+"\n")
		write(t, filepath.Join(info, "INSTALLER"), "pip\n")
	}
}

func TestTwoVirtualenvsWithTheSameVersionAreTwoItems(t *testing.T) {
	root := t.TempDir()
	venv(t, root, "a/.venv", map[string]string{"requests": "2.25.0"})
	venv(t, root, "b/.venv", map[string]string{"requests": "2.25.0"})
	source := Source{Root: t.TempDir(), ScanRoots: []string{root}, Now: time.Now}

	found := source.python(context.Background())

	if len(found.Items) != 2 || found.Items[0].Location == found.Items[1].Location {
		t.Fatalf("want two items in two locations, got %+v", found.Items)
	}
	if found.Items[0].Installer != "pip" {
		t.Fatalf("installer lost: %+v", found.Items[0])
	}
}

func TestTheWalkDoesNotLeaveItsRootThroughASymlink(t *testing.T) {
	outside := t.TempDir()
	venv(t, outside, "elsewhere", map[string]string{"outside-pkg": "1.0"})
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Fatal(err)
	}
	source := Source{Root: t.TempDir(), ScanRoots: []string{root}, Now: time.Now}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	found := source.python(ctx)

	if len(found.Items) != 0 || ctx.Err() != nil {
		t.Fatalf("items %+v, ctx %v", found.Items, ctx.Err())
	}
}

func TestNodeReadsTopLevelModulesOnlyAndScopedPackages(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "app", "node_modules")
	write(t, filepath.Join(modules, "left-pad", "package.json"), `{"name":"left-pad","version":"1.3.0"}`)
	write(t, filepath.Join(modules, "@scope", "tool", "package.json"), `{"name":"@scope/tool","version":"2.0.0"}`)
	write(t, filepath.Join(modules, "left-pad", "node_modules", "nested", "package.json"), `{"name":"nested","version":"1"}`)
	source := Source{Root: t.TempDir(), ScanRoots: []string{root}, Now: time.Now}

	found := source.node(context.Background())

	names := []string{}
	for _, item := range found.Items {
		names = append(names, item.Name)
	}
	if strings.Join(names, ",") != "@scope/tool,left-pad" {
		t.Fatalf("got %v", names)
	}
}

func TestADockerContainerNeverCarriesItsEnvironmentOrMountSources(t *testing.T) {
	body := `[{"Id":"abc","Names":["/redis"],"Image":"redis:6.2","ImageID":"sha256:1","State":"running","Created":1700000000,
	"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"cache","secret.token":"hunter2"},
	"Ports":[{"IP":"0.0.0.0","PrivatePort":6379,"PublicPort":6379,"Type":"tcp"}],
	"Env":["DB_PASSWORD=hunter2"],"Mounts":[{"Source":"/home/alice/.ssh"}],"Command":"redis-server --requirepass hunter2"}]`

	found, err := ParseContainers([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(found)

	if strings.Contains(string(encoded), "hunter2") || strings.Contains(string(encoded), ".ssh") {
		t.Fatalf("a secret reached the document: %s", encoded)
	}
	if found[0].Compose["project"] != "shop" || found[0].Ports[0] != "0.0.0.0:6379->6379/tcp" {
		t.Fatalf("unexpected container: %+v", found[0])
	}
}

func TestTheDockerClientCannotWrite(t *testing.T) {
	client := dockerClient("/nonexistent.sock")
	request, _ := http.NewRequest(http.MethodPost, "http://docker/containers/x/kill", nil)

	if _, err := client.Do(request); err == nil || !strings.Contains(err.Error(), "only reads") {
		t.Fatalf("a POST was allowed: %v", err)
	}
}

func TestAptListHeaderAndWarningsAreIgnoredAndSecuritySuitesAreFlagged(t *testing.T) {
	output := "WARNING: apt does not have a stable CLI interface.\nListing...\n" +
		"openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\n" +
		"curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.1]\n"

	found := ParseAptUpgradable(output)

	if len(found) != 2 || !found[0].Security || found[1].Security || found[0].Current != "3.0.13-0ubuntu3.1" {
		t.Fatalf("got %+v", found)
	}
}

func TestDpkgQuerySeparatesResidualConfigsFromInstalledPackages(t *testing.T) {
	output := "nginx\t1.24\tnginx\t1.24\toptional\t\t1200\thttpd\tinstalled\n" +
		"oldpkg\t1.0\toldpkg\t1.0\toptional\t\t10\tmisc\tconfig-files\n" +
		"libc6\t2.39\tglibc\t2.39\trequired\tyes\t13000\tlibs\tinstalled\n"

	packages, residual, _ := ParseDpkgQuery(output)

	if len(packages) != 2 || packages["libc6"].Source != "glibc" || !packages["libc6"].Essential {
		t.Fatalf("packages %+v", packages)
	}
	if len(residual) != 1 || residual[0] != "oldpkg" {
		t.Fatalf("residual %v", residual)
	}
}

func TestApkNamesWithDashesAndDigitsSplitAtTheVersion(t *testing.T) {
	output := "py3-pip-23.1.2-r0 x86_64 {py3-pip} (MIT) [installed]\nfoo-2fa-1.0-r3 x86_64 {foo-2fa} (MIT) [installed]\n"

	packages := ParseApkList(output)

	if packages["py3-pip"].Version != "23.1.2-r0" || packages["foo-2fa"].Version != "1.0-r3" {
		t.Fatalf("got %+v", packages)
	}
	if outdated := ParseApkOutdated("busybox-1.36.1-r5 < 1.36.1-r6\n"); len(outdated) != 1 || outdated[0].Candidate != "1.36.1-r6" {
		t.Fatalf("outdated %+v", outdated)
	}
}

func TestTheBudgetStopsAt5000ItemsPerRootAndSaysSo(t *testing.T) {
	budget := &Budget{}
	budget.startRoot()
	taken := 0
	for budget.Take() {
		taken++
	}

	if taken != maxItemsPerRoot || !budget.Truncated {
		t.Fatalf("taken %d, truncated %v", taken, budget.Truncated)
	}
	budget.startRoot()
	if !budget.Take() {
		t.Fatal("a new root starts with its own allowance")
	}
}

func TestAMissingDockerSocketIsNotAnError(t *testing.T) {
	source := Source{
		Root:         t.TempDir(),
		DockerSocket: filepath.Join(t.TempDir(), "none.sock"),
		Now:          time.Now,
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return nil, os.ErrNotExist
		},
	}

	document := source.Scan(context.Background())

	if _, listed := document.Errors["docker"]; listed {
		t.Fatalf("a machine without docker reported an error: %v", document.Errors)
	}
	if _, ok := document.Sections["containers"]; ok {
		t.Fatal("containers appeared without docker")
	}
}

func TestRebootRequiredReadsTheMarkerAndItsPackages(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "var/run/reboot-required"), "*** System restart required ***\n")
	write(t, filepath.Join(root, "var/run/reboot-required.pkgs"), "linux-image-6.8.0-45-generic\n")

	found := Source{Root: root}.reboot()

	if !found.Required || len(found.Packages) != 1 {
		t.Fatalf("got %+v", found)
	}
	if (Source{Root: t.TempDir()}).reboot().Required {
		t.Fatal("no marker means no reboot")
	}
}

func TestAPackageSomethingElseDependsOnIsNeverACandidateForRemoval(t *testing.T) {
	query := "curl\tlibcurl4 (>= 7), libc6 | musl\t\tinstalled\n" +
		"git\tcurl, libc6\t\tinstalled\n" +
		"ghost\tcurl\t\tconfig-files\n"

	dependents := ParseDpkgDepends(query)

	if got := strings.Join(dependents["curl"], ","); got != "git" {
		t.Fatalf("dependents of curl: %q, a config-files leftover must not count", got)
	}
	if len(dependents["musl"]) != 1 || dependents["musl"][0] != "curl" {
		t.Fatalf("an alternative in a dependency was dropped: %v", dependents["musl"])
	}
}

func TestApkDependenciesResolveThroughProvidesAndSkipConflicts(t *testing.T) {
	database := "P:busybox\nD:so:libc.musl-x86_64.so.1\nF:bin\nR:busybox\n\n" +
		"P:musl\np:so:libc.musl-x86_64.so.1=1\nF:lib\nR:libc.musl\n\n" +
		"P:tool\nD:musl !conflicting busybox>=1\n\n"

	parsed := ParseApkDatabase(database)

	if got := strings.Join(parsed.Dependents["musl"], ","); got != "busybox,tool" {
		t.Fatalf("musl dependents: %q", got)
	}
	if len(parsed.Dependents["conflicting"]) != 0 {
		t.Fatalf("a conflict was read as a dependency: %v", parsed.Dependents["conflicting"])
	}
	if parsed.Files["busybox"][0] != "/bin/busybox" {
		t.Fatalf("files: %v", parsed.Files["busybox"])
	}
}

func TestNoatimeOnTheRootMountMeansNoLastUsedAndAMoreSpecificMountWins(t *testing.T) {
	if ATimeTracked("/dev/sda1 / ext4 rw,noatime 0 0\n") {
		t.Fatal("noatime on / must disable last-used")
	}
	mounts := "/dev/sda1 / ext4 rw,noatime 0 0\n/dev/sdb1 /usr ext4 rw,relatime 0 0\n"
	if !ATimeTracked(mounts) {
		t.Fatal("/usr is mounted with relatime and holds /usr/bin")
	}
	if !ATimeTracked("/dev/sda1 / ext4 rw,relatime 0 0\n") {
		t.Fatal("relatime tracks access times")
	}
}

func TestLastUsedReportsTheNewestAccessAndRunningBinaries(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "var/lib/dpkg/info/telnet.list"), "/usr/bin/telnet\n/usr/share/doc/telnet\n")
	write(t, filepath.Join(root, "usr/bin/telnet"), "x")
	write(t, filepath.Join(root, "proc/mounts"), "/dev/sda1 / ext4 rw,relatime 0 0\n")
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, "usr/bin/telnet"), stamp, stamp); err != nil {
		t.Fatal(err)
	}
	source := Source{
		Root: root,
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("telnet\t\t\tinstalled\n"), nil
		},
	}
	packages := PackageSection{
		Manual:   []string{"telnet"},
		Packages: map[string]PackageDetail{"telnet": {}},
	}

	found, err := source.lastUsed(context.Background(), packages, false)

	if err != nil {
		t.Fatal(err)
	}
	item := found.Items["telnet"]
	if item.Files != 1 || item.ATime == nil || !item.ATime.Equal(stamp) {
		t.Fatalf("item: %+v", item)
	}
}

func TestEmptyListsSerialiseAsArraysNotNull(t *testing.T) {
	_, residual, _ := ParseDpkgQuery("")
	section := PackageSection{
		Upgradable:      ParseAptUpgradable(""),
		Autoremovable:   ParseAptAutoremove(""),
		ResidualConfigs: residual,
		Manual:          ParseLines(""),
	}

	encoded, err := json.Marshal(section)

	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"upgradable", "autoremovable", "residual_configs", "manual"} {
		if string(fields[name]) != "[]" {
			t.Fatalf("%s: %s", name, fields[name])
		}
	}
}
