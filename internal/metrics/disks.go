package metrics

import (
	"golang.org/x/sys/unix"

	"github.com/script-sh/cli/internal/facts"
)

func (s Source) Disks() []DiskUse {
	var found []DiskUse
	for _, mount := range facts.Mounts(s.read("proc", "mounts")) {
		var stat unix.Statfs_t
		if unix.Statfs(mount, &stat) != nil {
			continue
		}
		use := DiskUse{Mount: mount}
		if used := stat.Blocks - stat.Bfree; stat.Blocks > 0 {
			use.UsedPercent = percent(used, used+stat.Bavail)
		}
		if stat.Files > 0 {
			use.InodesUsedPercent = percent(stat.Files-stat.Ffree, stat.Files)
		}
		found = append(found, use)
	}
	return found
}
