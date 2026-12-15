package inspect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	clockTicks   = 100
	maxProcesses = 30
	maxTreeNodes = 2000
	pageKB       = 4
)

type processStat struct {
	pid, ppid int
	comm      string
	ticks     uint64
	start     uint64
	rssKB     int64
	threads   int
	uid       int
}

func readStat(root string, pid int) (processStat, bool) {
	dir := filepath.Join(root, "proc", strconv.Itoa(pid))
	raw, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return processStat{}, false
	}
	text := string(raw)
	open, closing := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 0 || closing < open {
		return processStat{}, false
	}
	fields := strings.Fields(text[closing+1:])
	if len(fields) < 22 {
		return processStat{}, false
	}
	number := func(index int) uint64 {
		value, _ := strconv.ParseUint(fields[index], 10, 64)
		return value
	}
	signed := func(index int) int64 {
		value, _ := strconv.ParseInt(fields[index], 10, 64)
		return value
	}
	stat := processStat{
		pid:     pid,
		comm:    text[open+1 : closing],
		ppid:    int(signed(1)),
		ticks:   number(11) + number(12),
		threads: int(signed(17)),
		start:   number(19),
		rssKB:   signed(21) * pageKB,
		uid:     -1,
	}
	if status, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if value, found := strings.CutPrefix(line, "Uid:"); found {
				if parts := strings.Fields(value); len(parts) > 0 {
					stat.uid, _ = strconv.Atoi(parts[0])
				}
			}
		}
	}
	return stat, true
}

func sample(root string) map[int]processStat {
	entries, err := os.ReadDir(filepath.Join(root, "proc"))
	if err != nil {
		return nil
	}
	found := map[int]processStat{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if stat, ok := readStat(root, pid); ok {
			found[pid] = stat
		}
	}
	return found
}

func users(root string) map[int]string {
	names := map[int]string{}
	raw, err := os.ReadFile(filepath.Join(root, "etc", "passwd"))
	if err != nil {
		return names
	}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(parts[2]); err == nil {
			if _, seen := names[uid]; !seen {
				names[uid] = parts[0]
			}
		}
	}
	return names
}

func bootTime(root string) time.Time {
	raw, err := os.ReadFile(filepath.Join(root, "proc", "stat"))
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if value, found := strings.CutPrefix(line, "btime "); found {
			seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			if err == nil {
				return time.Unix(seconds, 0).UTC()
			}
		}
	}
	return time.Time{}
}

type topParams struct {
	Sort  string `json:"sort"`
	Limit int    `json:"limit"`
}

type topRow struct {
	PID     int     `json:"pid"`
	Comm    string  `json:"comm"`
	User    string  `json:"user"`
	CPU     float64 `json:"cpu_percent"`
	RSSMB   float64 `json:"rss_mb"`
	Threads int     `json:"threads"`
	Started string  `json:"started,omitempty"`
}

func topProcesses(ctx context.Context, host Host, raw json.RawMessage) (any, error) {
	params := topParams{Sort: "cpu", Limit: 10}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if params.Sort != "cpu" && params.Sort != "memory" {
		return nil, errors.New("sort is cpu or memory")
	}
	if params.Limit < 1 || params.Limit > maxProcesses {
		return nil, errors.New("limit is between 1 and " + strconv.Itoa(maxProcesses))
	}
	first := sample(host.Root)
	host.Sleep(ctx, 1)
	second := sample(host.Root)
	names := users(host.Root)
	boot := bootTime(host.Root)
	rows := make([]topRow, 0, len(second))
	for pid, now := range second {
		row := topRow{PID: pid, Comm: now.comm, User: names[now.uid], RSSMB: float64(now.rssKB) / 1024, Threads: now.threads}
		if row.User == "" && now.uid >= 0 {
			row.User = strconv.Itoa(now.uid)
		}
		if before, ok := first[pid]; ok && now.ticks >= before.ticks {
			row.CPU = float64(now.ticks-before.ticks) / clockTicks * 100
		}
		if !boot.IsZero() {
			row.Started = boot.Add(time.Duration(now.start) * time.Second / clockTicks).Format(time.RFC3339)
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if params.Sort == "memory" && rows[i].RSSMB != rows[j].RSSMB {
			return rows[i].RSSMB > rows[j].RSSMB
		}
		if params.Sort == "cpu" && rows[i].CPU != rows[j].CPU {
			return rows[i].CPU > rows[j].CPU
		}
		return rows[i].PID < rows[j].PID
	})
	if len(rows) > params.Limit {
		rows = rows[:params.Limit]
	}
	return map[string]any{"sort": params.Sort, "processes": rows}, nil
}

type treeNode struct {
	PID        int    `json:"pid"`
	PPID       int    `json:"ppid"`
	Comm       string `json:"comm"`
	RSSKB      int64  `json:"rss_kb"`
	TotalRSSKB int64  `json:"total_rss_kb"`
}

func processTree(_ context.Context, host Host, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	found := sample(host.Root)
	total := map[int]int64{}
	for pid, stat := range found {
		for at, hops := pid, 0; hops < len(found); hops++ {
			total[at] += stat.rssKB
			parent, known := found[at]
			if !known || parent.ppid == at || parent.ppid == 0 {
				break
			}
			at = parent.ppid
		}
	}
	nodes := make([]treeNode, 0, len(found))
	for pid, stat := range found {
		nodes = append(nodes, treeNode{PID: pid, PPID: stat.ppid, Comm: stat.comm, RSSKB: stat.rssKB, TotalRSSKB: total[pid]})
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].TotalRSSKB != nodes[j].TotalRSSKB {
			return nodes[i].TotalRSSKB > nodes[j].TotalRSSKB
		}
		return nodes[i].PID < nodes[j].PID
	})
	truncated := len(nodes) > maxTreeNodes
	if truncated {
		nodes = nodes[:maxTreeNodes]
	}
	return map[string]any{"nodes": nodes, "truncated": truncated}, nil
}
