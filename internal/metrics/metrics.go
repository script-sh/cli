package metrics

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ringSize = 64

type Sample struct {
	At                  time.Time
	CPU                 CPUCounters
	PerCPU              []CPUCounters
	Load                Load
	Memory              Memory
	DiskRead, DiskWrite uint64
	NetRx, NetTx        uint64
	Processes           int
}

type DiskUse struct {
	Mount             string  `json:"mount"`
	UsedPercent       float64 `json:"used_percent"`
	InodesUsedPercent float64 `json:"inodes_used_percent"`
}

type Aggregate struct {
	IntervalSeconds int       `json:"interval_seconds"`
	Samples         int       `json:"samples"`
	CPUPercentAvg   *float64  `json:"cpu_percent_avg"`
	CPUPercentMax   *float64  `json:"cpu_percent_max"`
	CPUPerCore      []float64 `json:"cpu_per_core,omitempty"`
	Load1           float64   `json:"load1"`
	Load5           float64   `json:"load5"`
	Load15          float64   `json:"load15"`
	MemoryUsedMB    int64     `json:"memory_used_mb"`
	MemoryUsedMaxMB int64     `json:"memory_used_max_mb"`
	MemoryCachedMB  int64     `json:"memory_cached_mb"`
	MemoryTotalMB   int64     `json:"memory_total_mb"`
	SwapUsedMB      int64     `json:"swap_used_mb"`
	DiskReadBps     *float64  `json:"disk_read_bps"`
	DiskWriteBps    *float64  `json:"disk_write_bps"`
	NetRxBps        *float64  `json:"net_rx_bps"`
	NetTxBps        *float64  `json:"net_tx_bps"`
	Processes       int       `json:"processes"`
	Threads         int       `json:"threads"`
	Disks           []DiskUse `json:"disks"`
}

type Source struct {
	Root string
	Now  func() time.Time
}

func System() Source {
	return Source{Root: "/", Now: time.Now}
}

func (s Source) path(parts ...string) string {
	return filepath.Join(append([]string{s.Root}, parts...)...)
}

func (s Source) read(parts ...string) string {
	data, err := os.ReadFile(s.path(parts...))
	if err != nil {
		return ""
	}
	return string(data)
}

func (s Source) disks() map[string]bool {
	found := map[string]bool{}
	entries, _ := os.ReadDir(s.path("sys", "block"))
	for _, entry := range entries {
		if WantedDisk(entry.Name()) {
			found[entry.Name()] = true
		}
	}
	return found
}

func (s Source) interfaces() map[string]bool {
	found := map[string]bool{}
	entries, _ := os.ReadDir(s.path("sys", "class", "net"))
	for _, entry := range entries {
		_, err := os.Stat(s.path("sys", "class", "net", entry.Name(), "device"))
		if WantedInterface(entry.Name(), err == nil) {
			found[entry.Name()] = true
		}
	}
	return found
}

func (s Source) processes() int {
	entries, _ := os.ReadDir(s.path("proc"))
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if name != "" && name[0] >= '1' && name[0] <= '9' && entry.IsDir() {
			count++
		}
	}
	return count
}

func (s Source) Sample() Sample {
	total, cores := ParseStat(s.read("proc", "stat"))
	load, _ := ParseLoadavg(s.read("proc", "loadavg"))
	read, written := ParseDiskstats(s.read("proc", "diskstats"), s.disks())
	rx, tx := ParseNetDev(s.read("proc", "net", "dev"), s.interfaces())
	return Sample{
		At: s.Now(), CPU: total, PerCPU: cores, Load: load,
		Memory:   ParseMeminfo(s.read("proc", "meminfo")),
		DiskRead: read, DiskWrite: written, NetRx: rx, NetTx: tx,
		Processes: s.processes(),
	}
}

type Sampler struct {
	source  Source
	mutex   sync.Mutex
	samples []Sample
}

func NewSampler(source Source) *Sampler {
	return &Sampler{source: source}
}

func (s *Sampler) Take() {
	sample := s.source.Sample()
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.samples = append(s.samples, sample)
	if len(s.samples) > ringSize {
		s.samples = s.samples[len(s.samples)-ringSize:]
	}
}

func (s *Sampler) LastAt() time.Time {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if len(s.samples) == 0 {
		return time.Time{}
	}
	return s.samples[len(s.samples)-1].At
}

func (s *Sampler) Run(ctx context.Context, every time.Duration) {
	s.Take()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Take()
		}
	}
}

func (s *Sampler) Aggregate(since time.Time, disks []DiskUse) (*Aggregate, time.Time) {
	s.mutex.Lock()
	window := windowAfter(s.samples, since)
	s.mutex.Unlock()
	if len(window) == 0 {
		return nil, since
	}
	return aggregate(window, disks), window[len(window)-1].At
}

func (s Source) Boot() (string, time.Time) {
	id := strings.TrimSpace(s.read("proc", "sys", "kernel", "random", "boot_id"))
	for _, line := range strings.Split(s.read("proc", "stat"), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "btime" {
			if seconds, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				return id, time.Unix(seconds, 0).UTC()
			}
		}
	}
	return id, time.Time{}
}
