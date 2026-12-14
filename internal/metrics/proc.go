package metrics

import (
	"bufio"
	"strconv"
	"strings"
)

type CPUCounters struct {
	Busy  uint64
	Total uint64
}

type Memory struct {
	TotalKB, AvailableKB, CachedKB, BuffersKB, SwapTotalKB, SwapFreeKB int64
}

type Load struct {
	One, Five, Fifteen float64
	Threads            int
}

func ParseStat(text string) (CPUCounters, []CPUCounters) {
	var total CPUCounters
	var cores []CPUCounters
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		counters, ok := cpuCounters(fields[1:])
		if !ok {
			continue
		}
		if fields[0] == "cpu" {
			total = counters
		} else {
			cores = append(cores, counters)
		}
	}
	return total, cores
}

func cpuCounters(fields []string) (CPUCounters, bool) {
	values := make([]uint64, 0, len(fields))
	for _, field := range fields {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return CPUCounters{}, false
		}
		values = append(values, value)
	}
	var total uint64
	for index, value := range values {
		if index < 8 {
			total += value
		}
	}
	idle := values[3]
	if len(values) > 4 {
		idle += values[4]
	}
	return CPUCounters{Busy: total - idle, Total: total}, true
}

func ParseLoadavg(text string) (Load, bool) {
	fields := strings.Fields(text)
	if len(fields) < 4 {
		return Load{}, false
	}
	one, err1 := strconv.ParseFloat(fields[0], 64)
	five, err2 := strconv.ParseFloat(fields[1], 64)
	fifteen, err3 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return Load{}, false
	}
	_, threads, _ := strings.Cut(fields[3], "/")
	count, _ := strconv.Atoi(threads)
	return Load{One: one, Five: five, Fifteen: fifteen, Threads: count}, true
}

func ParseMeminfo(text string) Memory {
	var memory Memory
	targets := map[string]*int64{
		"MemTotal:":     &memory.TotalKB,
		"MemAvailable:": &memory.AvailableKB,
		"Cached:":       &memory.CachedKB,
		"Buffers:":      &memory.BuffersKB,
		"SwapTotal:":    &memory.SwapTotalKB,
		"SwapFree:":     &memory.SwapFreeKB,
	}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if target, wanted := targets[fields[0]]; wanted {
			*target, _ = strconv.ParseInt(fields[1], 10, 64)
		}
	}
	return memory
}

func ParseDiskstats(text string, devices map[string]bool) (read, written uint64) {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || !devices[fields[2]] {
			continue
		}
		sectorsRead, _ := strconv.ParseUint(fields[5], 10, 64)
		sectorsWritten, _ := strconv.ParseUint(fields[9], 10, 64)
		read += sectorsRead * 512
		written += sectorsWritten * 512
	}
	return read, written
}

func ParseNetDev(text string, interfaces map[string]bool) (rx, tx uint64) {
	for _, line := range strings.Split(text, "\n") {
		name, counters, found := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		fields := strings.Fields(counters)
		if !found || len(fields) < 9 || !interfaces[name] {
			continue
		}
		received, _ := strconv.ParseUint(fields[0], 10, 64)
		sent, _ := strconv.ParseUint(fields[8], 10, 64)
		rx += received
		tx += sent
	}
	return rx, tx
}

var virtualInterfaces = []string{"lo", "docker", "veth", "br-", "virbr", "cni", "flannel"}
var physicalPrefixes = []string{"eth", "en", "wl"}
var virtualDisks = []string{"loop", "ram", "zram", "dm-"}

func WantedInterface(name string, hasDevice bool) bool {
	for _, prefix := range virtualInterfaces {
		if name == prefix || (prefix != "lo" && strings.HasPrefix(name, prefix)) {
			return false
		}
	}
	if hasDevice {
		return true
	}
	for _, prefix := range physicalPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func WantedDisk(name string) bool {
	for _, prefix := range virtualDisks {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}
