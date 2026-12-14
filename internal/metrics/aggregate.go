package metrics

import "time"

func windowAfter(samples []Sample, since time.Time) []Sample {
	first := len(samples)
	for index, sample := range samples {
		if sample.At.After(since) {
			first = index
			break
		}
	}
	if first == len(samples) {
		return nil
	}
	if first > 0 {
		first--
	}
	return append([]Sample(nil), samples[first:]...)
}

func monotonic(previous, next Sample) bool {
	return next.CPU.Total >= previous.CPU.Total &&
		next.DiskRead >= previous.DiskRead && next.DiskWrite >= previous.DiskWrite &&
		next.NetRx >= previous.NetRx && next.NetTx >= previous.NetTx
}

func afterLastReset(window []Sample) []Sample {
	start := 0
	for index := 1; index < len(window); index++ {
		if !monotonic(window[index-1], window[index]) {
			start = index
		}
	}
	return window[start:]
}

func sub(later, earlier uint64) uint64 {
	if later < earlier {
		return 0
	}
	return later - earlier
}

func percent(busy, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(busy) * 100 / float64(total)
}

func rate(first, last uint64, seconds float64) *float64 {
	if seconds <= 0 {
		return nil
	}
	value := float64(last-first) / seconds
	return &value
}

func aggregate(window []Sample, disks []DiskUse) *Aggregate {
	latest := window[len(window)-1]
	result := &Aggregate{
		Samples: len(window), Load1: latest.Load.One, Load5: latest.Load.Five, Load15: latest.Load.Fifteen,
		MemoryTotalMB:  latest.Memory.TotalKB / 1024,
		MemoryCachedMB: (latest.Memory.CachedKB + latest.Memory.BuffersKB) / 1024,
		SwapUsedMB:     (latest.Memory.SwapTotalKB - latest.Memory.SwapFreeKB) / 1024,
		Processes:      latest.Processes, Threads: latest.Load.Threads, Disks: disks,
	}
	for _, sample := range window {
		used := (sample.Memory.TotalKB - sample.Memory.AvailableKB) / 1024
		if used > result.MemoryUsedMaxMB {
			result.MemoryUsedMaxMB = used
		}
	}
	result.MemoryUsedMB = (latest.Memory.TotalKB - latest.Memory.AvailableKB) / 1024
	counters := afterLastReset(window)
	if len(counters) < 2 {
		return result
	}
	first := counters[0]
	seconds := latest.At.Sub(first.At).Seconds()
	result.IntervalSeconds = int(seconds + 0.5)
	if latest.CPU.Total > first.CPU.Total {
		average := percent(sub(latest.CPU.Busy, first.CPU.Busy), latest.CPU.Total-first.CPU.Total)
		result.CPUPercentAvg = &average
		maximum := 0.0
		for index := 1; index < len(counters); index++ {
			step := percent(sub(counters[index].CPU.Busy, counters[index-1].CPU.Busy), sub(counters[index].CPU.Total, counters[index-1].CPU.Total))
			if step > maximum {
				maximum = step
			}
		}
		result.CPUPercentMax = &maximum
	}
	result.CPUPerCore = perCore(first, latest)
	result.DiskReadBps = rate(first.DiskRead, latest.DiskRead, seconds)
	result.DiskWriteBps = rate(first.DiskWrite, latest.DiskWrite, seconds)
	result.NetRxBps = rate(first.NetRx, latest.NetRx, seconds)
	result.NetTxBps = rate(first.NetTx, latest.NetTx, seconds)
	return result
}

const maxCores = 256

func perCore(first, last Sample) []float64 {
	if len(first.PerCPU) != len(last.PerCPU) || len(last.PerCPU) > maxCores {
		return nil
	}
	cores := make([]float64, len(last.PerCPU))
	for index := range cores {
		if last.PerCPU[index].Total > first.PerCPU[index].Total {
			cores[index] = percent(sub(last.PerCPU[index].Busy, first.PerCPU[index].Busy), last.PerCPU[index].Total-first.PerCPU[index].Total)
		}
	}
	return cores
}
