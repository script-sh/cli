package metrics

import (
	"testing"
	"time"
)

var start = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func sample(seconds int, busy, total, netRx uint64) Sample {
	return Sample{
		At:     start.Add(time.Duration(seconds) * time.Second),
		CPU:    CPUCounters{Busy: busy, Total: total},
		PerCPU: []CPUCounters{{Busy: busy, Total: total}},
		NetRx:  netRx,
		Memory: Memory{TotalKB: 2048 * 1024, AvailableKB: 1024 * 1024},
	}
}

func TestOneSampleReportsNoRates(t *testing.T) {
	result := aggregate([]Sample{sample(0, 10, 100, 1000)}, nil)

	if result.CPUPercentAvg != nil || result.NetRxBps != nil || result.IntervalSeconds != 0 {
		t.Fatalf("a single sample cannot have a rate: %+v", result)
	}
	if result.MemoryUsedMB != 1024 {
		t.Fatalf("memory is a level and needs no baseline, got %d", result.MemoryUsedMB)
	}
}

func TestACounterThatWentDownRestartsTheWindowFromThatSample(t *testing.T) {
	window := []Sample{
		sample(0, 0, 100, 1_000_000),
		sample(5, 50, 200, 2_000_000),
		sample(10, 5, 20, 100),
		sample(15, 15, 40, 600),
	}

	result := aggregate(window, nil)

	if result.NetRxBps == nil || *result.NetRxBps != 100 {
		t.Fatalf("rate after a reboot must use only the samples since it, got %v", result.NetRxBps)
	}
	if result.CPUPercentAvg == nil || *result.CPUPercentAvg != 50 {
		t.Fatalf("cpu average after the reset, got %v", result.CPUPercentAvg)
	}
	if result.IntervalSeconds != 5 {
		t.Fatalf("interval is the restarted window, got %d", result.IntervalSeconds)
	}
}

func TestIowaitShrinkingBusyIsNotTakenForAReboot(t *testing.T) {
	window := []Sample{sample(0, 30, 100, 0), sample(5, 29, 200, 500)}

	result := aggregate(window, nil)

	if result.NetRxBps == nil || *result.NetRxBps != 100 {
		t.Fatalf("a busy counter that dipped must not discard the window, got %v", result.NetRxBps)
	}
	if result.CPUPercentAvg == nil || *result.CPUPercentAvg != 0 {
		t.Fatalf("a dip is zero busy, never an underflow, got %v", result.CPUPercentAvg)
	}
}

func TestTheWindowStartsAtTheLastSampleAlreadySent(t *testing.T) {
	samples := []Sample{sample(0, 0, 10, 0), sample(5, 1, 20, 0), sample(10, 2, 30, 0)}

	window := windowAfter(samples, start.Add(5*time.Second))

	if len(window) != 2 || !window[0].At.Equal(start.Add(5*time.Second)) {
		t.Fatalf("the sent sample is the baseline of the next window: %+v", window)
	}
	if windowAfter(samples, start.Add(10*time.Second)) != nil {
		t.Fatal("nothing newer than the last sent sample means no aggregate")
	}
}

func TestVirtualInterfacesAndDisksAreLeftOut(t *testing.T) {
	for name, hasDevice := range map[string]bool{"eth0": false, "ens3": true, "wlan0": false, "bond0": true} {
		if !WantedInterface(name, hasDevice) {
			t.Errorf("%s is physical", name)
		}
	}
	for _, name := range []string{"lo", "docker0", "veth1a2b", "br-1234", "virbr0", "cni0", "flannel.1", "tun0"} {
		if WantedInterface(name, false) {
			t.Errorf("%s is not physical", name)
		}
	}
	if WantedDisk("loop3") || WantedDisk("zram0") || WantedDisk("dm-0") || !WantedDisk("sda") || !WantedDisk("nvme0n1") {
		t.Error("disk filter is wrong")
	}
}

func TestParsersReadTheProcFormats(t *testing.T) {
	total, cores := ParseStat("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 60 0 20 400 20 0 0 0 0 0\ncpu1 40 0 30 400 30 0 0 0 0 0\nintr 1\n")
	if total.Total != 1000 || total.Busy != 150 || len(cores) != 2 {
		t.Fatalf("stat: %+v %+v", total, cores)
	}
	load, ok := ParseLoadavg("0.50 0.40 0.30 2/345 6789\n")
	if !ok || load.One != 0.5 || load.Threads != 345 {
		t.Fatalf("loadavg: %+v", load)
	}
	rx, tx := ParseNetDev("Inter-|   Receive\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n    lo: 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n", map[string]bool{"eth0": true})
	if rx != 1000 || tx != 2000 {
		t.Fatalf("net: %d %d", rx, tx)
	}
	read, written := ParseDiskstats("   8       0 sda 10 0 100 5 20 0 300 9 0 0 0\n   8       1 sda1 1 0 8 5 2 0 16 9 0 0 0\n", map[string]bool{"sda": true})
	if read != 100*512 || written != 300*512 {
		t.Fatalf("diskstats counts the whole disk only: %d %d", read, written)
	}
}
