package runner

import (
	"regexp"
	"strconv"
)

var (
	wouldChange = regexp.MustCompile(`^script\.sh: \[(\d+)/(\d+)\] would change$`)
	notChecked  = regexp.MustCompile(`^script\.sh: \[(\d+)/(\d+)\] not checked: `)
	stepStarted = regexp.MustCompile(`^script\.sh: \[(\d+)/(\d+)\] `)
	stoppedAt   = regexp.MustCompile(`^script\.sh: stopped at step (\d+) of (\d+) \(exit (\d+)\)$`)
	finished    = regexp.MustCompile(`^script\.sh: done, (\d+) steps$`)
)

type progress struct {
	step      int
	total     int
	exit      int
	stopped   bool
	done      bool
	spoke     bool
	drifted   []int
	unchecked []int
}

func number(text string) int {
	value, _ := strconv.Atoi(text)
	return value
}

func (p *progress) read(line string) {
	if match := wouldChange.FindStringSubmatch(line); match != nil {
		p.spoke = true
		p.drifted = append(p.drifted, number(match[1]))
		p.total = number(match[2])
		return
	}
	if match := notChecked.FindStringSubmatch(line); match != nil {
		p.spoke = true
		p.unchecked = append(p.unchecked, number(match[1]))
		p.total = number(match[2])
		return
	}
	if match := stoppedAt.FindStringSubmatch(line); match != nil {
		p.spoke = true
		p.stopped = true
		p.step, p.total, p.exit = number(match[1]), number(match[2]), number(match[3])
		return
	}
	if match := finished.FindStringSubmatch(line); match != nil {
		p.spoke = true
		p.done = true
		p.total = number(match[1])
		p.step = p.total
		return
	}
	if match := stepStarted.FindStringSubmatch(line); match != nil {
		p.spoke = true
		p.step, p.total = number(match[1]), number(match[2])
	}
}
