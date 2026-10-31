package playbookfile

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestTheShortAndTheLongStepFormsAreOneRequest(t *testing.T) {
	short, err := Parse([]byte(`
title: Web
os_target: debian
steps:
  - module: package
    name: nginx
  - payload: {module: service, name: nginx, state: started}
    context: {run_as: root}
`), ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	long, err := Parse([]byte(`{"title": "Web", "os_target": "debian", "steps": [
		{"payload": {"module": "package", "name": "nginx"}},
		{"payload": {"module": "service", "name": "nginx", "state": "started"}, "context": {"run_as": "root"}}
	]}`), ".json")
	if err != nil {
		t.Fatal(err)
	}

	fromShort, _ := short.CreateRequest("")
	fromLong, _ := long.CreateRequest("")

	a, _ := json.Marshal(fromShort)
	b, _ := json.Marshal(fromLong)
	if string(a) != string(b) {
		t.Fatalf("\n%s\n%s", a, b)
	}
}

func TestATypoIsNotSilentlyDropped(t *testing.T) {
	cases := map[string]struct {
		data      string
		extension string
	}{
		"top-level yaml":        {"title: Web\nos_target: debian\nstep:\n  - module: package\n", ".yaml"},
		"top-level json":        {`{"title": "Web", "os_target": "debian", "stpes": [], "steps": [{"module": "package"}]}`, ".json"},
		"beside a payload":      {"title: Web\nos_target: debian\nsteps:\n  - payload: {module: package}\n    contxt: {}\n", ".yaml"},
		"a step with no module": {"title: Web\nos_target: debian\nsteps:\n  - name: nginx\n", ".yaml"},
		"targets and os_target": {"title: Web\nos_target: debian\ntargets: [debian]\nsteps:\n  - module: package\n    name: nginx\n", ".yaml"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			playbook, err := Parse([]byte(c.data), c.extension)
			if err == nil {
				_, err = playbook.CreateRequest("")
			}
			if err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestOsTargetIsTheShorthandForOneTarget(t *testing.T) {
	short, _ := Parse([]byte("title: Web\nos_target: alpine\nsteps:\n  - module: package\n    name: curl\n"), ".yaml")
	long, _ := Parse([]byte("title: Web\ntargets: [alpine]\nsteps:\n  - module: package\n    name: curl\n"), ".yaml")
	any, _ := Parse([]byte("title: Web\nsteps:\n  - module: package\n    name: curl\n"), ".yaml")

	a, _ := short.CreateRequest("")
	b, _ := long.CreateRequest("")
	c, _ := any.CreateRequest("")

	if fmt.Sprint(a["targets"]) != "[alpine]" || fmt.Sprint(b["targets"]) != "[alpine]" {
		t.Fatalf("%v %v", a["targets"], b["targets"])
	}
	if _, set := c["targets"]; set {
		t.Fatal("no targets in the file must leave the server's default, every target")
	}
}
