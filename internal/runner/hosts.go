package runner

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type Host struct {
	Destination string
	Port        string
}

func (h Host) String() string {
	if h.Port == "" {
		return h.Destination
	}
	return h.Destination + ":" + h.Port
}

var portSuffix = regexp.MustCompile(`^(.+):([0-9]{1,5})$`)

func parseHost(text string) (Host, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return Host{}, errors.New("an empty host")
	}
	if strings.HasPrefix(text, "-") || strings.ContainsAny(text, " \t'\"`$;&|<>\\") {
		return Host{}, fmt.Errorf("%q is not a host", text)
	}
	if match := portSuffix.FindStringSubmatch(text); match != nil && !strings.Contains(match[1], ":") {
		return Host{Destination: match[1], Port: match[2]}, nil
	}
	return Host{Destination: text}, nil
}

func ParseHosts(list []string, file string) ([]Host, error) {
	var texts []string
	for _, item := range list {
		texts = append(texts, strings.Split(item, ",")...)
	}
	if file != "" {
		opened, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer opened.Close()
		scanner := bufio.NewScanner(opened)
		for scanner.Scan() {
			line, _, _ := strings.Cut(scanner.Text(), "#")
			if strings.TrimSpace(line) != "" {
				texts = append(texts, line)
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	seen := map[Host]bool{}
	var hosts []Host
	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		host, err := parseHost(text)
		if err != nil {
			return nil, err
		}
		if !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return nil, errors.New("no hosts: pass -H host1,host2 or -f hosts.txt")
	}
	return hosts, nil
}
