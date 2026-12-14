package facts

import (
	"context"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
)

const (
	maxListening = 500
	maxUsers     = 500
	maxGroups    = 100
)

type Listening struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Public  bool   `json:"public"`
	Process string `json:"process"`
	User    string `json:"user"`
}

type User struct {
	Name   string   `json:"name"`
	UID    int      `json:"uid"`
	Shell  string   `json:"shell"`
	Home   string   `json:"home"`
	Groups []string `json:"groups"`
	Sudo   bool     `json:"sudo"`
}

var sudoGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true}

func markFailed(ctx context.Context, s Source, found []Service) []Service {
	out, err := s.Run(ctx, "systemctl", "list-units", "--type=service", "--state=failed", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		return found
	}
	return MarkFailed(found, out)
}

func MarkFailed(found []Service, failedUnits []byte) []Service {
	failed := map[string]bool{}
	for _, line := range strings.Split(string(failedUnits), "\n") {
		if fields := strings.Fields(strings.TrimLeft(line, "●* ")); len(fields) > 0 {
			failed[strings.TrimSuffix(fields[0], ".service")] = true
		}
	}
	marked := make([]Service, len(found))
	for index, service := range found {
		flag := failed[service.Name]
		service.Failed = &flag
		marked[index] = service
	}
	return marked
}

func ParsePasswd(passwd, group string) []User {
	names := map[int]string{}
	members := map[string][]string{}
	for _, line := range strings.Split(group, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		if gid, err := strconv.Atoi(fields[2]); err == nil {
			names[gid] = fields[0]
		}
		for _, member := range strings.Split(fields[3], ",") {
			if member = strings.TrimSpace(member); member != "" {
				members[member] = append(members[member], fields[0])
			}
		}
	}
	var users []User
	for _, line := range strings.Split(passwd, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 || fields[0] == "" {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		groups := append([]string(nil), members[fields[0]]...)
		if gid, err := strconv.Atoi(fields[3]); err == nil && names[gid] != "" {
			groups = append(groups, names[gid])
		}
		sort.Strings(groups)
		groups = unique(groups)
		if len(groups) > maxGroups {
			groups = groups[:maxGroups]
		}
		sudo := uid == 0
		for _, name := range groups {
			sudo = sudo || sudoGroups[name]
		}
		users = append(users, User{Name: fields[0], UID: uid, Home: fields[5], Shell: fields[6], Groups: groups, Sudo: sudo})
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].UID != users[j].UID {
			return users[i].UID < users[j].UID
		}
		return users[i].Name < users[j].Name
	})
	if len(users) > maxUsers {
		users = users[:maxUsers]
	}
	return users
}

func unique(sorted []string) []string {
	out := sorted[:0]
	for index, value := range sorted {
		if index == 0 || value != sorted[index-1] {
			out = append(out, value)
		}
	}
	return out
}

func Listen(s Source, users []User) []Listening {
	owners := map[int]string{}
	for _, user := range users {
		if _, taken := owners[user.UID]; !taken {
			owners[user.UID] = user.Name
		}
	}
	var found []Listening
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		found = append(found, ParseNetSockets(proto, s.read("/proc/net/"+proto), owners)...)
	}
	sort.Slice(found, func(i, j int) bool {
		a, b := found[i], found[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Address < b.Address
	})
	found = dedupe(found)
	if len(found) > maxListening {
		found = found[:maxListening]
	}
	return found
}

func dedupe(sorted []Listening) []Listening {
	out := sorted[:0]
	for index, entry := range sorted {
		if index > 0 && entry.Proto == sorted[index-1].Proto && entry.Port == sorted[index-1].Port && entry.Address == sorted[index-1].Address {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func ParseNetSockets(proto, text string, owners map[int]string) []Listening {
	wanted := "0A"
	if strings.HasPrefix(proto, "udp") {
		wanted = "07"
	}
	var found []Listening
	for index, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if index == 0 || len(fields) < 8 || fields[3] != wanted {
			continue
		}
		address, port, ok := parseSocketAddress(fields[1])
		if !ok {
			continue
		}
		uid, _ := strconv.Atoi(fields[7])
		found = append(found, Listening{
			Proto: proto, Address: address.String(), Port: port,
			Public: !address.IsLoopback(), User: owners[uid],
		})
	}
	return found
}

func parseSocketAddress(text string) (net.IP, int, bool) {
	host, portText, found := strings.Cut(text, ":")
	port, err := strconv.ParseInt(portText, 16, 32)
	raw, decoded := hex.DecodeString(host)
	if !found || err != nil || decoded != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil, 0, false
	}
	ip := make(net.IP, len(raw))
	for word := 0; word < len(raw); word += 4 {
		for offset := 0; offset < 4; offset++ {
			ip[word+offset] = raw[word+3-offset]
		}
	}
	return ip, int(port), true
}
