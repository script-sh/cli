package inspect

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	maxAddresses   = 16
	maxPeers       = 200
	stateEstablish = "01"
	stateListen    = "0A"
)

type peerCount struct {
	Peer  string `json:"peer"`
	Port  int    `json:"port"`
	Count int    `json:"count"`
}

type connectionsResult struct {
	Addresses []string    `json:"addresses"`
	Listening []int       `json:"listening"`
	Outgoing  []peerCount `json:"outgoing"`
	Incoming  []peerCount `json:"incoming"`
}

type socket struct {
	local, remote       net.IP
	localPort, remotePt int
	state               string
}

func connections(_ context.Context, host Host, params json.RawMessage) (any, error) {
	if err := decode(params, &struct{}{}); err != nil {
		return nil, err
	}
	var sockets []socket
	for _, name := range []string{"tcp", "tcp6"} {
		sockets = append(sockets, readSockets(filepath.Join(host.Root, "proc", "net", name))...)
	}
	listening := map[int]bool{}
	for _, item := range sockets {
		if item.state == stateListen {
			listening[item.localPort] = true
		}
	}
	own := map[string]bool{}
	for _, item := range sockets {
		if !item.local.IsLoopback() && !item.local.IsUnspecified() {
			own[item.local.String()] = true
		}
	}
	addresses := make([]string, 0, len(own))
	for text := range own {
		addresses = append(addresses, text)
	}
	sort.Strings(addresses)
	if len(addresses) > maxAddresses {
		addresses = addresses[:maxAddresses]
	}
	outgoing := map[string]*peerCount{}
	incoming := map[string]*peerCount{}
	for _, item := range sockets {
		if item.state != stateEstablish || item.remote.IsLoopback() || item.remote.IsUnspecified() {
			continue
		}
		if listening[item.localPort] {
			add(incoming, item.remote.String(), item.localPort)
		} else {
			add(outgoing, item.remote.String(), item.remotePt)
		}
	}
	ports := make([]int, 0, len(listening))
	for port := range listening {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return connectionsResult{Addresses: addresses, Listening: ports, Outgoing: ranked(outgoing), Incoming: ranked(incoming)}, nil
}

func add(into map[string]*peerCount, peer string, port int) {
	key := peer + ":" + strconv.Itoa(port)
	if found, ok := into[key]; ok {
		found.Count++
		return
	}
	into[key] = &peerCount{Peer: peer, Port: port, Count: 1}
}

func ranked(from map[string]*peerCount) []peerCount {
	out := make([]peerCount, 0, len(from))
	for _, item := range from {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Peer != out[j].Peer {
			return out[i].Peer < out[j].Peer
		}
		return out[i].Port < out[j].Port
	})
	if len(out) > maxPeers {
		out = out[:maxPeers]
	}
	return out
}

func readSockets(path string) []socket {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []socket
	for index, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if index == 0 || len(fields) < 4 {
			continue
		}
		local, localPort, okLocal := address(fields[1])
		remote, remotePort, okRemote := address(fields[2])
		if !okLocal || !okRemote {
			continue
		}
		out = append(out, socket{local: local, remote: remote, localPort: localPort, remotePt: remotePort, state: strings.ToUpper(fields[3])})
	}
	return out
}

func address(field string) (net.IP, int, bool) {
	host, port, found := strings.Cut(field, ":")
	if !found {
		return nil, 0, false
	}
	number, err := strconv.ParseUint(port, 16, 32)
	if err != nil {
		return nil, 0, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil, 0, false
	}
	for start := 0; start < len(raw); start += 4 {
		binary.BigEndian.PutUint32(raw[start:], binary.LittleEndian.Uint32(raw[start:]))
	}
	ip := net.IP(raw)
	if mapped := ip.To4(); mapped != nil {
		ip = mapped
	}
	return ip, int(number), true
}
