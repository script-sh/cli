package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

const maxDockerBody = 4 << 20

type Container struct {
	Name    string            `json:"name"`
	Image   string            `json:"image"`
	ImageID string            `json:"image_id"`
	State   string            `json:"state"`
	Ports   []string          `json:"ports"`
	Created string            `json:"created"`
	Labels  []string          `json:"label_keys"`
	Compose map[string]string `json:"compose,omitempty"`
}

type Image struct {
	ID      string   `json:"id"`
	Tags    []string `json:"tags"`
	SizeMB  int64    `json:"size_mb"`
	Created string   `json:"created"`
}

type Containers struct {
	Items []Container `json:"items"`
}

type Images struct {
	Items []Image `json:"items"`
}

type getOnly struct{ inner http.RoundTripper }

func (g getOnly) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodGet {
		return nil, errors.New("the docker client only reads")
	}
	return g.inner.RoundTrip(request)
}

func dockerClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: getOnly{&http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		}},
	}
}

func dockerGet(ctx context.Context, client *http.Client, path string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker answered %d", response.StatusCode)
	}
	return io.ReadAll(io.LimitReader(response.Body, maxDockerBody))
}

func isoFromUnix(seconds int64) string {
	if seconds <= 0 {
		return ""
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}

func ParseContainers(body []byte) ([]Container, error) {
	var raw []struct {
		Names   []string          `json:"Names"`
		Image   string            `json:"Image"`
		ImageID string            `json:"ImageID"`
		State   string            `json:"State"`
		Created int64             `json:"Created"`
		Labels  map[string]string `json:"Labels"`
		Ports   []struct {
			IP          string `json:"IP"`
			PrivatePort int    `json:"PrivatePort"`
			PublicPort  int    `json:"PublicPort"`
			Type        string `json:"Type"`
		} `json:"Ports"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	found := make([]Container, 0, len(raw))
	for _, item := range raw {
		name := ""
		if len(item.Names) > 0 {
			name = Clean(strings.TrimPrefix(item.Names[0], "/"))
		}
		ports := []string{}
		for _, port := range item.Ports {
			if port.PublicPort > 0 {
				ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", port.IP, port.PublicPort, port.PrivatePort, port.Type))
			} else {
				ports = append(ports, fmt.Sprintf("%d/%s", port.PrivatePort, port.Type))
			}
		}
		keys := make([]string, 0, len(item.Labels))
		for key := range item.Labels {
			keys = append(keys, Clean(key))
		}
		sort.Strings(keys)
		container := Container{
			Name: name, Image: Clean(item.Image), ImageID: Clean(item.ImageID), State: Clean(item.State),
			Ports: ports, Created: isoFromUnix(item.Created), Labels: keys,
		}
		for _, key := range []string{"com.docker.compose.project", "com.docker.compose.service"} {
			if value, ok := item.Labels[key]; ok {
				if container.Compose == nil {
					container.Compose = map[string]string{}
				}
				container.Compose[strings.TrimPrefix(key, "com.docker.compose.")] = Clean(value)
			}
		}
		found = append(found, container)
	}
	return found, nil
}

func ParseImages(body []byte) ([]Image, error) {
	var raw []struct {
		ID       string   `json:"Id"`
		RepoTags []string `json:"RepoTags"`
		Size     int64    `json:"Size"`
		Created  int64    `json:"Created"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	found := make([]Image, 0, len(raw))
	for _, item := range raw {
		tags := make([]string, 0, len(item.RepoTags))
		for _, tag := range item.RepoTags {
			tags = append(tags, Clean(tag))
		}
		found = append(found, Image{ID: Clean(item.ID), Tags: tags, SizeMB: item.Size >> 20, Created: isoFromUnix(item.Created)})
	}
	return found, nil
}

func (s Source) docker(ctx context.Context) (Containers, Images, error) {
	client := dockerClient(s.DockerSocket)
	containers, err := dockerGet(ctx, client, "/containers/json?all=1")
	if err != nil {
		return Containers{}, Images{}, err
	}
	parsedContainers, err := ParseContainers(containers)
	if err != nil {
		return Containers{}, Images{}, err
	}
	images, err := dockerGet(ctx, client, "/images/json")
	if err != nil {
		return Containers{Items: parsedContainers}, Images{}, err
	}
	parsedImages, err := ParseImages(images)
	return Containers{Items: parsedContainers}, Images{Items: parsedImages}, err
}
