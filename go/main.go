// proxgate-go: in-process Go test engine for proxy-gateway.
//
// Python builds the Xray outbounds and sends one JSON job on stdin; this
// binary embeds xray-core as a library, starts a loopback HTTP inbound per
// candidate (packed into batches sharing one core instance), sends a real
// test request through each inbound, and writes JSON results to stdout.
// No external xray process is spawned per candidate.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

type Item struct {
	Tag      string         `json:"tag"`
	Outbound map[string]any `json:"outbound"`
}

type Job struct {
	TestURL     string `json:"test_url"`
	GeoURL      string `json:"geo_url"`
	TimeoutS    float64 `json:"timeout_s"`
	Concurrency int    `json:"concurrency"`
	BatchSize   int    `json:"batch_size"`
	Items       []Item `json:"items"`
}

type Result struct {
	Tag       string   `json:"tag"`
	OK        bool     `json:"ok"`
	LatencyMS *float64 `json:"latency_ms,omitempty"`
	Error     string   `json:"error,omitempty"`
	Country   string   `json:"country,omitempty"`
	Colo      string   `json:"colo,omitempty"`
}

type Response struct {
	Results []Result `json:"results"`
	Error   string   `json:"error,omitempty"`
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func buildBatchConfig(items []Item, ports []int) (map[string]any, error) {
	inbounds := make([]any, 0, len(items))
	outbounds := make([]any, 0, len(items))
	rules := make([]any, 0, len(items))
	for i, item := range items {
		if item.Outbound == nil {
			return nil, fmt.Errorf("item %d (%s) has no outbound", i, item.Tag)
		}
		out := make(map[string]any, len(item.Outbound)+1)
		for k, v := range item.Outbound {
			out[k] = v
		}
		outTag := fmt.Sprintf("p-%d", i)
		inTag := fmt.Sprintf("in-%d", i)
		out["tag"] = outTag
		inbounds = append(inbounds, map[string]any{
			"tag":      inTag,
			"listen":   "127.0.0.1",
			"port":     ports[i],
			"protocol": "http",
			"settings": map[string]any{"allowTransparent": false},
		})
		outbounds = append(outbounds, out)
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []any{inTag},
			"outboundTag": outTag,
		})
	}
	return map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}, nil
}

func startInstance(config map[string]any) (*core.Instance, error) {
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	jsonConfig, err := serial.DecodeJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	pbConfig, err := jsonConfig.Build()
	if err != nil {
		return nil, err
	}
	inst, err := core.New(pbConfig)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

func waitPorts(ports []int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	pending := make(map[int]bool, len(ports))
	for _, p := range ports {
		pending[p] = true
	}
	for len(pending) > 0 && time.Now().Before(deadline) {
		for p := range pending {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 150*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				delete(pending, p)
			}
		}
		if len(pending) > 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	return len(pending) == 0
}

func parseTrace(body []byte) (country, colo string) {
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "loc=") {
			country = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "loc=")))
			if len(country) > 8 {
				country = country[:8]
			}
		} else if strings.HasPrefix(line, "colo=") {
			colo = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "colo=")))
			if len(colo) > 8 {
				colo = colo[:8]
			}
		}
	}
	return country, colo
}

func proxyClient(port int, timeout time.Duration) *http.Client {
	proxyURL := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	transport := &http.Transport{
		Proxy:              http.ProxyURL(proxyURL),
		DisableKeepAlives:  true,
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:  false,
		TLSHandshakeTimeout: timeout,
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func probeOne(item Item, port int, job Job, timeout time.Duration) Result {
	res := Result{Tag: item.Tag}
	client := proxyClient(port, timeout)
	started := time.Now()
	resp, err := client.Get(job.TestURL)
	latency := float64(time.Since(started).Microseconds()) / 1000.0
	res.LatencyMS = &latency
	if err != nil {
		res.LatencyMS = nil
		msg := err.Error()
		if len(msg) > 160 {
			msg = msg[:160]
		}
		res.Error = msg
		return res
	}
	code := resp.StatusCode
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if code < 200 || code >= 300 {
		if code >= 300 && code < 400 {
			res.Error = fmt.Sprintf("redirect %d", code)
		} else {
			res.Error = fmt.Sprintf("HTTP %d", code)
		}
		return res
	}
	res.OK = true

	if job.GeoURL != "" {
		geoTimeout := timeout
		if geoTimeout > 6*time.Second {
			geoTimeout = 6 * time.Second
		}
		geoClient := proxyClient(port, geoTimeout)
		geoResp, err := geoClient.Get(job.GeoURL)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(geoResp.Body, 4096))
			_ = geoResp.Body.Close()
			if geoResp.StatusCode == 200 {
				res.Country, res.Colo = parseTrace(body)
			}
		}
	}
	return res
}

func errorResult(item Item, err error) Result {
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return Result{Tag: item.Tag, OK: false, Error: msg}
}

func runSingle(item Item, job Job, timeout time.Duration) Result {
	port, err := freePort()
	if err != nil {
		return errorResult(item, err)
	}
	config, err := buildBatchConfig([]Item{item}, []int{port})
	if err != nil {
		return errorResult(item, err)
	}
	inst, err := startInstance(config)
	if err != nil {
		return errorResult(item, fmt.Errorf("xray config: %w", err))
	}
	defer func() { _ = inst.Close() }()
	if !waitPorts([]int{port}, 3*time.Second) {
		return errorResult(item, fmt.Errorf("inbound did not open"))
	}
	return probeOne(item, port, job, timeout)
}

func runBatch(items []Item, job Job, timeout time.Duration, concurrency int) ([]Result, bool) {
	ports := make([]int, 0, len(items))
	for range items {
		port, err := freePort()
		if err != nil {
			return nil, false
		}
		ports = append(ports, port)
	}
	config, err := buildBatchConfig(items, ports)
	if err != nil {
		return nil, false
	}
	inst, err := startInstance(config)
	if err != nil {
		return nil, false
	}
	defer func() { _ = inst.Close() }()
	if !waitPorts(ports, 3*time.Second) {
		return nil, false
	}
	results := make([]Result, len(items))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := range items {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = probeOne(items[idx], ports[idx], job, timeout)
		}(i)
	}
	wg.Wait()
	return results, true
}

func runJob(job Job) Response {
	if job.TimeoutS <= 0 {
		job.TimeoutS = 8.0
	}
	if job.TimeoutS > 120 {
		job.TimeoutS = 120
	}
	if job.Concurrency <= 0 {
		job.Concurrency = 32
	}
	if job.Concurrency > 128 {
		job.Concurrency = 128
	}
	if job.BatchSize <= 0 {
		job.BatchSize = 64
	}
	if job.BatchSize > 128 {
		job.BatchSize = 128
	}
	u, err := url.Parse(job.TestURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return Response{Error: "invalid test_url"}
	}
	timeout := time.Duration(job.TimeoutS * float64(time.Second))
	results := make([]Result, 0, len(job.Items))
	for offset := 0; offset < len(job.Items); offset += job.BatchSize {
		end := offset + job.BatchSize
		if end > len(job.Items) {
			end = len(job.Items)
		}
		chunk := job.Items[offset:end]
		batchResults, ok := runBatch(chunk, job, timeout, job.Concurrency)
		if ok {
			results = append(results, batchResults...)
			continue
		}
		// One bad outbound can reject a whole batch config; isolate it.
		for _, item := range chunk {
			results = append(results, runSingle(item, job, timeout))
		}
	}
	return Response{Results: results}
}

func readJob(r io.Reader) (Job, error) {
	var job Job
	dec := json.NewDecoder(r)
	if err := dec.Decode(&job); err != nil {
		return job, err
	}
	return job, nil
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println("proxgate-go 1.0")
		return
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(Response{Error: err.Error()})
		return
	}
	var job Job
	if err := json.Unmarshal(raw, &job); err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(Response{Error: "invalid job JSON: " + err.Error()})
		return
	}
	out := os.Stdout
	oldErr := os.Stderr
	devNull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if devNull != nil {
		os.Stdout = devNull
		os.Stderr = devNull
	}
	resp := runJob(job)
	if devNull != nil {
		os.Stdout = out
		os.Stderr = oldErr
		_ = devNull.Close()
	}
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(resp)
}
