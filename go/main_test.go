package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildBatchConfigTagsInboundsAndRules(t *testing.T) {
	items := []Item{
		{Tag: "a", Outbound: map[string]any{"protocol": "freedom", "tag": "orig"}},
		{Tag: "b", Outbound: map[string]any{"protocol": "freedom"}},
	}
	cfg, err := buildBatchConfig(items, []int{21001, 21002})
	if err != nil {
		t.Fatal(err)
	}
	in := cfg["inbounds"].([]any)
	out := cfg["outbounds"].([]any)
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	if len(in) != 2 || len(out) != 2 || len(rules) != 2 {
		t.Fatalf("unexpected lengths: %d %d %d", len(in), len(out), len(rules))
	}
	i0 := in[0].(map[string]any)
	if i0["tag"] != "in-0" || i0["port"] != 21001 || i0["protocol"] != "http" {
		t.Fatalf("bad inbound 0: %#v", i0)
	}
	o0 := out[0].(map[string]any)
	if o0["tag"] != "p-0" {
		t.Fatalf("outbound tag not overridden: %#v", o0)
	}
	if items[0].Outbound["tag"] != "orig" {
		t.Fatalf("original outbound map was mutated")
	}
	r0 := rules[0].(map[string]any)
	if r0["outboundTag"] != "p-0" {
		t.Fatalf("bad rule 0: %#v", r0)
	}
}

func TestParseTrace(t *testing.T) {
	country, colo := parseTrace([]byte("fl=1\nloc=de\ncolo=fra\n"))
	if country != "DE" || colo != "FRA" {
		t.Fatalf("got %q %q", country, colo)
	}
}

func TestRunJobEmbeddedXrayFreedomAgainstLocalServer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/trace", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("loc=DE\ncolo=TEST\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	job := Job{
		TestURL:     srv.URL + "/ok",
		GeoURL:      srv.URL + "/trace",
		TimeoutS:    5,
		Concurrency: 2,
		BatchSize:   4,
		Items: []Item{
			{Tag: "a", Outbound: map[string]any{"protocol": "freedom"}},
			{Tag: "b", Outbound: map[string]any{"protocol": "freedom"}},
		},
	}
	resp := runJob(job)
	if resp.Error != "" {
		t.Fatalf("job error: %s", resp.Error)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("want 2 results, got %d", len(resp.Results))
	}
	for _, r := range resp.Results {
		if !r.OK {
			t.Fatalf("result not ok: %#v", r)
		}
		if r.LatencyMS == nil {
			t.Fatalf("missing latency: %#v", r)
		}
		if r.Country != "DE" || r.Colo != "TEST" {
			t.Fatalf("bad geo: %#v", r)
		}
	}
}

func TestRunJobReportsHTTPFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	job := Job{
		TestURL:  srv.URL + "/bad",
		TimeoutS: 5,
		Items:    []Item{{Tag: "x", Outbound: map[string]any{"protocol": "freedom"}}},
	}
	resp := runJob(job)
	if len(resp.Results) != 1 {
		t.Fatalf("want one result: %#v", resp)
	}
	if resp.Results[0].OK || !strings.Contains(resp.Results[0].Error, "HTTP 500") {
		t.Fatalf("unexpected result: %#v", resp.Results[0])
	}
}

func TestRunJobInvalidTestURL(t *testing.T) {
	resp := runJob(Job{TestURL: "not-a-url"})
	if resp.Error == "" {
		t.Fatalf("expected error")
	}
}

func TestReadJob(t *testing.T) {
	job, err := readJob(strings.NewReader(`{"test_url":"https://x","items":[]}`))
	if err != nil || job.TestURL != "https://x" {
		t.Fatalf("readJob failed: %v %#v", err, job)
	}
	raw, _ := json.Marshal(job)
	if !strings.Contains(string(raw), `"test_url":"https://x"`) {
		t.Fatalf("unexpected marshal: %s", raw)
	}
}
