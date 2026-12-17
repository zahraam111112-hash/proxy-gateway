package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeNetwork(t *testing.T) {
	cases := map[string]string{
		"wifi":       "wifi",
		"Wi-Fi":      "wifi",
		"وای فای":    "wifi",
		"irancell":   "irancell",
		"ایرانسل":    "irancell",
		"MTN":        "irancell",
		"mci":        "mci",
		"همراه اول":  "mci",
		"other":      "other",
		"something":  "other",
		"":           "unknown",
	}
	for input, want := range cases {
		if got := normalizeNetwork(input); got != want {
			t.Errorf("normalizeNetwork(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestValidateServer(t *testing.T) {
	if _, err := validateServer("https://dev.starsub1.xyz/proxgate/"); err != nil {
		t.Fatalf("https URL should be valid: %v", err)
	}
	if _, err := validateServer("http://127.0.0.1:8790"); err != nil {
		t.Fatalf("loopback http should be valid: %v", err)
	}
	for _, bad := range []string{"", "ftp://x", "http://example.com", "https://u:p@x"} {
		if _, err := validateServer(bad); err == nil {
			t.Errorf("expected validateServer(%q) to fail", bad)
		}
	}
}

func TestParseTraceAndGeminiVerdict(t *testing.T) {
	country, colo := parseTrace([]byte("loc=de\ncolo=fra\n"))
	if country != "DE" || colo != "FRA" {
		t.Fatalf("bad trace: %q %q", country, colo)
	}
	if !geminiWebVerdict(200, []byte("welcome to gemini")) {
		t.Fatal("normal page should pass")
	}
	if geminiWebVerdict(200, []byte("Sorry, Gemini isn't currently supported in your country")) {
		t.Fatal("region-blocked page must fail")
	}
	if geminiWebVerdict(403, []byte("ok")) {
		t.Fatal("403 must fail")
	}
}

func testProbeConfig(base string) ProbeConfig {
	return ProbeConfig{
		TestURL: base + "/204", SpeedURL: base + "/speed", GoogleURL: base + "/204",
		GeminiAPI: base + "/api", GeminiWeb: base + "/gemini", TraceURL: base + "/trace",
		Timeout: 5 * time.Second, MinSpeed: 0.5, FastMbps: 2.0, SpeedBytes: 200000,
	}
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/204", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/speed", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", 128*1024)))
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	})
	mux.HandleFunc("/gemini", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>Gemini app loaded</html>"))
	})
	mux.HandleFunc("/trace", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("loc=de\ncolo=fra\n"))
	})
	return httptest.NewServer(mux)
}

func TestProbeCandidateFullFlowWithEmbeddedXray(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()
	cand := Candidate{
		Tag: "freedom-1", Scheme: "vless", Server: "127.0.0.1", Port: 443,
		XrayProfile: map[string]any{"protocol": "freedom", "tag": "orig"},
	}
	res := probeCandidate(context.Background(), cand, testProbeConfig(srv.URL))
	if !res.OK || !res.Connected || !res.Fast {
		t.Fatalf("unexpected booleans: %#v", res)
	}
	if res.LatencyMS == nil || res.SpeedMbps == nil || *res.SpeedMbps < 1 {
		t.Fatalf("missing latency/speed: %#v", res)
	}
	if res.SpeedError != "" || res.Error != "" {
		t.Fatalf("unexpected errors: %q %q", res.Error, res.SpeedError)
	}
	if res.Country != "DE" {
		t.Fatalf("country = %q", res.Country)
	}
	if res.GoogleOK == nil || !*res.GoogleOK {
		t.Fatalf("google should be ok: %#v", res.GoogleOK)
	}
	if res.GeminiOK == nil || !*res.GeminiOK || res.GeminiMethod != "http" {
		t.Fatalf("gemini should be ok via http: %#v method=%s", res.GeminiOK, res.GeminiMethod)
	}
	if res.Tag != "freedom-1" {
		t.Fatalf("tag mutated")
	}
}

func TestProbeCandidateSkipsMissingXrayProfile(t *testing.T) {
	res := probeCandidate(context.Background(), Candidate{Tag: "sb", Scheme: "hysteria2"}, ProbeConfig{})
	if res.OK || res.Error == "" {
		t.Fatalf("expected skipped error: %#v", res)
	}
}

func TestConcurrentProbeCandidates(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()
	cfg := testProbeConfig(srv.URL)
	var wg sync.WaitGroup
	results := make([]ProbeResult, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = probeCandidate(context.Background(), Candidate{
				Tag: "c", XrayProfile: map[string]any{"protocol": "freedom"},
			}, cfg)
		}(i)
	}
	wg.Wait()
	for i, res := range results {
		if !res.Connected {
			t.Fatalf("worker %d failed: %#v", i, res)
		}
	}
}

func TestSummarizeCountsCategories(t *testing.T) {
	yes := true
	no := false
	results := []ProbeResult{
		{OK: true, Connected: true, Fast: true, GoogleOK: &yes, GeminiOK: &yes, CleanIP: "1.2.3.4"},
		{OK: true, Connected: true, GoogleOK: &yes, GeminiOK: &no},
		{OK: false},
	}
	s := summarize(results)
	if s["tested"] != 3 || s["ok"] != 2 || s["connected"] != 2 || s["fast"] != 1 ||
		s["google"] != 2 || s["gemini"] != 1 || s["clean_ip"] != 1 {
		t.Fatalf("bad summary: %#v", s)
	}
}

func TestGuardRejectsNonLoopbackHostAndNonJSONPost(t *testing.T) {
	handler := guard(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	req := httptest.NewRequest("GET", "http://evil.example/", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("host guard code=%d", rec.Code)
	}
	req = httptest.NewRequest("POST", "http://127.0.0.1:18787/api/start", strings.NewReader("{}"))
	req.Host = "127.0.0.1:18787"
	rec = httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("content-type guard code=%d", rec.Code)
	}
}
