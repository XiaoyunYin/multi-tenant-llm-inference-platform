package gateway

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSGLangSeparatedAndInterruptedFramesThroughGateway(t *testing.T) {
	for _, mode := range []string{"delayed", "interrupted"} {
		t.Run(mode, func(t *testing.T) {
			const role = "data: " + "{\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\",\"reasoning_content\":null,\"tool_calls\":null},\"finish_reason\":null}]}" + "\n\n"
			const content = "data: " + "{\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":null,\"content\":\"answer\",\"reasoning_content\":null,\"tool_calls\":null},\"finish_reason\":null}]}" + "\n\n"
			const finish = "data: " + "{\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":null,\"content\":null,\"reasoning_content\":null,\"tool_calls\":null},\"finish_reason\":\"stop\"}]}" + "\n\n"
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health" {
					w.WriteHeader(http.StatusOK)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				frames := []string{role, content, finish, usageEvent, doneEvent}
				if mode == "interrupted" {
					frames = frames[:2]
				}
				for _, frame := range frames {
					_, _ = io.WriteString(w, frame)
					w.(http.Flusher).Flush()
					if mode == "delayed" {
						time.Sleep(40 * time.Millisecond)
					}
				}
			})
			gateway, server := newTestGateway(t, DefaultConfig(), upstream)
			response := requestGateway(t, server.Client(), server.URL)
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(body), "\"content\":\"answer\"") {
				t.Fatalf("content not forwarded: status=%d err=%v body=%s", response.StatusCode, err, body)
			}
			if mode == "delayed" {
				if !strings.Contains(string(body), "[DONE]") || gateway.Metrics().Completed != 1 {
					t.Fatalf("delayed stream did not complete: %s", body)
				}
			} else if strings.Contains(string(body), "[DONE]") || !strings.Contains(string(body), "event: error") ||
				gateway.Metrics().Terminals["stream_interrupted"] != 1 {
				t.Fatalf("interrupted stream acquired completion or lost its error: %s", body)
			}
		})
	}
}

func TestSGLangHealthPollModes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		generating bool
	}{
		{"generating", true},
		{"cheap", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			polled := make(chan string, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				polled <- r.URL.Path
				if tc.generating {
					time.Sleep(time.Second)
					// Release after the poll's deadline to avoid racing two 1 s timers.
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			backend, err := NewBackend("sglang", server.URL)
			if err != nil {
				t.Fatal(err)
			}
			registry, err := NewRegistry([]*Backend{backend}, server.Client(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			registry.Poll(context.Background())
			select {
			case path := <-polled:
				if path != "/health" {
					t.Fatalf("health poll used %q", path)
				}
			default:
				t.Fatal("backend did not receive a health poll")
			}
			want := !tc.generating
			if backend.Healthy() != want || backend.Ready() != want {
				t.Fatalf("healthy=%t ready=%t, want %t", backend.Healthy(), backend.Ready(), want)
			}
		})
	}
}

func TestPinnedSGLangNullDeltas(t *testing.T) {
	// The role, content, and finish deltas follow SGLang v0.5.6.post2
	// serving_chat.py:552,624,669 and protocol.py:735, projected onto the gateway inputs.
	for _, tc := range []struct {
		name, delta, finish string
		want                map[string]any
	}{
		{"role", `{"role":"assistant","content":"","reasoning_content":null,"tool_calls":null}`, "null", map[string]any{"role": "assistant", "content": ""}},
		{"content", `{"role":null,"content":"answer","reasoning_content":null,"tool_calls":null}`, "null", map[string]any{"content": "answer"}},
		{"finish", `{"role":null,"content":null,"reasoning_content":null,"tool_calls":null}`, `"stop"`, map[string]any{}},
		{"null content", `{"role":"assistant","content":null}`, "null", map[string]any{"role": "assistant"}},
		{"wrong role", `{"role":"user","content":null}`, "null", nil},
		{"non-string role", `{"role":1,"content":"answer"}`, "null", nil},
		{"non-string content", `{"role":null,"content":1}`, "null", nil},
		{"function delta", `{"role":null,"content":null,"tool_calls":[]}`, `"stop"`, nil},
		{"no content or finish", `{"role":null,"content":null}`, "null", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"object":"chat.completion.chunk","choices":[{"index":0,"delta":` + tc.delta + `,"finish_reason":` + tc.finish + `}]}`
			event, err := validateEvent([]byte(raw), "fixture", "fixture")
			if tc.want == nil {
				if err == nil {
					t.Fatal("expected refusal")
				}
				return
			}
			if err != nil || len(event.payloads) != 1 {
				t.Fatalf("payloads=%d err=%v", len(event.payloads), err)
			}
			var got struct {
				Choices []struct {
					Delta map[string]any
				}
			}
			if err := json.Unmarshal(event.payloads[0], &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Choices) != 1 || !maps.Equal(got.Choices[0].Delta, tc.want) {
				t.Fatalf("choices=%v, want delta %v", got.Choices, tc.want)
			}
		})
	}
}
