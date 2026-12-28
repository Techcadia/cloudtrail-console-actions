package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type appCall struct {
	path, auth string
	body       map[string]any
}

func appServer(t *testing.T, replies ...string) (*SlackApp, *[]appCall) {
	t.Helper()
	var calls []appCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		json.Unmarshal(raw, &body)
		calls = append(calls, appCall{r.URL.Path, r.Header.Get("Authorization"), body})
		reply := replies[min(len(calls), len(replies))-1]
		if reply == "429" {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return &SlackApp{
		Token:      "xoxb-test",
		Channel:    "#cloudtrail",
		HTTPClient: srv.Client(),
		LookupEnv:  func(string) (string, bool) { return "", false },
		BaseURL:    srv.URL,
	}, &calls
}

func TestSlackAppPostThenEdit(t *testing.T) {
	s, calls := appServer(t,
		`{"ok":true,"channel":"C123","ts":"1700000000.000100"}`,
		`{"ok":true,"channel":"C123","ts":"1700000000.000100"}`)

	ref, err := s.Post(context.Background(), group(1))
	if err != nil || ref != "C123 1700000000.000100" {
		t.Fatalf("Post = %q, %v", ref, err)
	}
	g := group(401)
	g.Status, g.Reported = "summary", 1
	if err := s.Edit(context.Background(), ref, g); err != nil {
		t.Fatal(err)
	}

	post, edit := (*calls)[0], (*calls)[1]
	if post.path != "/chat.postMessage" || post.auth != "Bearer xoxb-test" || post.body["channel"] != "#cloudtrail" {
		t.Errorf("post = %+v", post)
	}
	if edit.path != "/chat.update" || edit.body["channel"] != "C123" || edit.body["ts"] != "1700000000.000100" {
		t.Errorf("edit = %+v", edit)
	}
	if post.body["unfurl_links"] != false || post.body["unfurl_media"] != false {
		t.Errorf("post must disable unfurling: %+v", post.body)
	}
	if _, ok := edit.body["unfurl_links"]; ok {
		t.Errorf("chat.update does not take unfurl_links: %+v", edit.body)
	}
	text := edit.body["text"].(string)
	if !strings.Contains(text, "401x *PutUserPolicy*") || strings.Contains(text, "since first alert") {
		t.Errorf("edited text = %q", text)
	}
}

func TestSlackAppSummaryPost(t *testing.T) {
	s, calls := appServer(t, `{"ok":true,"channel":"C123","ts":"1.2"}`)
	g := group(401)
	g.Status, g.Reported = "summary", 1
	if _, err := s.Post(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if text := (*calls)[0].body["text"].(string); !strings.Contains(text, "(+400 since first alert)") {
		t.Errorf("summary post text = %q", text)
	}
}

func TestSlackAppErrors(t *testing.T) {
	s, calls := appServer(t, "429", `{"ok":false,"error":"channel_not_found"}`)
	if _, err := s.Post(context.Background(), group(1)); err == nil || !strings.Contains(err.Error(), "channel_not_found") {
		t.Fatalf("err = %v, want channel_not_found after a retried 429", err)
	}
	if len(*calls) != 2 {
		t.Errorf("calls = %d, want 2", len(*calls))
	}
	if err := s.Edit(context.Background(), "no-space", group(1)); err == nil {
		t.Error("malformed reference accepted")
	}
}
