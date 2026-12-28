package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/collector"
	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/notify"
)

func TestBuildSlackPicksAppOverWebhook(t *testing.T) {
	for _, tc := range []struct {
		token, webhook, channel, want string
		wantErr                       bool
	}{
		{token: "xoxb-1", webhook: "https://hooks.slack.com/x", channel: "C1", want: "app"},
		{webhook: "https://hooks.slack.com/x", want: "webhook"},
		{want: "none"},
		{token: "xoxb-1", wantErr: true}, // the App needs a channel
	} {
		t.Setenv("SLACK_BOT_TOKEN", tc.token)
		t.Setenv("SLACK_WEBHOOK", tc.webhook)
		t.Setenv("SLACK_CHANNEL", tc.channel)
		n, kind, _, err := buildSlack()
		if tc.wantErr {
			if err == nil {
				t.Errorf("%+v: want an error", tc)
			}
			continue
		}
		if err != nil || kind != tc.want {
			t.Errorf("%+v: kind = %q, err = %v", tc, kind, err)
		}
		if (kind == "none") != (n == nil) {
			t.Errorf("%+v: notifier = %v", tc, n)
		}
	}
}

type posts struct{ n int }

func (p *posts) Post(context.Context, *collector.Group) (string, error) { p.n++; return "C1 1.2", nil }
func (p *posts) Edit(context.Context, string, *collector.Group) error   { return nil }

// Without a dedupe table both Slack paths alert per group, as before.
func TestAlertEachWithoutDedupeTable(t *testing.T) {
	var buf bytes.Buffer
	logSink := &notify.LogSink{Logger: slog.New(slog.NewJSONHandler(&buf, nil))}
	p := &posts{}
	alert := alertEach(slog.New(slog.NewTextHandler(io.Discard, nil)), logSink, p)
	alert(context.Background(), &collector.Group{Count: 2})
	alert(context.Background(), &collector.Group{Count: 1})
	if p.n != 2 {
		t.Errorf("posts = %d, want 2", p.n)
	}
	if bytes.Count(buf.Bytes(), []byte(`"msg":"Event"`)) != 2 || bytes.Contains(buf.Bytes(), []byte(`"dedupe"`)) {
		t.Errorf("want two untagged Event lines:\n%s", buf.String())
	}

	alertEach(slog.New(slog.NewTextHandler(io.Discard, nil)), logSink, nil)(context.Background(), &collector.Group{Count: 1})
}
