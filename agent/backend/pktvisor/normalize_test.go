package pktvisor

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStripPktvisorPrefix_NoBrackets(t *testing.T) {
	rest, _, found := stripPktvisorPrefix("hello world")
	assert.Equal(t, "hello world", rest)
	assert.False(t, found)
}

func TestStripPktvisorPrefix_SingleBracket(t *testing.T) {
	rest, level, found := stripPktvisorPrefix("[INFO] hello")
	assert.Equal(t, "hello", rest)
	assert.True(t, found)
	assert.Equal(t, slog.LevelInfo, level)
}

func TestStripPktvisorPrefix_MultipleBrackets(t *testing.T) {
	rest, level, found := stripPktvisorPrefix("[2024-01-01] [INFO] hello")
	assert.Equal(t, "hello", rest)
	assert.True(t, found)
	assert.Equal(t, slog.LevelInfo, level)
}

func TestStripPktvisorPrefix_UnclosedBracket(t *testing.T) {
	rest, _, found := stripPktvisorPrefix("[unclosed")
	assert.Equal(t, "[unclosed", rest)
	assert.False(t, found)
}

func TestStripPktvisorPrefix_Empty(t *testing.T) {
	rest, _, found := stripPktvisorPrefix("")
	assert.Equal(t, "", rest)
	assert.False(t, found)
}

func TestParsePktvisorEntity_Tap(t *testing.T) {
	entity, name, rest, ok := parsePktvisorEntity("tap [default]: some message")
	assert.True(t, ok)
	assert.Equal(t, "tap", entity)
	assert.Equal(t, "default", name)
	assert.Equal(t, "some message", rest)
}

func TestParsePktvisorEntity_Policy(t *testing.T) {
	entity, name, rest, ok := parsePktvisorEntity("policy [my-policy]: applied")
	assert.True(t, ok)
	assert.Equal(t, "policy", entity)
	assert.Equal(t, "my-policy", name)
	assert.Equal(t, "applied", rest)
}

func TestParsePktvisorEntity_NoMatch(t *testing.T) {
	_, _, _, ok := parsePktvisorEntity("plain message")
	assert.False(t, ok)
}

func TestParsePktvisorEntity_EmptyName(t *testing.T) {
	_, _, _, ok := parsePktvisorEntity("tap []: message")
	assert.False(t, ok)
}

func TestParsePktvisorEntity_UnclosedBracket(t *testing.T) {
	_, _, _, ok := parsePktvisorEntity("tap [unclosed")
	assert.False(t, ok)
}

func TestParsePktvisorEntity_NoRest(t *testing.T) {
	entity, name, rest, ok := parsePktvisorEntity("tap [default]")
	assert.True(t, ok)
	assert.Equal(t, "tap", entity)
	assert.Equal(t, "default", name)
	assert.Equal(t, "", rest)
}

func TestNormalizePktvisorLine_Empty(t *testing.T) {
	msg, attrs, _ := normalizePktvisorLine("", slog.LevelInfo)
	assert.Equal(t, "", msg)
	assert.Nil(t, attrs)
}

func TestNormalizePktvisorLine_PlainMessage(t *testing.T) {
	msg, attrs, _ := normalizePktvisorLine("  hello world  ", slog.LevelInfo)
	assert.Equal(t, "hello world", msg)
	assert.Empty(t, attrs)
}

func TestNormalizePktvisorLine_WithBracketPrefix(t *testing.T) {
	msg, attrs, _ := normalizePktvisorLine("[INFO] hello world", slog.LevelInfo)
	assert.Equal(t, "hello world", msg)
	assert.Empty(t, attrs)
}

func TestNormalizePktvisorLine_TapEntity(t *testing.T) {
	msg, attrs, _ := normalizePktvisorLine("tap [default]: started", slog.LevelInfo)
	assert.NotEmpty(t, msg)
	assert.Len(t, attrs, 1)
	assert.Equal(t, "tap", attrs[0].Key)
	assert.Equal(t, "default", attrs[0].Value.String())
}

func TestNormalizePktvisorLine_PolicyEntity(t *testing.T) {
	msg, attrs, _ := normalizePktvisorLine("policy [my-policy]: applied", slog.LevelInfo)
	assert.NotEmpty(t, msg)
	assert.Len(t, attrs, 1)
	assert.Equal(t, "policy", attrs[0].Key)
}

func TestNormalizePktvisorLine_EntityNoRest(t *testing.T) {
	msg, attrs, _ := normalizePktvisorLine("tap [default]", slog.LevelInfo)
	assert.Equal(t, "tap", msg)
	assert.Len(t, attrs, 1)
}

func TestNormalizePktvisorLine_KeepsSpdlogLevel(t *testing.T) {
	for _, tc := range []struct {
		line     string
		fallback slog.Level
		want     slog.Level
	}{
		{"[2026-12-04 18:05:36.809] [visor] [trace] polling", slog.LevelInfo, slog.LevelDebug},
		{"[2026-12-04 18:05:36.809] [visor] [debug] polling", slog.LevelInfo, slog.LevelDebug},
		{"[2026-12-04 18:05:36.809] [visor] [info] policy [p1]: applied", slog.LevelInfo, slog.LevelInfo},
		{"[2026-12-04 18:05:36.809] [visor] [warning] tap [t1]: no packets", slog.LevelInfo, slog.LevelWarn},
		{"[2026-12-04 18:05:36.809] [visor] [error] policy [p1]: failed", slog.LevelInfo, slog.LevelError},
		{"[2026-12-04 18:05:36.809] [visor] [critical] out of memory", slog.LevelInfo, slog.LevelError},
		{"[2026-12-04 18:05:36.809] [visor] [info] started on stderr", slog.LevelError, slog.LevelInfo},
		{"untagged stdout line", slog.LevelInfo, slog.LevelInfo},
		{"untagged stderr line", slog.LevelError, slog.LevelError},
		{"[2026-12-04 18:05:36.809] [visor] no level group", slog.LevelInfo, slog.LevelInfo},
		{"[2026-12-04 18:05:36.809] [visor] [info] [error] x", slog.LevelInfo, slog.LevelInfo},
	} {
		_, _, level := normalizePktvisorLine(tc.line, tc.fallback)
		assert.Equal(t, tc.want, level, tc.line)
	}
}

func TestNormalizePktvisorLine_SuccessfulRequestsAtDebug(t *testing.T) {
	const prefix = "[2026-12-04 18:05:36.809] [visor] "
	for _, tc := range []struct {
		line    string
		wantMsg string
		want    slog.Level
	}{
		{"[info] REQUEST: GET /api/v1/metrics/app 200", "REQUEST: GET /api/v1/metrics/app 200", slog.LevelDebug},
		{"[info] REQUEST: POST /api/v1/policies 201", "REQUEST: POST /api/v1/policies 201", slog.LevelDebug},
		{"[info] REQUEST: DELETE /api/v1/taps/t1 204", "REQUEST: DELETE /api/v1/taps/t1 204", slog.LevelDebug},
		{"[info] REQUEST: GET /api/v1/policies 304", "REQUEST: GET /api/v1/policies 304", slog.LevelInfo},
		{"[info] REQUEST: POST /api/v1/policies 400", "REQUEST: POST /api/v1/policies 400", slog.LevelInfo},
		{"[info] REQUEST: GET /api/v1/metrics/app 500", "REQUEST: GET /api/v1/metrics/app 500", slog.LevelInfo},
		{"[info] REQUEST: GET /api/v1/metrics/app", "REQUEST: GET /api/v1/metrics/app", slog.LevelInfo},
		{"[warning] REQUEST: GET /api/v1/metrics/app 200", "REQUEST: GET /api/v1/metrics/app 200", slog.LevelWarn},
		{"[info] policy [p1]: REQUEST: GET /x 200", "policy REQUEST: GET /x 200", slog.LevelInfo},
	} {
		msg, _, level := normalizePktvisorLine(prefix+tc.line, slog.LevelInfo)
		assert.Equal(t, tc.want, level, tc.line)
		assert.Equal(t, tc.wantMsg, msg, tc.line)
	}
}

func TestLogLineAdapter_HidesSuccessfulRequestsBelowDebug(t *testing.T) {
	logLines := func(level slog.Level) []string {
		var out bytes.Buffer
		p := &pktvisorBackend{logger: slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: level}))}
		ctx := context.Background()
		p.logLineAdapter(ctx, "[2026-12-04 18:05:36.809] [visor] [info] REQUEST: GET /api/v1/metrics/app 200", false)
		p.logLineAdapter(ctx, "[2026-12-04 18:05:36.809] [visor] [warning] policy [p1]: no input", false)
		p.logLineAdapter(ctx, "crash handler failed to start", true)
		return strings.Split(strings.TrimSpace(out.String()), "\n")
	}

	lines := logLines(slog.LevelInfo)
	require.Len(t, lines, 2, "the request line stays below INFO")
	assert.Contains(t, lines[0], "level=WARN")
	assert.Contains(t, lines[0], "policy=p1")
	assert.Contains(t, lines[1], "level=ERROR")

	lines = logLines(slog.LevelDebug)
	require.Len(t, lines, 3)
	assert.Contains(t, lines[0], "level=DEBUG")
	assert.Contains(t, lines[0], `msg="REQUEST: GET /api/v1/metrics/app 200"`)
}
