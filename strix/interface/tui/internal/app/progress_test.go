package app

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/usestrix/strix/tui/internal/protocol"
)

func progressModel(t *testing.T) Model {
	t.Helper()
	m := panelsModel(t)
	eta := 1500.0
	m.snapshot.ScanStarted = true
	m.snapshot.ScanState = "running"
	m.snapshot.ElapsedSeconds = 3731
	m.snapshot.Targets = []string{"https://example.com"}
	m.snapshot.TargetCount = 1
	m.snapshot.Progress = &protocol.Progress{
		Percent:    42,
		Label:      "6 agents",
		EtaSeconds: &eta,
		Stages: []protocol.ProgressStage{
			{Name: "recon", Fraction: 1, Detail: "40/40 endpoints verified"},
			{Name: "testing", Fraction: 0.5, Detail: "34/52 checks · 3 follow-ups"},
			{Name: "report"},
		},
		Todos: []protocol.ProgressTodo{
			{Title: "Probe admin routes", Status: "in_progress", Seconds: 65},
			{Title: "Map the API", Status: "done"},
		},
	}
	m.resizeViewport()
	return m
}

func TestProgressClosesTheTargetsBox(t *testing.T) {
	m := progressModel(t)
	_, sidebarWidth, _, _ := m.layout()
	rows := strings.Split(ansi.Strip(m.sidebarView(sidebarWidth, m.height)), "\n")
	if len(rows) != m.height {
		t.Fatalf("sidebar renders %d rows, want %d", len(rows), m.height)
	}
	top := m.viewerHeight()
	if !strings.Contains(rows[top+3], "━") || !strings.Contains(rows[top+3], "42%") {
		t.Fatalf("no bar under the target:\n%s", strings.Join(rows, "\n"))
	}
	for _, want := range []string{"⏱ 1:02:1", "~25m left"} {
		if !strings.Contains(rows[top+4], want) {
			t.Fatalf("timer row missing %q: %q", want, rows[top+4])
		}
	}
	if !m.progressInBox() || strings.Contains(ansi.Strip(m.scanClock()), "run ") {
		t.Fatal("the status row repeats the run's progress while the box shows it")
	}
}

func TestProgressDropSaysWhy(t *testing.T) {
	m := progressModel(t)
	m.snapshot.Progress.Notice = &protocol.ProgressNotice{Text: "Progress 48% → 42%: 14 new endpoint(s)"}
	if row := ansi.Strip(m.progressRows(60)[1]); !strings.Contains(row, "↓ 14 new endpoint(s)") {
		t.Fatalf("drop not explained: %q", row)
	}
}

func TestProgressFallsBackToTheStatusRow(t *testing.T) {
	m := progressModel(t)
	m.snapshot.Targets, m.snapshot.TargetCount = nil, 0
	m.resizeViewport()
	if got := ansi.Strip(m.scanClock()); !strings.Contains(got, "run 42% 1:02:1") {
		t.Fatalf("status row has no run progress: %q", got)
	}
}

func TestAgentTimerTicksOnlyWhileTheAgentRuns(t *testing.T) {
	now := time.Unix(2000, 0)
	parked := protocol.Agent{ActiveSeconds: 90}
	running := protocol.Agent{ActiveSeconds: 90, ActiveSince: 1970}
	if got := agentElapsed(parked, now); got != 90*time.Second {
		t.Fatalf("parked agent's timer moved: %v", got)
	}
	if got := agentElapsed(running, now); got != 120*time.Second {
		t.Fatalf("running agent's timer = %v, want 2m", got)
	}
}

func TestPlanTabShowsStagesAndTodos(t *testing.T) {
	m := progressModel(t)
	rect := panelRectOf(t, m, panelAgents)
	_, sidebarWidth, _, _ := m.layout()
	header := func() string {
		return strings.Split(ansi.Strip(m.sidebarView(sidebarWidth, m.height)), "\n")[rect.top+1]
	}
	if !strings.Contains(header(), "│ Plan") {
		t.Fatalf("no plan tab in the header: %q", header())
	}
	planX := m.width - sidebarWidth + 2 + strings.Index(header(), "Plan") - strings.Index(header(), "Agents")
	if m.panelControls() {
		planX += 2
	}
	if !m.clickPanel(rect, planX, rect.top+1) || !m.planTab {
		t.Fatal("clicking the Plan label did not open the plan")
	}
	if body := ansi.Strip(m.sidebarView(sidebarWidth, m.height)); !strings.Contains(body, "✓ recon") {
		t.Fatalf("the panel is not showing the plan:\n%s", body)
	}
	body := ansi.Strip(strings.Join(m.planRows(40), "\n"))
	for _, want := range []string{"✓ recon", "◐ testing", "34/52 checks", "○ report", "[~] Probe admin routes", "[•] Map the API"} {
		if !strings.Contains(body, want) {
			t.Fatalf("plan missing %q:\n%s", want, body)
		}
	}
	if !m.clickPanel(rect, m.width-sidebarWidth+5, rect.top+1) || m.planTab {
		t.Fatal("clicking the Agents label did not return to the tree")
	}
}

func TestPlanCountsCoverTheWholePlanWhenTheListIsTrimmed(t *testing.T) {
	m := progressModel(t)
	m.snapshot.Progress.Todos = []protocol.ProgressTodo{{Title: "open", Status: "pending"}}
	m.snapshot.Progress.TodoDone, m.snapshot.Progress.TodoTotal = 4, 14
	if done, total := m.planCounts(); done != 4 || total != 14 {
		t.Fatalf("plan counts %d/%d, want 4/14", done, total)
	}
}
