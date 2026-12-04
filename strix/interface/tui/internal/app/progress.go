package app

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/usestrix/strix/tui/internal/protocol"
	"github.com/usestrix/strix/tui/internal/render"
)

// progressBoxRows is what the progress block adds to the targets box: the bar
// and the line under it (run timer, time left, who is working).
const progressBoxRows = 2

// runElapsed is the run's active time: the backend's figure plus the time since
// it was sent, while the scan is running.
func (m Model) runElapsed() time.Duration {
	elapsed := time.Duration(m.snapshot.ElapsedSeconds * float64(time.Second))
	if m.snapshot.ScanState == "running" && !m.snapshot.Paused && !m.snapshotAt.IsZero() {
		elapsed += time.Since(m.snapshotAt)
	}
	return elapsed
}

// agentElapsed is the agent's own timer. ActiveSince is set only while it runs,
// so a paused or finished agent's timer stands still.
func agentElapsed(agent protocol.Agent, now time.Time) time.Duration {
	seconds := agent.ActiveSeconds
	if agent.ActiveSince > 0 {
		seconds += math.Max(0, float64(now.UnixMilli())/1000-agent.ActiveSince)
	}
	return time.Duration(seconds * float64(time.Second))
}

func formatETA(seconds float64) string {
	minutes := int(math.Round(seconds / 60))
	switch {
	case minutes < 1:
		return "<1m left"
	case minutes < 60:
		return fmt.Sprintf("~%dm left", minutes)
	default:
		return fmt.Sprintf("~%dh %02dm left", minutes/60, minutes%60)
	}
}

func percentText(p *protocol.Progress) string {
	if p.Indeterminate {
		return "…"
	}
	return fmt.Sprintf("%.0f%%", p.Percent)
}

// progressRows is the run's progress for the bottom of the targets box: the bar
// with its percentage, then the run timer, the time left and who is working.
// While a drop is being explained, the reason takes the place of the latter two.
func (m Model) progressRows(width int) []string {
	p := m.snapshot.Progress
	if p == nil || !m.snapshot.ScanStarted {
		return nil
	}
	pct := " " + percentText(p)
	barWidth := max(1, width-lipgloss.Width(pct))
	filled := 0
	if !p.Indeterminate {
		filled = min(barWidth, int(float64(barWidth)*p.Percent/100))
	}
	bar := render.Col(green).Render(strings.Repeat("━", filled)) +
		render.Col(dark).Render(strings.Repeat("━", barWidth-filled)) +
		render.Col(white).Render(pct)

	parts := []string{"⏱ " + formatClock(m.runElapsed())}
	if p.Notice != nil && p.Notice.Text != "" {
		reason := p.Notice.Text
		if i := strings.Index(reason, ": "); i >= 0 {
			reason = reason[i+2:]
		}
		return []string{bar, truncate(render.Col(mid).Render(parts[0])+render.Col(amber).Render(" ↓ "+reason), max(1, width))}
	}
	if p.EtaSeconds != nil {
		parts = append(parts, formatETA(*p.EtaSeconds))
	}
	if p.Label != "" {
		parts = append(parts, p.Label)
	}
	return []string{bar, truncate(render.Col(mid).Render(strings.Join(parts, " · ")), max(1, width))}
}

// progressInBox reports whether the targets box is showing the progress block.
// When it is not (no targets, a short terminal, the sidebar hidden), the status
// row carries the percentage and the run timer instead.
func (m Model) progressInBox() bool {
	showSidebar, _, _, _ := m.layout()
	return showSidebar && m.snapshot.Progress != nil && m.targetsBoxHeight()-2 >= 2+progressBoxRows
}

func (m Model) planAvailable() bool {
	return m.snapshot.Progress != nil
}

func (m Model) showingPlan() bool {
	return m.planTab && m.planAvailable()
}

// planCounts is the root agent's todos: how many are done, and how many there are.
func (m Model) planCounts() (done, total int) {
	if m.snapshot.Progress == nil {
		return 0, 0
	}
	if p := m.snapshot.Progress; p.TodoTotal > 0 {
		return p.TodoDone, p.TodoTotal
	}
	for _, todo := range m.snapshot.Progress.Todos {
		if todo.Status == "done" {
			done++
		}
	}
	return done, len(m.snapshot.Progress.Todos)
}

// planTabLabel is the Plan tab's title, with the todo count when the header has
// room for it beside the Agents title.
func (m Model) planTabLabel() string {
	done, total := m.planCounts()
	if total == 0 {
		return "Plan"
	}
	full := fmt.Sprintf("Plan %d/%d", done, total)
	_, sidebarWidth, _, _ := m.layout()
	room := sidebarWidth - 4 - lipgloss.Width(m.panelTitle(panelAgents)) - 3
	if m.panelControls() {
		room -= 4
	}
	if lipgloss.Width(full) > room {
		return "Plan"
	}
	return full
}

var planTodoMarkers = map[string]string{"pending": "[ ]", "in_progress": "[~]", "done": "[•]"}

// planRows is the Plan tab: each stage with how much of it is done (several can
// be part-done at once: validation runs while testing is still open), then the
// root agent's own todos.
func (m Model) planRows(width int) []string {
	p := m.snapshot.Progress
	if p == nil {
		return nil
	}
	var rows []string
	for _, stage := range p.Stages {
		glyph, color := "○", dim
		switch {
		case stage.Fraction >= 1:
			glyph, color = "✓", green
		case stage.Fraction > 0:
			glyph, color = "◐", white
		}
		pct := fmt.Sprintf("%3.0f%%", stage.Fraction*100)
		name := truncate(strings.ReplaceAll(stage.Name, "_", " "), max(1, width-2-len(pct)-1))
		gap := max(1, width-2-lipgloss.Width(name)-len(pct))
		rows = append(rows, render.Col(color).Render(glyph+" "+name)+strings.Repeat(" ", gap)+render.Col(mid).Render(pct))
		if stage.Detail == "" {
			continue
		}
		for _, part := range strings.Split(stage.Detail, " · ") {
			rows = append(rows, "  "+render.Dim().Render(truncate(part, max(1, width-2))))
		}
	}
	rows = append(rows, "")
	if len(p.Todos) == 0 {
		return append(rows, render.Dim().Render("No todos yet"))
	}
	for _, todo := range p.Todos {
		marker := planTodoMarkers[todo.Status]
		if marker == "" {
			marker = "[ ]"
		}
		color := white
		if todo.Status == "done" {
			color = dim
		}
		title := todo.Title
		if todo.Seconds > 0 {
			title += " " + formatClock(time.Duration(todo.Seconds*float64(time.Second)))
		}
		for i, line := range strings.Split(wrapBlock(title, max(1, width-4)), "\n") {
			lead := marker + " "
			if i > 0 {
				lead = "    "
			}
			rows = append(rows, render.Col(color).Render(lead+line))
		}
	}
	return rows
}

func (m Model) planView(width, height int) string {
	rows := m.planRows(width)
	start := windowStart(m.planOffset, len(rows), height)
	return strings.Join(rows[start:min(len(rows), start+height)], "\n")
}

func (m *Model) scrollPlan(delta int) {
	total := len(m.planRows(max(1, m.sidebarInnerWidth()-1)))
	m.planOffset = min(max(0, total-m.agentPageSize()), max(0, m.planOffset+delta))
}

// agentsTabAt maps a click on the Agents panel's header row to the tab under it:
// 0 for Agents, 1 for Plan, -1 for neither.
func (m Model) agentsTabAt(x int) int {
	if !m.planAvailable() {
		return -1
	}
	_, sidebarWidth, _, _ := m.layout()
	col := x - (m.width - sidebarWidth) - 2
	if m.panelControls() {
		col -= 2
	}
	agents := lipgloss.Width(m.panelTitle(panelAgents))
	plan := lipgloss.Width(m.planTabLabel())
	switch {
	case col >= 0 && col < agents:
		return 0
	case col > agents && col < agents+3+plan:
		return 1
	}
	return -1
}
