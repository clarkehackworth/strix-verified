package app

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/usestrix/strix/tui/internal/protocol"
)

func modelsSnapshot() protocol.Snapshot {
	return protocol.Snapshot{
		Model:  "opus-5-5",
		Agents: []protocol.Agent{{ID: "root", Name: "Root", Status: "running"}},
		Models: protocol.Models{
			Roles: []protocol.ModelRole{
				{Role: "Main", Model: "opus-5-5", Note: "testing and the root agent"},
				{Role: "Validator", Model: "opus-5-5", Note: "1 per finding"},
				{Role: "Dedupe", Model: "haiku-4-5", Note: "duplicate checks"},
				{Role: "Agent: vulnerabilities", Model: "opus-4-8", Note: "STRIX_AGENT_MODELS"},
				{Role: "Fallback", Model: "sonnet-4-6", Note: "takes over an agent the provider refuses"},
			},
			Usage: []protocol.ModelUsage{
				{Model: "opus-5-5", Agents: 12, Tokens: 40_000_000, Cost: 120.5},
				{Model: "opus-4-8", Agents: 3, Tokens: 9_000_000, Cost: 10},
				{Model: "sonnet-4-6", Agents: 2, Tokens: 50_000, Cost: 0.2},
			},
		},
	}
}

func TestStatsViewSummarisesOtherModels(t *testing.T) {
	model := New(nil)
	model.snapshot = modelsSnapshot()
	stats := ansi.Strip(model.statsView())
	if !strings.Contains(stats, "opus-5-5\n+3 more · fallback ×2 · F2") {
		t.Fatalf("stats missing the models summary: %q", stats)
	}

	// A fallback model that also has another role: its agents are not all fallbacks.
	shared := modelsSnapshot()
	shared.Models.Roles[2].Model = "sonnet-4-6"
	model.snapshot = shared
	if stats := ansi.Strip(model.statsView()); strings.Contains(stats, "fallback") {
		t.Fatalf("a shared fallback model must not be counted: %q", stats)
	}

	// One model and no fallback: nothing extra to say.
	model.snapshot = protocol.Snapshot{Model: "opus-5-5"}
	if stats := ansi.Strip(model.statsView()); strings.Contains(stats, "F2") {
		t.Fatalf("a single-model run should not show the summary: %q", stats)
	}
}

func TestModelsPopupListsRolesAndUsage(t *testing.T) {
	model := New(nil)
	model.width, model.height = 130, 40
	model.snapshot = modelsSnapshot()
	view := ansi.Strip(model.modelsView())
	for _, want := range []string{
		"Configured", "Agent: vulnerabilities", "opus-4-8", "Fallback", "sonnet-4-6",
		"Used this run", "40.0M", "$120.50",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("models popup missing %q:\n%s", want, view)
		}
	}
	for _, line := range strings.Split(view, "\n") {
		if w := ansi.StringWidth(line); w > model.width {
			t.Fatalf("popup line is %d wide, wider than the terminal: %q", w, line)
		}
	}
}

func TestF2AndClickingTheStatsBoxOpenTheModelsPopup(t *testing.T) {
	model := New(nil)
	model.width, model.height = 130, 40
	model.showSplash = false
	model.ready = true
	model.snapshot = modelsSnapshot()
	model.resizeViewport()

	next, _ := model.updateMain(tea.KeyMsg{Type: tea.KeyF2})
	model = next.(Model)
	if model.modal != modalModels {
		t.Fatalf("F2 did not open the models popup")
	}
	next, _ = model.updateModal(tea.KeyMsg{Type: tea.KeyEsc})
	model = next.(Model)
	if model.modal != modalNone {
		t.Fatalf("a key did not close the models popup")
	}

	top := model.panelTop(panelStats)
	_, _, chatWidth, _ := model.layout()
	click := tea.MouseMsg{X: chatWidth + 4, Y: top + 1, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}
	next, _ = model.updateMouse(click)
	model = next.(Model)
	if model.modal != modalModels {
		t.Fatalf("clicking the stats box did not open the models popup")
	}
	if !strings.Contains(ansi.Strip(model.View()), "Used this run") {
		t.Fatalf("the popup is not drawn")
	}
	next, _ = model.updateMouse(click)
	if next.(Model).modal != modalNone {
		t.Fatalf("a click did not close the models popup")
	}
}
