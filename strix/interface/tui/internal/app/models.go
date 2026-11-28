package app

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/usestrix/strix/tui/internal/protocol"
)

// otherModels is every model in play besides the main one: each configured
// role's, and any an agent actually ran on, in first-seen order.
func (m Model) otherModels() []string {
	main := m.snapshot.Model
	seen := map[string]bool{main: true, "": true, "none": true}
	var out []string
	add := func(model string) {
		if !seen[model] {
			seen[model] = true
			out = append(out, model)
		}
	}
	for _, role := range m.snapshot.Models.Roles {
		add(role.Model)
	}
	for _, usage := range m.snapshot.Models.Usage {
		add(usage.Model)
	}
	return out
}

// fallbackAgents is how many agents have run on the fallback model, which only
// happens after the provider refused them. Zero when another role uses that
// model too, since its agents would be counted as well.
func (m Model) fallbackAgents() int {
	fallback := ""
	for _, role := range m.snapshot.Models.Roles {
		if role.Role == "Fallback" && role.Model != "none" {
			fallback = role.Model
		}
	}
	if fallback == "" || fallback == m.snapshot.Model {
		return 0
	}
	// Agents on a model another role also uses cannot be told apart from it.
	for _, role := range m.snapshot.Models.Roles {
		if role.Role != "Fallback" && role.Model == fallback {
			return 0
		}
	}
	for _, usage := range m.snapshot.Models.Usage {
		if usage.Model == fallback {
			return usage.Agents
		}
	}
	return 0
}

// modelsSummary is the stats box's second line: how many other models are in
// play, whether the fallback has had to step in, and how to see the detail.
func (m Model) modelsSummary() string {
	dimStyle := lipgloss.NewStyle().Foreground(dim)
	var parts []string
	if others := len(m.otherModels()); others > 0 {
		parts = append(parts, dimStyle.Render(fmt.Sprintf("+%d more", others)))
	}
	if n := m.fallbackAgents(); n > 0 {
		parts = append(parts, lipgloss.NewStyle().Foreground(amber).Render(fmt.Sprintf("fallback ×%d", n)))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(append(parts, dimStyle.Render("F2")), dimStyle.Render(" · "))
}

// modelsView is the F2 popup: every configured role, then what each model has
// used so far in this run.
func (m Model) modelsView() string {
	width := min(96, max(40, m.width-6))
	inner := width - 6 // border and padding
	bold := lipgloss.NewStyle().Bold(true).Foreground(white)
	dimStyle := lipgloss.NewStyle().Foreground(dim)
	text := lipgloss.NewStyle().Foreground(textColor)
	heading := func(s string) string { return lipgloss.NewStyle().Bold(true).Foreground(green).Render(s) }

	var b strings.Builder
	b.WriteString(heading("Configured"))
	b.WriteString("\n")
	roles := m.snapshot.Models.Roles
	if len(roles) == 0 && m.snapshot.Model != "" {
		roles = append(roles, protocol.ModelRole{Role: "Main", Model: m.snapshot.Model})
	}
	roleWidth := 10
	for _, role := range roles {
		roleWidth = max(roleWidth, lipgloss.Width(role.Role))
	}
	roleWidth = min(roleWidth, inner/3)
	for _, role := range roles {
		model := text.Render(role.Model)
		if role.Model == "none" {
			model = dimStyle.Render("none")
		}
		line := bold.Render(padRight(truncate(role.Role, roleWidth), roleWidth)) + "  " + model
		if role.Note != "" {
			line += dimStyle.Render("  " + role.Note)
		}
		b.WriteString(truncate(line, inner) + "\n")
	}

	b.WriteString("\n" + heading("Used this run") + "\n")
	usage := m.snapshot.Models.Usage
	if len(usage) == 0 {
		b.WriteString(dimStyle.Render("Nothing yet.") + "\n")
	} else {
		numbers := 60 // agents, input, cached, output, total, tok/s, cost: widths 6, 5×8 and 8 plus six spaces
		modelWidth := max(10, inner-numbers)
		header := padRight("Model", modelWidth) + fmt.Sprintf("%6s %8s %8s %8s %8s %8s %8s", "agents", "input", "cached", "output", "total", "tok/s", "cost")
		b.WriteString(dimStyle.Render(truncate(header, inner)) + "\n")
		for _, row := range usage {
			cost := "—"
			if !m.snapshot.Subscription {
				cost = fmt.Sprintf("$%.2f", row.Cost)
			}
			speed := "—"
			if row.TokensPerSecond > 0 {
				speed = fmt.Sprintf("%.0f", row.TokensPerSecond)
			}
			line := text.Render(padRight(truncate(row.Model, modelWidth-1), modelWidth)) +
				text.Render(fmt.Sprintf("%6d %8s %8s %8s %8s %8s %8s", row.Agents, formatCount(row.Input),
					formatCount(row.Cached), formatCount(row.Output), formatCount(row.Tokens), speed, cost))
			b.WriteString(truncate(line, inner) + "\n")
		}
	}
	b.WriteString("\n" + dimStyle.Render("Any key or click to close"))

	title := lipgloss.NewStyle().Bold(true).Foreground(green).Width(inner).Align(lipgloss.Center).Render("Models")
	return lipgloss.NewStyle().Width(width-2).Border(lipgloss.RoundedBorder()).BorderForeground(green).
		Background(black).Padding(1, 2).Render(title + "\n\n" + b.String())
}

func padRight(s string, width int) string {
	return s + strings.Repeat(" ", max(0, width-lipgloss.Width(s)))
}
