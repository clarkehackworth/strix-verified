package protocol

import "encoding/json"

const Version = 3

var Capabilities = []string{
	"state-revisions",
	"collection-deltas",
	"structured-command-errors",
	"agents-collection",
	"action-approvals",
}

type Envelope struct {
	Version   int             `json:"version"`
	Type      string          `json:"type"`
	RequestID string          `json:"request_id,omitempty"`
	Payload   json.RawMessage `json:"payload"`
}

type Message struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Level string `json:"level"`
}

type Agent struct {
	ApprovalPending bool    `json:"approval_pending"`
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	ParentID        *string `json:"parent_id"`
	Status          string  `json:"status"`
	ErrorMessage    string  `json:"error_message"`
	// Latest prompt size and the model's input window; 0 until the first call.
	ContextTokens int64 `json:"context_tokens"`
	ContextWindow int64 `json:"context_window"`
	// How many times the agent's history has been compacted.
	Compactions int `json:"compactions"`
	// True while the agent's history is being summarised.
	Compacting bool `json:"compacting"`
	// Output tokens per second of decode time across the agent's calls; 0 until known.
	TokensPerSecond float64 `json:"tokens_per_second"`
	// True while the agent holds one of the STRIX_MAX_ACTIVE_AGENTS places.
	Active bool `json:"active"`
	// The agent's timer: seconds banked, and the epoch its current stint began
	// (0 while the timer stands still). The pair changes only with its status.
	ActiveSeconds float64 `json:"active_seconds"`
	ActiveSince   float64 `json:"active_since"`
}

// ProgressStage is one stage of the scan and how much of it is done (0..1).
type ProgressStage struct {
	Name     string  `json:"name"`
	Fraction float64 `json:"fraction"`
	Detail   string  `json:"detail"`
}

// ProgressTodo is one item of the root agent's plan.
type ProgressTodo struct {
	Title   string  `json:"title"`
	Status  string  `json:"status"`
	Seconds float64 `json:"seconds"`
}

// ProgressNotice says why the estimate just dropped.
type ProgressNotice struct {
	Text string `json:"text"`
}

// Progress is the run's computed progress. The percentage can go down when new
// work is found; Notice then explains the drop.
type Progress struct {
	Percent       float64         `json:"percent"`
	Indeterminate bool            `json:"indeterminate"`
	Label         string          `json:"label"`
	EtaSeconds    *float64        `json:"eta_seconds"`
	Notice        *ProgressNotice `json:"notice"`
	Stages        []ProgressStage `json:"stages"`
	Todos         []ProgressTodo  `json:"todos"`
	// Counts over the whole plan: Todos may be trimmed to fit the frame.
	TodoDone  int `json:"todo_done"`
	TodoTotal int `json:"todo_total"`
}

// Connection is one MCP connection the run may reach, as the backend projects
// it for the sidebar's MCP panel. Non-secret by construction: only the display
// name, how many tools the connection offers, and whether its live session has
// died (its reconnect-retry gave up). "In use" is not carried here; the client
// derives it from the connection-tagged tool-call events in the event stream.
type Connection struct {
	Name      string `json:"name"`
	ToolCount int    `json:"tool_count"`
	Dead      bool   `json:"dead"`
}

type Event struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	AgentID   string         `json:"agent_id"`
	Timestamp string         `json:"timestamp"`
	Version   int            `json:"version"`
	Data      map[string]any `json:"data"`
}

type Hello struct {
	Capabilities []string `json:"capabilities"`
}

// ModelRole is one configured model role: Main, Light, Validator, Dedupe, a
// per-agent-type override, or Fallback (model "none" when unset).
type ModelRole struct {
	Role  string `json:"role"`
	Model string `json:"model"`
	Note  string `json:"note"`
}

// ModelUsage is what the agents that ran on one model have used so far.
type ModelUsage struct {
	Model  string  `json:"model"`
	Agents int     `json:"agents"`
	Tokens int64   `json:"tokens"`
	Input  int64   `json:"input_tokens"`
	Cached int64   `json:"cached_tokens"`
	Output int64   `json:"output_tokens"`
	Cost   float64 `json:"cost"`
	// Output tokens per second of decode time across the model's calls; 0 until known.
	TokensPerSecond float64 `json:"tokens_per_second"`
}

// Models is the run's model picture: the configured roles and live usage per model.
type Models struct {
	Roles []ModelRole  `json:"roles"`
	Usage []ModelUsage `json:"usage"`
}

type Approval struct {
	ID        string `json:"approval_id"`
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name"`
	Tool      string `json:"tool"`
	Summary   string `json:"summary"`
	Truncated bool   `json:"truncated"`
	Risky     bool   `json:"risky"`
	Category  string `json:"category"`
	ExpiresAt string `json:"expires_at"`
}

type Snapshot struct {
	ApprovalOnTimeout    string           `json:"approval_on_timeout"`
	PendingApprovalCount int              `json:"pending_approval_count"`
	PendingApprovals     []Approval       `json:"pending_approvals"`
	SetupMode            bool             `json:"setup_mode"`
	ScanStarted          bool             `json:"scan_started"`
	ScanState            string           `json:"scan_state"`
	Targets              []string         `json:"targets"`
	TargetCount          int              `json:"target_count"`
	WorkingDir           string           `json:"working_dir"`
	PendingMount         string           `json:"pending_mount"`
	Instruction          string           `json:"instruction"`
	ScanMode             string           `json:"scan_mode"`
	MaxBudgetUSD         *float64         `json:"max_budget_usd"`
	MaxTurns             int              `json:"max_turns"`
	ScopeMode            string           `json:"scope_mode"`
	DiffBase             string           `json:"diff_base"`
	Model                string           `json:"model"`
	Models               Models           `json:"models"`
	CaidoURL             string           `json:"caido_url"`
	Messages             []Message        `json:"messages"`
	Agents               []Agent          `json:"-"`
	Events               []Event          `json:"-"`
	Vulnerabilities      []map[string]any `json:"-"`
	Usage                map[string]any   `json:"usage"`
	Subscription         bool             `json:"subscription"`
	Connections          []Connection     `json:"connections"`
	ViewerStatus         string           `json:"viewer_status"`
	ViewerURL            *string          `json:"viewer_url"`
	Error                *string          `json:"error"`
	ProjectionTruncated  bool             `json:"projection_truncated"`
	// Operator pause, and the scan's active seconds (pauses excluded) at send time.
	Paused         bool    `json:"paused"`
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	// Nil until the scan has computed its first estimate.
	Progress *Progress `json:"progress"`
}

type StateUpdate struct {
	Revision int      `json:"revision"`
	State    Snapshot `json:"state"`
}

type CollectionBootstrap struct {
	Collection string            `json:"collection"`
	Revision   int               `json:"revision"`
	Cursor     int               `json:"cursor"`
	NextCursor int               `json:"next_cursor"`
	Done       bool              `json:"done"`
	Items      []json.RawMessage `json:"items"`
}

type CollectionOperation struct {
	Op   string          `json:"op"`
	ID   string          `json:"id,omitempty"`
	Item json.RawMessage `json:"item"`
}

type CollectionDelta struct {
	Collection   string                `json:"collection"`
	BaseRevision int                   `json:"base_revision"`
	Revision     int                   `json:"revision"`
	Cursor       int                   `json:"cursor"`
	NextCursor   int                   `json:"next_cursor"`
	Done         bool                  `json:"done"`
	Operations   []CollectionOperation `json:"operations"`
}

type CommandError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

type CommandResult struct {
	OK      bool            `json:"ok"`
	Command string          `json:"command"`
	Result  json.RawMessage `json:"result"`
	Error   *CommandError   `json:"error"`
}
