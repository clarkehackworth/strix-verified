/**
 * The scan's computed progress (run.json's `progress`, refreshed every few
 * seconds while a scan runs): the bar with the run timer and time left, and the
 * plan — each stage's completed share plus the root agent's todos.
 *
 * The percentage can go down when new work is found; `notice` says why.
 */

export interface ProgressStage {
  name: string;
  fraction: number;
  detail: string;
  seconds: number;
}

export interface ProgressTodo {
  title: string;
  status: string;
  seconds: number;
}

export interface ScanProgressData {
  percent: number;
  indeterminate: boolean;
  label: string;
  eta_seconds: number | null;
  notice: { text: string } | null;
  stages: ProgressStage[];
  todos: ProgressTodo[];
  run_seconds: number;
  agent_seconds: Record<string, number>;
}

export function parseProgress(raw: Record<string, unknown> | undefined): ScanProgressData | null {
  const p = raw?.progress as Partial<ScanProgressData> | undefined;
  if (!p || typeof p.percent !== "number") return null;
  return {
    percent: p.percent,
    indeterminate: p.indeterminate === true,
    label: typeof p.label === "string" ? p.label : "",
    eta_seconds: typeof p.eta_seconds === "number" ? p.eta_seconds : null,
    notice: p.notice && typeof p.notice.text === "string" ? p.notice : null,
    stages: Array.isArray(p.stages) ? p.stages : [],
    todos: Array.isArray(p.todos) ? p.todos : [],
    run_seconds: typeof p.run_seconds === "number" ? p.run_seconds : 0,
    agent_seconds: p.agent_seconds && typeof p.agent_seconds === "object" ? p.agent_seconds : {},
  };
}

export function formatClock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mm = String(Math.floor(s / 60) % 60).padStart(s >= 3600 ? 2 : 1, "0");
  const ss = String(s % 60).padStart(2, "0");
  return s >= 3600 ? `${Math.floor(s / 3600)}:${mm}:${ss}` : `${mm}:${ss}`;
}

function formatEta(seconds: number): string {
  const minutes = Math.round(seconds / 60);
  if (minutes < 1) return "<1m left";
  if (minutes < 60) return `~${minutes}m left`;
  return `~${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, "0")}m left`;
}

export function ProgressBar({ progress }: { progress: ScanProgressData }) {
  const percent = Math.round(progress.percent);
  const meta = [
    formatClock(progress.run_seconds),
    progress.eta_seconds !== null ? formatEta(progress.eta_seconds) : "",
    progress.label,
  ].filter(Boolean);
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-3">
        <div
          role="progressbar"
          aria-label="Scan progress"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={progress.indeterminate ? undefined : percent}
          className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#222]"
        >
          <div
            className={`h-full rounded-full bg-[#22c55e] transition-[width] duration-500 ${
              progress.indeterminate ? "animate-pulse" : ""
            }`}
            style={{ width: progress.indeterminate ? "100%" : `${percent}%`, opacity: progress.indeterminate ? 0.25 : 1 }}
          />
        </div>
        <span className="w-10 text-right text-sm tabular-nums text-white">
          {progress.indeterminate ? "…" : `${percent}%`}
        </span>
      </div>
      <p className="text-xs tabular-nums text-[#888]">
        {meta.join(" · ")}
        {progress.notice && <span className="ml-2 text-amber-500">↓ {progress.notice.text}</span>}
      </p>
    </div>
  );
}

const TODO_MARK: Record<string, string> = { pending: "○", in_progress: "◐", done: "●" };

export function PlanList({ progress }: { progress: ScanProgressData }) {
  return (
    <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-3 text-[13px]">
      <ul className="space-y-2">
        {progress.stages.map((stage) => (
          <li key={stage.name}>
            <div className="flex items-baseline gap-2">
              <span className={stage.fraction >= 1 ? "text-[#22c55e]" : stage.fraction > 0 ? "text-white" : "text-[#555]"}>
                {stage.fraction >= 1 ? "✓" : stage.fraction > 0 ? "◐" : "○"}
              </span>
              <span className="capitalize text-[#ddd]">{stage.name.replace(/_/g, " ")}</span>
              <span className="ml-auto tabular-nums text-[#888]">
                {stage.seconds > 0 && <span className="mr-2 text-[#555]">{formatClock(stage.seconds)}</span>}
                {Math.round(stage.fraction * 100)}%
              </span>
            </div>
            {stage.detail && <p className="pl-5 text-xs text-[#666]">{stage.detail}</p>}
          </li>
        ))}
      </ul>
      {progress.todos.length === 0 ? (
        <p className="text-xs text-[#666]">No todos yet.</p>
      ) : (
        <ul className="space-y-1.5 border-t border-[#222] pt-3">
          {progress.todos.map((todo, i) => (
            <li key={i} className={`flex gap-2 ${todo.status === "done" ? "text-[#666]" : "text-[#ccc]"}`}>
              <span className="flex-shrink-0" aria-label={todo.status.replace("_", " ")}>
                {TODO_MARK[todo.status] ?? "○"}
              </span>
              <span className="min-w-0 flex-1 break-words">{todo.title}</span>
              {todo.seconds > 0 && (
                <span className="flex-shrink-0 text-xs tabular-nums text-[#555]">{formatClock(todo.seconds)}</span>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
