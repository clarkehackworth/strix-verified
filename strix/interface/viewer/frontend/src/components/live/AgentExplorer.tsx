import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Bot, ChevronDown, ChevronRight, RefreshCw } from "lucide-react";
import { AgentTranscript, buildGraphAgents } from "./AgentTranscript";
import { ScanPromptComposer } from "./ScanPromptComposer";
import { PlanList, formatClock, type ScanProgressData } from "./ScanProgress";
import { AgentApprovalStatus } from "./ActionApprovals";
import type { ApprovalHistoryEntry, TranscriptAgent, TranscriptEvent } from "@/data/serverSource";
import type { AgentNode } from "@/types/events";

const STATUS_DOT: Record<string, string> = {
  completed: "bg-emerald-400",
  running: "bg-blue-400 animate-pulse",
  waiting: "bg-yellow-400",
  stopped: "bg-[#888]",
  crashed: "bg-red-400",
  failed: "bg-red-400",
  error: "bg-red-400",
};

/** Consider the user "at the bottom" within this many px. */
const NEAR_BOTTOM_PX = 80;

const formatTokens = (n: number) =>
  n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : n >= 1_000 ? `${(n / 1_000).toFixed(1)}K` : `${n}`;

/** How full the agent's context window is, from its latest model call. */
function ContextMeter({ agent }: { agent: TranscriptAgent }) {
  const used = agent.context_tokens ?? 0;
  const window = agent.context_window ?? 0;
  const compactions = agent.compactions ?? 0;
  const input = agent.input_tokens ?? 0;
  const output = agent.output_tokens ?? 0;
  const hasMeter = used > 0 && window > 0;
  if (agent.compacting) {
    return (
      <div className="flex items-center gap-2 border-b border-[#222] px-5 py-2 text-[11px] text-amber-500" role="status">
        <RefreshCw className="h-3 w-3 animate-spin" aria-hidden="true" />
        Compacting context…
      </div>
    );
  }
  if (!hasMeter && compactions <= 0 && input <= 0 && output <= 0) return null;
  const pct = hasMeter ? Math.min(100, Math.round((used / window) * 100)) : 0;
  const bar = pct >= 90 ? "bg-red-500" : pct >= 70 ? "bg-amber-500" : "bg-[#888]";
  return (
    <div className="flex items-center gap-3 border-b border-[#222] px-5 py-2 text-[11px] tabular-nums text-[#888]">
      {hasMeter && (
        <>
          <span>Context</span>
          <meter className="sr-only" min={0} max={window} value={used} aria-label="Context window used" />
          <div className="h-1.5 w-40 overflow-hidden rounded-full bg-[#222]" aria-hidden="true">
            <div className={`h-full ${bar}`} style={{ width: `${pct}%` }} />
          </div>
          <span>
            {pct}% · {formatTokens(used)} / {formatTokens(window)}
          </span>
        </>
      )}
      {(input > 0 || output > 0) && (
        <span className="ml-auto" title="Tokens this agent has sent and received">
          {formatTokens(input)} in · {formatTokens(output)} out
        </span>
      )}
      {compactions > 0 && (
        <span className={input > 0 || output > 0 ? "" : "ml-auto"}>
          {compactions} {compactions === 1 ? "compaction" : "compactions"}
        </span>
      )}
    </div>
  );
}

/**
 * Agents tab: a file-explorer style tree of the agent hierarchy on the left,
 * and the selected agent's details + transcript in a pane on the right.
 */
export default function AgentExplorer({
  agents,
  events,
  approvalHistory = [],
  steerable,
  progress,
}: {
  agents: TranscriptAgent[];
  events: TranscriptEvent[];
  approvalHistory?: ApprovalHistoryEntry[];
  steerable: boolean;
  progress: ScanProgressData | null;
}) {
  const [tab, setTab] = useState<"agents" | "plan">("agents");
  const todosDone = progress?.todos.filter((t) => t.status === "done").length ?? 0;
  const nodes = useMemo(() => buildGraphAgents(agents, events), [agents, events]);
  // Roots: no parent, or a parent that is not part of this run's agent list.
  const roots = useMemo(
    () => [...nodes.values()].filter((n) => !n.parentId || !nodes.has(n.parentId)),
    [nodes]
  );

  const [pickedId, setPickedId] = useState<string | null>(null);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  // Until the user picks one, show the root agent so the pane is never empty.
  const selectedId = pickedId && nodes.has(pickedId) ? pickedId : (roots[0]?.id ?? null);
  const selected = agents.find((a) => a.id === selectedId) ?? null;
  const selectedNode = selectedId ? nodes.get(selectedId) : undefined;

  const toggle = useCallback((id: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  }, []);

  // Follow new activity while the user is near the bottom (live trailing).
  const scrollRef = useRef<HTMLDivElement>(null);
  const nearBottom = useRef(false);
  const onScroll = useCallback(() => {
    const el = scrollRef.current;
    if (el) nearBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < NEAR_BOTTOM_PX;
  }, []);
  useEffect(() => {
    const el = scrollRef.current;
    if (el && nearBottom.current) el.scrollTo({ top: el.scrollHeight });
  }, [events]);
  useEffect(() => {
    // Open on the latest activity and keep following it.
    nearBottom.current = true;
    const el = scrollRef.current;
    if (el) el.scrollTo({ top: el.scrollHeight });
  }, [selectedId]);

  const renderNode = (node: AgentNode, depth: number): React.ReactNode => {
    const kids = node.children.map((id) => nodes.get(id)).filter((n): n is AgentNode => !!n);
    const open = !collapsed.has(node.id);
    const isSelected = node.id === selectedId;
    return (
      <li key={node.id} role="treeitem" aria-selected={isSelected} aria-expanded={kids.length ? open : undefined}>
        <div
          className={`flex items-center gap-1 rounded-md pr-2 text-[13px] ${
            isSelected ? "bg-[rgba(255,255,255,0.08)] text-white" : "text-[#bbb] hover:bg-[rgba(255,255,255,0.04)]"
          }`}
          style={{ paddingLeft: depth * 14 + 4 }}
        >
          {kids.length > 0 ? (
            <button
              type="button"
              onClick={() => toggle(node.id)}
              aria-label={open ? `Collapse ${node.name}` : `Expand ${node.name}`}
              className="flex h-6 w-5 flex-shrink-0 cursor-pointer items-center justify-center text-[#666] hover:text-white"
            >
              {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            </button>
          ) : (
            <span className="w-5 flex-shrink-0" />
          )}
          <button
            type="button"
            onClick={() => setPickedId(node.id)}
            title={node.task || node.name}
            className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 py-1.5 text-left"
          >
            <span className={`h-2 w-2 flex-shrink-0 rounded-full ${STATUS_DOT[node.status] ?? "bg-[#888]"}`} />
            <span className="truncate">{node.name}</span>
            <AgentApprovalStatus agentId={node.id} />
            {agents.find((a) => a.id === node.id)?.compacting && (
              <RefreshCw className="h-3 w-3 flex-shrink-0 animate-spin text-amber-500" aria-label="Compacting" />
            )}
            <span className="ml-auto flex-shrink-0 pl-2 text-[11px] tabular-nums text-[#555]">
              {progress?.agent_seconds[node.id] !== undefined && (
                <span className="mr-2">{formatClock(progress.agent_seconds[node.id])}</span>
              )}
              {node.toolCount}
            </span>
          </button>
        </div>
        {kids.length > 0 && open && <ul role="group">{kids.map((k) => renderNode(k, depth + 1))}</ul>}
      </li>
    );
  };

  return (
    <div className="grid overflow-hidden rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] lg:h-[calc(100vh-220px)] lg:min-h-[480px] lg:grid-cols-[280px_minmax(0,1fr)]">
      <div className="flex max-h-64 min-h-0 flex-col border-b border-[#222] lg:max-h-none lg:border-b-0 lg:border-r">
        <div className="flex items-center gap-2 border-b border-[#222] px-4 py-3">
          <Bot className="h-4 w-4 text-[#888]" aria-hidden="true" />
          <button
            type="button"
            onClick={() => setTab("agents")}
            aria-pressed={tab === "agents"}
            className={`cursor-pointer text-sm font-semibold ${tab === "agents" ? "text-white" : "text-[#666] hover:text-white"}`}
          >
            Agents <span className="text-xs font-normal text-[#666]">{agents.length}</span>
          </button>
          {progress && (
            <button
              type="button"
              onClick={() => setTab("plan")}
              aria-pressed={tab === "plan"}
              className={`cursor-pointer text-sm font-semibold ${tab === "plan" ? "text-white" : "text-[#666] hover:text-white"}`}
            >
              Plan{" "}
              {progress.todos.length > 0 && (
                <span className="text-xs font-normal text-[#666]">
                  {todosDone}/{progress.todos.length}
                </span>
              )}
            </button>
          )}
          {tab === "agents" && <span className="ml-auto text-[11px] text-[#555]">time · tool calls</span>}
        </div>
        {tab === "plan" && progress ? (
          <PlanList progress={progress} />
        ) : roots.length === 0 ? (
          <p className="p-4 text-sm text-[#666]">No agents yet.</p>
        ) : (
          <ul role="tree" aria-label="Agents" className="min-h-0 flex-1 overflow-y-auto p-2">
            {roots.map((r) => renderNode(r, 0))}
          </ul>
        )}
      </div>

      <div className="flex min-h-0 flex-col">
        {selected ? (
          <>
            <ContextMeter agent={selected} />
            <div ref={scrollRef} onScroll={onScroll} className="min-h-0 flex-1 overflow-y-auto p-5">
              {selectedNode?.task && (
                <p className="mb-4 whitespace-pre-wrap rounded-lg border border-[#1a1a1a] bg-black/40 p-3 text-xs text-[#999]">
                  {selectedNode.task}
                </p>
              )}
              <AgentTranscript key={selected.id} agent={selected} events={events} />
            {approvalHistory.some((entry) => entry.agent_id === selected.id) && (
              <section aria-label="Action approval history" className="mt-4 space-y-2 border-t border-white/10 pt-4 text-sm">
                <h3 className="font-semibold">Action approvals</h3>
                <ol className="space-y-3">
                  {approvalHistory
                    .filter((entry) => entry.agent_id === selected.id)
                    .map((entry, index) => (
                      <li key={`${entry.timestamp}-${index}`} className="space-y-1 text-white/70">
                        <p>{entry.content}</p>
                        {entry.summary && (
                          <pre className="whitespace-pre-wrap break-words font-mono text-xs [overflow-wrap:anywhere]">
                            <code translate="no">{entry.summary}</code>
                          </pre>
                        )}
                      </li>
                    ))}
                </ol>
              </section>
            )}
            </div>
            {steerable && (
              <div className="border-t border-[#222] px-5 py-3">
                <ScanPromptComposer agents={[selected]} fixedAgentId={selected.id} className="mt-0" />
              </div>
            )}
          </>
        ) : (
          <p className="p-5 text-sm text-[#666]">Select an agent to see its details.</p>
        )}
      </div>
    </div>
  );
}
