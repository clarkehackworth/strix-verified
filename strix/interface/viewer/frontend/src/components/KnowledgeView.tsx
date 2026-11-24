import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { ContentSection } from "@/components/vulnerability/ContentSection";
import { fetchKnowledge, type Knowledge } from "@/data/serverSource";

/**
 * Knowledge documents (pentest report, threat model, architecture, wiki notes).
 * By default the project branch's latest; with ``scope="run"`` only what that
 * run wrote.
 */
export default function KnowledgeView({ runName, scope }: { runName: string | null; scope?: "run" }) {
  const [data, setData] = useState<Knowledge | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);

  useEffect(() => {
    fetchKnowledge(runName, scope)
      .then((k) => {
        setData(k);
        setSelected(k.docs[0]?.name ?? null);
      })
      .catch((e: unknown) => setError(String(e)));
  }, [runName, scope]);

  if (error) return <p className="text-sm text-red-300">{error}</p>;
  if (!data) return <p className="text-sm text-[#888]">Loading knowledge…</p>;
  if (data.docs.length === 0) {
    return (
      <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-8 text-center text-sm text-[#888]">
        {scope === "run"
          ? "This run wrote no threat model, wiki notes, or synthesis documents."
          : "No knowledge documents for this run's project yet. They are written for git targets as a scan saves its threat model and wiki notes, or by strix synthesize."}
      </div>
    );
  }
  const doc = data.docs.find((d) => d.name === selected) ?? data.docs[0];
  return (
    <div className="space-y-4">
      <p className="text-xs text-[#666]">
        {scope !== "run" && (
          <>
            {data.project && (
              <>
                Project <span className="text-[#aaa]">{data.project}</span> ·{" "}
              </>
            )}
            Branch <span className="text-[#aaa]">{data.branch ?? "detached"}</span>
          </>
        )}
        {data.sha && <> · {data.sha.slice(0, 10)}</>}
        {data.refs?.map((r) => (
          <span key={`${r.name}@${r.sha}`}>
            {" "}
            · {r.name}@{(r.sha ?? "").slice(0, 10)}
          </span>
        ))}
        {data.run && scope !== "run" && <> · from run {data.run}</>}
        {data.updated && <> · updated {new Date(data.updated).toLocaleString()}</>}
      </p>
      <div className="flex flex-wrap gap-2">
        {data.docs.map((d) => (
          <button
            key={d.name}
            onClick={() => setSelected(d.name)}
            className={cn(
              "cursor-pointer rounded-md border px-3 py-1.5 text-xs transition-colors",
              d.name === doc.name
                ? "border-white/30 bg-white/10 text-white"
                : "border-[#222] text-[#888] hover:text-white"
            )}
          >
            {d.name.replace(/\.md$/, "")}
          </button>
        ))}
      </div>
      <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5 sm:p-8">
        <ContentSection content={doc.markdown} />
      </div>
    </div>
  );
}
