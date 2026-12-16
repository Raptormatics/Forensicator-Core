"use client";
/** Reporting → Masking Rules: organization-wide masking rules, offered in every case's export.
 *  A case's own rules are managed in its export dialog. */
import { useCallback, useEffect, useState } from "react";
import { EyeOff, Loader2, Trash2 } from "lucide-react";

type Rule = { id: string; find: string; replace: string; kind: "literal" | "regex"; caseSensitive: boolean; createdAt: string };

export default function MaskingRulesPage() {
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [canManage, setCanManage] = useState(false);
  const [draft, setDraft] = useState({ find: "", replace: "", kind: "literal" as "literal" | "regex", caseSensitive: false });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const b = await fetch("/api/reports/studio/mask-rules").then((r) => r.json()).catch(() => ({}));
    setRules(b.rules ?? []); setCanManage(!!b.canManageOrg);
  }, []);
  useEffect(() => { load(); }, [load]);

  async function add(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setError(null);
    const res = await fetch("/api/reports/studio/mask-rules", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ...draft, scope: "organization" }) });
    const b = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(b.error ?? "Could not add the rule."); return; }
    setDraft({ ...draft, find: "", replace: "" }); load();
  }
  async function remove(r: Rule) {
    if (!confirm(`Delete the masking rule "${r.find}" → "${r.replace}" for every case?`)) return;
    const res = await fetch(`/api/reports/studio/mask-rules/${r.id}`, { method: "DELETE" });
    if (!res.ok) setError((await res.json().catch(() => ({}))).error ?? "Could not delete the rule.");
    load();
  }

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-zinc-100">Masking Rules</h1>
        <p className="text-sm text-zinc-500 mt-0.5">
          Text replaced when a report is exported: client names, user names, addresses, hosts. These rules are offered in every case&apos;s
          export; a case&apos;s own rules are added in its export dialog. The report itself is never changed, and every masked export
          needs a reviewed preview.
        </p>
      </div>

      {canManage && (
        <form onSubmit={add} className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 space-y-2 text-sm">
          <p className="text-zinc-200 font-medium">New rule</p>
          <div className="grid gap-2 sm:grid-cols-2">
            <input value={draft.find} onChange={(e) => setDraft({ ...draft, find: e.target.value })} placeholder={draft.kind === "regex" ? "Pattern, e.g. \\bACME-[A-Z0-9]+\\b" : "Text to mask, e.g. Acme Corporation"} className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 font-mono text-zinc-200" />
            <input value={draft.replace} onChange={(e) => setDraft({ ...draft, replace: e.target.value })} placeholder="Replace with, e.g. the Client" className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 font-mono text-zinc-200" />
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs text-zinc-400">
            <select value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value as "literal" | "regex" })} className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-1"><option value="literal">Text</option><option value="regex">Regular expression</option></select>
            <label className="flex items-center gap-1"><input type="checkbox" checked={draft.caseSensitive} onChange={(e) => setDraft({ ...draft, caseSensitive: e.target.checked })} className="accent-teal-500" /> Case-sensitive</label>
            <span className="flex-1" />
            <button disabled={busy} className="flex items-center gap-1.5 rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500 disabled:opacity-50">{busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />} Add rule</button>
          </div>
          {error && <p className="text-xs text-red-400">{error}</p>}
        </form>
      )}
      {!canManage && <p className="text-xs text-zinc-500">Only organization admins change these rules.</p>}

      <div className="rounded-lg border border-zinc-800 overflow-hidden">
        <table className="w-full text-xs">
          <thead className="bg-zinc-900/60 text-zinc-500"><tr><th className="px-3 py-2 text-left font-normal">Masks</th><th className="px-3 py-2 text-left font-normal">Replaced with</th><th className="px-3 py-2 text-left font-normal">Kind</th><th className="px-3 py-2 text-left font-normal">Added</th><th /></tr></thead>
          <tbody className="divide-y divide-zinc-900">
            {rules === null && <tr><td colSpan={5} className="px-3 py-6 text-center text-zinc-500"><Loader2 className="inline h-4 w-4 animate-spin" /></td></tr>}
            {rules?.length === 0 && <tr><td colSpan={5} className="px-3 py-8 text-center text-zinc-500"><EyeOff className="mx-auto mb-2 h-6 w-6 opacity-40" />No organization-wide rules.</td></tr>}
            {rules?.map((r) => (
              <tr key={r.id}>
                <td className="px-3 py-2 font-mono text-zinc-200 break-all">{r.find}</td>
                <td className="px-3 py-2 font-mono text-amber-200 break-all">{r.replace || "(removed)"}</td>
                <td className="px-3 py-2 text-zinc-400">{r.kind === "regex" ? "Regular expression" : "Text"}{r.caseSensitive ? ", case-sensitive" : ""}</td>
                <td className="px-3 py-2 text-zinc-500">{new Date(r.createdAt).toLocaleDateString()}</td>
                <td className="px-3 py-2 text-right">{canManage && <button onClick={() => remove(r)} title="Delete" className="text-zinc-500 hover:text-red-400"><Trash2 className="inline h-3.5 w-3.5" /></button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
