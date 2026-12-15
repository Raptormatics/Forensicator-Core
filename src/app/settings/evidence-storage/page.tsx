"use client";
/**
 * Settings > Evidence Storage (instance administrators): where the Evidence Store keeps its
 * files (the default directory and any attached drives) and how much each organization may
 * store. See docs/design/evidence-store-and-disk-images.md §4.
 */
import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, HardDrive, Loader2, Plus, Save, Trash2, X } from "lucide-react";
import { formatBytes } from "@/lib/evidence/client-upload";
import { EvidenceLocationsSettings } from "@/components/evidence/locations-settings";

type Space = { totalBytes: string; freeBytes: string; reserveBytes: string; writable: boolean; error: string | null };
type Source = {
  id: string; name: string; path: string; acceptsNew: boolean; organizationIds: string[]; reserveBytes: string | null; isDefault: boolean;
  space: Space; storedBytes: string; storedFiles: number; uploadsInProgress: number;
};
type Quota = { scope: string; name: string; quotaBytes: string | null; isDefault: boolean; storedBytes: string; uploadingBytes: string; usedBytes: string };
type Data = { sources: Source[]; organizations: { id: string; name: string }[]; quotas: Quota[]; defaultQuotaBytes: string; defaultSourcePath: string };

const GB = 1024 ** 3;
const gb = (bytes: string | null) => (bytes === null ? "" : String(Math.round((Number(bytes) / GB) * 10) / 10));

export default function EvidenceStorageSettingsPage() {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({ name: "", path: "", reserveGb: "", organizationIds: [] as string[] });
  const [busy, setBusy] = useState(false);
  const [quotaEdit, setQuotaEdit] = useState<Record<string, string>>({});

  const load = useCallback(async () => {
    const res = await fetch("/api/settings/evidence-storage");
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { setError(body.error ?? `HTTP ${res.status}`); return; }
    setError(null);
    setData(body);
  }, []);
  useEffect(() => { load(); }, [load]);

  async function addSource() {
    setBusy(true);
    try {
      const res = await fetch("/api/settings/evidence-storage", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: form.name, path: form.path, reserveGb: form.reserveGb === "" ? null : form.reserveGb, organizationIds: form.organizationIds }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) { alert(body.error ?? "Could not add the source."); return; }
      setAdding(false);
      setForm({ name: "", path: "", reserveGb: "", organizationIds: [] });
      load();
    } finally { setBusy(false); }
  }

  async function patchSource(s: Source, body: Record<string, unknown>) {
    const res = await fetch(`/api/settings/evidence-storage/${s.id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res.ok) alert((await res.json().catch(() => ({}))).error ?? "Could not save.");
    load();
  }

  async function removeSource(s: Source) {
    if (!confirm(`Remove storage source "${s.name}" (${s.path})? Its directory is left untouched.`)) return;
    const res = await fetch(`/api/settings/evidence-storage/${s.id}`, { method: "DELETE" });
    if (!res.ok) alert((await res.json().catch(() => ({}))).error ?? "Could not remove the source.");
    load();
  }

  async function saveQuota(q: Quota, value: string | null) {
    const quotaGb = value === "default" ? "default" : value === null || value.trim() === "" ? null : value.trim();
    const res = await fetch("/api/settings/evidence-storage/quotas", { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ scope: q.scope, quotaGb }) });
    if (!res.ok) { alert((await res.json().catch(() => ({}))).error ?? "Could not save the quota."); return; }
    setQuotaEdit((e) => { const n = { ...e }; delete n[q.scope]; return n; });
    load();
  }

  if (error) return <div className="p-6 text-sm text-red-400">{error}</div>;
  if (!data) return <div className="p-6 text-sm text-zinc-500 flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>;
  const orgName = new Map(data.organizations.map((o) => [o.id, o.name]));

  return (
    <div className="p-6 space-y-6 max-w-6xl">
      <div>
        <h1 className="text-lg font-semibold text-zinc-100 flex items-center gap-2"><HardDrive className="h-5 w-5 text-zinc-500" /> Evidence Storage</h1>
        <p className="text-sm text-zinc-500 mt-1">
          Where each case&apos;s Evidence Store keeps its files, and how much each organization may store. New evidence goes to the
          source with the most free space among those allowed for the case&apos;s organization. To expand, attach a drive, mount it on
          the Core server, make it writable by the Forensicator service user, and add it here.
        </p>
      </div>

      <section className="rounded-xl border border-zinc-800 bg-zinc-900 p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-zinc-300">Storage sources</h2>
          <button onClick={() => setAdding((v) => !v)} className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"><Plus className="h-3.5 w-3.5" /> Add source</button>
        </div>

        {adding && (
          <div className="rounded-md border border-zinc-800 bg-zinc-950 p-3 space-y-2 text-xs">
            <div className="grid grid-cols-[120px_1fr] gap-2 items-center">
              <label className="text-zinc-400">Name</label>
              <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Evidence array 1" className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200" />
              <label className="text-zinc-400">Directory</label>
              <input value={form.path} onChange={(e) => setForm({ ...form, path: e.target.value })} placeholder="/mnt/evidence1" className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-zinc-200" />
              <label className="text-zinc-400">Reserve (GB)</label>
              <input value={form.reserveGb} onChange={(e) => setForm({ ...form, reserveGb: e.target.value })} placeholder="automatic: 10 GB or 5 %, whichever is larger" className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-zinc-200" />
              {data.organizations.length > 0 && <>
                <label className="text-zinc-400 self-start pt-1">Organizations</label>
                <div className="flex flex-wrap gap-2">
                  {data.organizations.map((o) => (
                    <label key={o.id} className="flex items-center gap-1 text-zinc-300">
                      <input type="checkbox" checked={form.organizationIds.includes(o.id)}
                        onChange={(e) => setForm({ ...form, organizationIds: e.target.checked ? [...form.organizationIds, o.id] : form.organizationIds.filter((x) => x !== o.id) })} />
                      {o.name}
                    </label>
                  ))}
                  <span className="text-zinc-500">(none ticked = every organization)</span>
                </div>
              </>}
            </div>
            <p className="text-zinc-500">The directory must already exist on the Core server and be writable by the service user. It can&apos;t be inside the application directory, which updates replace.</p>
            <div className="flex gap-2">
              <button disabled={busy} onClick={addSource} className="rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500 disabled:opacity-50">Add</button>
              <button onClick={() => setAdding(false)} className="rounded-md border border-zinc-800 px-3 py-1.5 text-zinc-400">Cancel</button>
            </div>
          </div>
        )}

        <div className="space-y-3">
          {data.sources.map((s) => {
            const total = Number(s.space.totalBytes), free = Number(s.space.freeBytes);
            const usedPct = total ? ((total - free) / total) * 100 : 0;
            return (
              <div key={s.id} className="rounded-md border border-zinc-800 p-3 text-xs space-y-2">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <p className="text-sm text-zinc-200 font-medium">{s.name}{s.isDefault && <span className="ml-2 text-[10px] text-zinc-500 border border-zinc-700 rounded px-1">default</span>}</p>
                    <p className="font-mono text-zinc-500">{s.path}</p>
                  </div>
                  <div className="flex items-center gap-3">
                    <label className="flex items-center gap-1.5 text-zinc-300">
                      <input type="checkbox" checked={s.acceptsNew} onChange={(e) => patchSource(s, { acceptsNew: e.target.checked })} /> Accepts new evidence
                    </label>
                    <button title="Remove (only when empty)" onClick={() => removeSource(s)} className="text-zinc-500 hover:text-red-400"><Trash2 className="h-3.5 w-3.5" /></button>
                  </div>
                </div>
                {s.space.error ? (
                  <p className="flex items-start gap-1.5 text-amber-400"><AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
                    <span>{s.space.error}.{s.isDefault ? ` The installer creates ${data.defaultSourcePath} and gives it to the service user; on an older install, create it on the server (as root): install -d -o <service user> -m 750 ${data.defaultSourcePath}` : ""}</span>
                  </p>
                ) : (
                  <>
                    <div className="h-1.5 rounded bg-zinc-800"><div className={`h-1.5 rounded ${usedPct > 90 ? "bg-red-500" : usedPct > 75 ? "bg-amber-500" : "bg-teal-500"}`} style={{ width: `${usedPct}%` }} /></div>
                    <p className="text-zinc-400">
                      Volume: {formatBytes(free)} free of {formatBytes(total)} · reserve {formatBytes(s.space.reserveBytes)}{s.reserveBytes === null ? " (automatic)" : ""} ·
                      evidence here: {formatBytes(s.storedBytes)} in {s.storedFiles} file{s.storedFiles === 1 ? "" : "s"}{s.uploadsInProgress ? ` · ${s.uploadsInProgress} upload(s) in progress` : ""}
                    </p>
                  </>
                )}
                <p className="text-zinc-500">
                  Organizations: {s.organizationIds.length ? s.organizationIds.map((id) => orgName.get(id) ?? id).join(", ") : "all"}
                  {" · "}
                  <button className="text-zinc-400 hover:text-zinc-200 underline-offset-2 hover:underline" onClick={() => {
                    const v = prompt("Reserve in GB (empty = automatic)", gb(s.reserveBytes));
                    if (v !== null) patchSource(s, { reserveGb: v.trim() === "" ? null : v.trim() });
                  }}>change reserve</button>
                  {" · "}
                  <button className="text-zinc-400 hover:text-zinc-200 underline-offset-2 hover:underline" onClick={() => {
                    const v = prompt("Rename source", s.name);
                    if (v && v !== s.name) patchSource(s, { name: v });
                  }}>rename</button>
                </p>
              </div>
            );
          })}
        </div>
      </section>

      <section className="rounded-xl border border-zinc-800 bg-zinc-900 p-4 space-y-3">
        <h2 className="text-sm font-semibold text-zinc-300">Quotas</h2>
        <p className="text-xs text-zinc-500">
          Everything stored counts, analysed or not; uploads in progress count with their full size. Default: {formatBytes(data.defaultQuotaBytes)} per organization.
          Lowering a quota below what is stored deletes nothing: new evidence is refused until there is room.
        </p>
        <table className="w-full text-xs">
          <thead className="text-zinc-500 border-b border-zinc-800">
            <tr><th className="text-left font-medium py-1.5">Organization</th><th className="text-left font-medium">Used</th><th className="text-left font-medium">Quota</th><th className="w-72" /></tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {data.quotas.map((q) => {
              const pct = q.quotaBytes ? Math.min(100, (Number(q.usedBytes) / Math.max(1, Number(q.quotaBytes))) * 100) : 0;
              const editing = quotaEdit[q.scope] !== undefined;
              return (
                <tr key={q.scope}>
                  <td className="py-2 text-zinc-300">{q.name}</td>
                  <td className="text-zinc-400">
                    {formatBytes(q.usedBytes)}{Number(q.uploadingBytes) > 0 ? ` (incl. ${formatBytes(q.uploadingBytes)} uploading)` : ""}
                    {q.quotaBytes && <div className="mt-1 h-1 w-40 rounded bg-zinc-800"><div className={`h-1 rounded ${pct > 90 ? "bg-red-500" : "bg-teal-500"}`} style={{ width: `${pct}%` }} /></div>}
                  </td>
                  <td className="text-zinc-300">{q.quotaBytes ? formatBytes(q.quotaBytes) : "Unlimited"}{q.isDefault ? <span className="text-zinc-500"> (default)</span> : ""}</td>
                  <td className="text-right">
                    {editing ? (
                      <span className="inline-flex items-center gap-1.5">
                        <input autoFocus value={quotaEdit[q.scope]} onChange={(e) => setQuotaEdit({ ...quotaEdit, [q.scope]: e.target.value })} placeholder="GB, empty = unlimited"
                          className="w-36 rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-zinc-200" />
                        <button title="Save" onClick={() => saveQuota(q, quotaEdit[q.scope])} className="text-teal-400 hover:text-teal-300"><Save className="h-3.5 w-3.5" /></button>
                        <button title="Cancel" onClick={() => setQuotaEdit((e) => { const n = { ...e }; delete n[q.scope]; return n; })} className="text-zinc-500"><X className="h-3.5 w-3.5" /></button>
                      </span>
                    ) : (
                      <span className="inline-flex gap-3">
                        <button onClick={() => setQuotaEdit({ ...quotaEdit, [q.scope]: gb(q.quotaBytes) })} className="text-zinc-400 hover:text-zinc-200">Change</button>
                        {!q.isDefault && <button onClick={() => saveQuota(q, "default")} className="text-zinc-500 hover:text-zinc-300">Use default</button>}
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <EvidenceLocationsSettings organizations={data.organizations} />
    </div>
  );
}
