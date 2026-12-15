"use client";
/** Settings > Evidence Storage > Evidence locations: read-only server directories (mounts of
 *  NAS shares, USB drives, local disks) that cases can link or copy evidence from. */
import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, FolderOpen, Plus, Trash2 } from "lucide-react";

type Location = {
  id: string; name: string; rootPath: string; organizationIds: string[]; enabled: boolean; note: string | null;
  available: boolean; writable: boolean; linkedItems: number;
};

export function EvidenceLocationsSettings({ organizations }: { organizations: { id: string; name: string }[] }) {
  const [rows, setRows] = useState<Location[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({ name: "", path: "", note: "", organizationIds: [] as string[] });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const orgName = new Map(organizations.map((o) => [o.id, o.name]));

  const load = useCallback(async () => {
    const res = await fetch("/api/settings/evidence-locations");
    const body = await res.json().catch(() => ({}));
    if (res.ok) setRows(body.locations);
  }, []);
  useEffect(() => { load(); }, [load]);

  async function add() {
    setBusy(true); setError(null);
    const res = await fetch("/api/settings/evidence-locations", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: form.name, path: form.path, note: form.note || null, organizationIds: form.organizationIds }),
    });
    const body = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(body.error ?? "Could not add the location."); return; }
    setAdding(false);
    setForm({ name: "", path: "", note: "", organizationIds: [] });
    load();
  }

  async function patch(l: Location, body: Record<string, unknown>) {
    const res = await fetch(`/api/settings/evidence-locations/${l.id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res.ok) alert((await res.json().catch(() => ({}))).error ?? "Could not save.");
    load();
  }

  async function remove(l: Location) {
    if (!confirm(`Remove the evidence location "${l.name}" (${l.rootPath})? Nothing on the disk is touched.`)) return;
    const res = await fetch(`/api/settings/evidence-locations/${l.id}`, { method: "DELETE" });
    if (!res.ok) alert((await res.json().catch(() => ({}))).error ?? "Could not remove it.");
    load();
  }

  const toggleOrg = (ids: string[], id: string) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]);

  return (
    <section className="rounded-xl border border-zinc-800 bg-zinc-900 p-5 space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-zinc-200 flex items-center gap-2"><FolderOpen className="h-4 w-4 text-zinc-500" /> Evidence locations</h2>
          <p className="text-xs text-zinc-500 mt-1 max-w-3xl">
            Directories on this server that already hold evidence: a mounted NAS or SMB share, a USB drive, a local disk. Users browse them from a case and
            either <b className="text-zinc-400">link</b> files (read where they are, nothing copied, not counted in the quota) or <b className="text-zinc-400">copy</b> them into the Evidence Store.
            Mount them read-only: Forensicator only ever reads them, and warns when the service user could write.
          </p>
        </div>
        {!adding && <button onClick={() => setAdding(true)} className="flex items-center gap-1.5 rounded-md border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-200 hover:border-zinc-500 shrink-0"><Plus className="h-3.5 w-3.5" /> Add location</button>}
      </div>

      {adding && (
        <div className="rounded-md border border-zinc-800 p-3 space-y-2 text-xs">
          <div className="grid grid-cols-2 gap-2">
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Name, e.g. Lab NAS" className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-zinc-200" />
            <input value={form.path} onChange={(e) => setForm({ ...form, path: e.target.value })} placeholder="/mnt/evidence" className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 font-mono text-zinc-200" />
          </div>
          <input value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} placeholder="Note (optional), e.g. what is on it" className="w-full rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-zinc-200" />
          {organizations.length > 0 && (
            <div className="flex flex-wrap gap-3 text-zinc-400">
              <span>Organizations:</span>
              {organizations.map((o) => (
                <label key={o.id} className="flex items-center gap-1"><input type="checkbox" checked={form.organizationIds.includes(o.id)} onChange={() => setForm({ ...form, organizationIds: toggleOrg(form.organizationIds, o.id) })} />{o.name}</label>
              ))}
              <span className="text-zinc-600">(none ticked = every organization)</span>
            </div>
          )}
          {error && <p className="text-red-400">{error}</p>}
          <div className="flex gap-2">
            <button disabled={busy || !form.name || !form.path} onClick={add} className="rounded-md bg-teal-600 px-3 py-1.5 text-white hover:bg-teal-500 disabled:opacity-50">Add</button>
            <button onClick={() => { setAdding(false); setError(null); }} className="rounded-md border border-zinc-800 px-3 py-1.5 text-zinc-400">Cancel</button>
          </div>
        </div>
      )}

      {rows && rows.length === 0 && !adding && <p className="text-xs text-zinc-500">No locations yet.</p>}
      {rows && rows.length > 0 && (
        <table className="w-full text-xs">
          <thead className="text-zinc-500 border-b border-zinc-800">
            <tr><th className="text-left font-medium py-1.5">Name</th><th className="text-left font-medium">Directory</th><th className="text-left font-medium">Organizations</th><th className="text-left font-medium">Linked items</th><th className="text-left font-medium">Enabled</th><th /></tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {rows.map((l) => (
              <tr key={l.id}>
                <td className="py-2 text-zinc-300">{l.name}{l.note && <div className="text-zinc-500">{l.note}</div>}</td>
                <td className="font-mono text-zinc-400">
                  {l.rootPath}
                  {!l.available && <div className="flex items-center gap-1 text-red-400 font-sans"><AlertTriangle className="h-3 w-3" /> Not readable on the server (not mounted?)</div>}
                  {l.available && l.writable && <div className="flex items-center gap-1 text-amber-400 font-sans"><AlertTriangle className="h-3 w-3" /> Writable by the Forensicator service user: mount it read-only</div>}
                </td>
                <td className="text-zinc-400">{l.organizationIds.length ? l.organizationIds.map((id) => orgName.get(id) ?? id).join(", ") : "All"}</td>
                <td className="text-zinc-400">{l.linkedItems}</td>
                <td><input type="checkbox" checked={l.enabled} onChange={(e) => patch(l, { enabled: e.target.checked })} title="Disabled: no new links or copies, and linked items can't be read until it is enabled again" /></td>
                <td className="text-right">
                  <button title={l.linkedItems ? "Items are linked from it: disable it instead" : "Remove"} onClick={() => remove(l)} className="text-zinc-500 hover:text-red-400"><Trash2 className="h-3.5 w-3.5" /></button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
