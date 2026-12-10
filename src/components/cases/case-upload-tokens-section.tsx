"use client";

import { useEffect, useState } from "react";
import { Check, Copy, KeyRound, Plus, X } from "lucide-react";

// Collection upload tokens (src/lib/auth/upload-token.ts): what Live Forensicator's
// -UPLOAD CORE holds on the host it collects from, instead of an API key. A token can only add
// investigations and Host Artifacts uploads to this case, expires, and (by default) is bound
// to the first host that uses it.

type Token = {
  id: string; label: string; tokenPrefix: string; expiresAt: string; singleHost: boolean;
  boundHostname: string | null; revokedAt: string | null; lastUsedAt: string | null;
  lastUsedIp: string | null; useCount: number; createdAt: string; state: "active" | "expired" | "revoked";
};

const EXPIRY_CHOICES = [
  { hours: 4, label: "4 hours" },
  { hours: 24, label: "24 hours" },
  { hours: 72, label: "3 days" },
  { hours: 168, label: "7 days" },
];

const fmt = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : "—");

// readOnly: the case is closed — no new tokens (existing ones can still be revoked).
export function CaseUploadTokensSection({ caseId, readOnly = false }: { caseId: string; readOnly?: boolean }) {
  const [tokens, setTokens] = useState<Token[] | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [label, setLabel] = useState("");
  const [hours, setHours] = useState(24);
  const [singleHost, setSingleHost] = useState(true);
  const [hostname, setHostname] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [showAll, setShowAll] = useState(false);

  async function load() {
    const res = await fetch(`/api/cases/${caseId}/upload-tokens`);
    if (res.ok) setTokens((await res.json()).tokens ?? []);
  }
  useEffect(() => { load(); }, [caseId]); // eslint-disable-line react-hooks/exhaustive-deps

  async function create() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/cases/${caseId}/upload-tokens`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: label.trim() || undefined, expiresInHours: hours, singleHost,
          hostname: singleHost && hostname.trim() ? hostname.trim() : undefined,
        }),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) { setError(json.error ?? "Could not create the token."); return; }
      setCreated(json.rawToken);
      setCopied(false);
      setShowCreate(false);
      setLabel("");
      setHostname("");
      load();
    } finally {
      setBusy(false);
    }
  }

  async function revoke(t: Token) {
    if (!confirm(`Revoke upload token ${t.tokenPrefix}…? A collector still using it will be refused at once.`)) return;
    const res = await fetch(`/api/cases/${caseId}/upload-tokens/${t.id}`, { method: "DELETE" });
    if (res.ok) load();
  }

  async function copy() {
    if (!created) return;
    try { await navigator.clipboard.writeText(created); setCopied(true); } catch { /* the token stays selectable */ }
  }

  const visible = (tokens ?? []).filter((t) => showAll || t.state === "active");
  const inactive = (tokens ?? []).length - (tokens ?? []).filter((t) => t.state === "active").length;

  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-semibold text-zinc-300 flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-zinc-500" /> Collector Upload Tokens
        </h2>
        {!readOnly && (
          <button
            onClick={() => { setShowCreate((v) => !v); setError(null); }}
            className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium ${
              showCreate ? "border-teal-700 bg-teal-900/30 text-teal-300" : "border-zinc-800 text-zinc-400 hover:text-zinc-200 hover:border-zinc-600"
            }`}
          >
            <Plus className="h-3.5 w-3.5" /> New token
          </button>
        )}
      </div>

      <p className="text-xs text-zinc-500 mb-3">
        For Live Forensicator&apos;s <code className="text-zinc-400">-UPLOAD CORE</code> on a host that may be compromised:
        a token can only add investigations and host artifacts to this case — it reads nothing — and it expires.
        Use one per host, and revoke it once the upload is in.
      </p>

      {created && (
        <div className="rounded-md border border-teal-800 bg-teal-950/40 p-3 mb-3 text-xs space-y-2">
          <div className="flex items-start justify-between">
            <p className="text-teal-300 font-medium">Copy this token now — it is not shown again.</p>
            <button onClick={() => setCreated(null)} className="text-zinc-500 hover:text-zinc-300"><X className="h-4 w-4" /></button>
          </div>
          <div className="flex items-center gap-2">
            <code className="flex-1 break-all rounded bg-zinc-950 px-2 py-1.5 font-mono text-zinc-200 select-all">{created}</code>
            <button onClick={copy} className="rounded-md border border-zinc-700 p-1.5 text-zinc-400 hover:text-zinc-200" title="Copy">
              {copied ? <Check className="h-3.5 w-3.5 text-teal-400" /> : <Copy className="h-3.5 w-3.5" />}
            </button>
          </div>
          <p className="text-zinc-400">
            On the host, before running Forensicator (it is then asked for nothing):
          </p>
          <code className="block break-all rounded bg-zinc-950 px-2 py-1.5 font-mono text-zinc-300">
            $env:FORENSICATOR_UPLOAD_CORE_UPLOAD_TOKEN = &quot;{created}&quot;
          </code>
          <p className="text-zinc-500">
            Or leave <code>upload_token</code> empty in config.json and paste it when Forensicator asks. Don&apos;t store it in config.json.
          </p>
        </div>
      )}

      {showCreate && !readOnly && (
        <div className="rounded-md border border-zinc-800 bg-zinc-950 p-3 mb-3 space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <input
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Label, e.g. WS-FIN-022 triage"
              maxLength={100}
              className="flex-1 min-w-[12rem] rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-sm text-zinc-200 outline-none focus:border-teal-500"
            />
            <select
              value={hours}
              onChange={(e) => setHours(Number(e.target.value))}
              className="rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-xs text-zinc-300 outline-none focus:border-teal-500"
            >
              {EXPIRY_CHOICES.map((c) => <option key={c.hours} value={c.hours}>Expires in {c.label}</option>)}
            </select>
          </div>
          <label className="flex items-center gap-2 text-xs text-zinc-400">
            <input type="checkbox" checked={singleHost} onChange={(e) => setSingleHost(e.target.checked)} />
            One host only
          </label>
          {singleHost && (
            <input
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="Host name (its computer name), or leave empty to bind it to the first host that uploads"
              maxLength={255}
              className="w-full rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-sm text-zinc-200 outline-none focus:border-teal-500"
            />
          )}
          <div className="flex items-center gap-3">
            <button
              onClick={create}
              disabled={busy}
              className="rounded-md bg-teal-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-teal-500 disabled:opacity-50"
            >
              {busy ? "Creating…" : "Create token"}
            </button>
            {error && <span className="text-xs text-red-400">{error}</span>}
          </div>
        </div>
      )}

      {tokens === null ? (
        <p className="text-xs text-zinc-500">Loading…</p>
      ) : visible.length === 0 ? (
        <p className="text-xs text-zinc-600">No active tokens.</p>
      ) : (
        <ul className="space-y-2">
          {visible.map((t) => (
            <li key={t.id} className="rounded-md border border-zinc-800 px-3 py-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-zinc-300 truncate">
                  {t.label} <code className="text-zinc-500">{t.tokenPrefix}…</code>
                </span>
                <span className="flex items-center gap-2 shrink-0">
                  <span className={
                    t.state === "active" ? "text-teal-400" : t.state === "revoked" ? "text-red-400" : "text-zinc-500"
                  }>{t.state}</span>
                  {t.state === "active" && (
                    <button onClick={() => revoke(t)} className="rounded border border-zinc-700 px-1.5 py-0.5 text-zinc-400 hover:text-red-400 hover:border-red-900">
                      Revoke
                    </button>
                  )}
                </span>
              </div>
              <div className="mt-1 text-zinc-500 space-y-0.5">
                <div>
                  {t.state === "revoked" ? `Revoked ${fmt(t.revokedAt)}` : `Expires ${fmt(t.expiresAt)}`}
                  {" · "}
                  {t.singleHost ? (t.boundHostname ? `bound to ${t.boundHostname}` : "one host, not used yet") : "any host"}
                </div>
                <div>
                  {t.useCount > 0
                    ? `${t.useCount} upload${t.useCount !== 1 ? "s" : ""}, last ${fmt(t.lastUsedAt)}${t.lastUsedIp ? ` from ${t.lastUsedIp}` : ""}`
                    : "Not used"}
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
      {inactive > 0 && (
        <button onClick={() => setShowAll((v) => !v)} className="mt-2 text-xs text-zinc-500 hover:text-zinc-300">
          {showAll ? "Hide expired and revoked" : `Show ${inactive} expired or revoked`}
        </button>
      )}
    </div>
  );
}
