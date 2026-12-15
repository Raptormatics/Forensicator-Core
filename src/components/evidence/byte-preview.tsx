"use client";
/** Hex / text view of up to 64 KB of evidence bytes, with paging. Never renders the bytes
 *  as anything but text. */
import { useMemo, useState } from "react";
import { X } from "lucide-react";

export type PreviewChunk = { offset: number; size: number; bytes: Uint8Array };

export function decodeBase64(data: string): Uint8Array {
  const bin = atob(data);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function BytePreview({ chunk, onPage, onClose }: { chunk: PreviewChunk; onPage: (offset: number) => void; onClose: () => void }) {
  const [mode, setMode] = useState<"hex" | "text">("hex");
  const hexLines = useMemo(() => {
    const lines: string[] = [];
    for (let i = 0; i < chunk.bytes.length; i += 16) {
      const row = chunk.bytes.subarray(i, i + 16);
      const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
      const ascii = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
      lines.push(`${(chunk.offset + i).toString(16).padStart(10, "0")}  ${hex}  ${ascii}`);
    }
    return lines;
  }, [chunk]);
  const text = useMemo(() => new TextDecoder("utf-8", { fatal: false }).decode(chunk.bytes), [chunk]);
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-xs">
        <span className="text-zinc-500">Bytes {chunk.offset.toLocaleString()}–{(chunk.offset + chunk.bytes.length).toLocaleString()} of {chunk.size.toLocaleString()}</span>
        <span className="flex gap-2">
          <button onClick={() => setMode("hex")} className={mode === "hex" ? "text-zinc-100" : "text-zinc-500"}>Hex</button>
          <button onClick={() => setMode("text")} className={mode === "text" ? "text-zinc-100" : "text-zinc-500"}>Text</button>
          <button disabled={chunk.offset === 0} onClick={() => onPage(Math.max(0, chunk.offset - 65536))} className="text-zinc-400 disabled:text-zinc-700">‹ Prev</button>
          <button disabled={chunk.offset + chunk.bytes.length >= chunk.size} onClick={() => onPage(chunk.offset + chunk.bytes.length)} className="text-zinc-400 disabled:text-zinc-700">Next ›</button>
          <button onClick={onClose} className="text-zinc-500"><X className="h-3.5 w-3.5" /></button>
        </span>
      </div>
      <pre className="max-h-96 overflow-auto rounded border border-zinc-800 bg-black/40 p-2 text-[11px] leading-4 text-zinc-300 whitespace-pre">
        {mode === "hex" ? hexLines.join("\n") : text}
      </pre>
    </div>
  );
}
