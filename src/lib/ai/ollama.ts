/**
 * Thin client for a local Ollama instance. No SDK dependency — Ollama's
 * HTTP API is stable and small enough that plain fetch is simpler than a
 * wrapper package, and it keeps this on the same "no new dependency"
 * footing as the rest of the AI plumbing.
 */

export type OllamaConfig = {
  host: string;
  model: string;
};

export class OllamaError extends Error {
  constructor(message: string, public readonly cause?: unknown) {
    super(message);
    this.name = "OllamaError";
  }
}

/**
 * Calls POST {host}/api/generate with stream:false and returns the raw
 * response text. Throws OllamaError on network failure, non-2xx, or an
 * empty response — callers decide how to record that against the Finding.
 */
export async function ollamaGenerate(
  config: OllamaConfig,
  prompt: string,
  opts: {
    timeoutMs?: number; format?: "json"; contextTokens?: number; think?: boolean;
    /** Longest reply, in tokens. */
    maxTokens?: number;
    /** Read the reply as it is written. Needed for answers over 5 minutes: without it nothing
     *  arrives until the end, and Node's fetch gives up after 300 s whatever timeoutMs says. */
    stream?: boolean;
    /** With stream: the reply so far, as it grows. */
    onText?: (text: string) => void;
    /** Stops the request; Ollama stops generating when the connection closes. */
    signal?: AbortSignal;
  } = {}
): Promise<string> {
  const url = `${config.host.replace(/\/+$/, "")}/api/generate`;
  const controller = new AbortController();
  const timeoutMs = opts.timeoutMs ?? 120_000;
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  const options = { ...(opts.contextTokens ? { num_ctx: opts.contextTokens } : {}), ...(opts.maxTokens ? { num_predict: opts.maxTokens } : {}) };

  let res: Response;
  let streamed: string | null = null;
  try {
    res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: config.model,
        prompt,
        stream: !!opts.stream,
        ...(opts.format ? { format: opts.format } : {}),
        // Ollama's default context is small; a long prompt (a report section's facts) needs more.
        ...(Object.keys(options).length ? { options } : {}),
        // Thinking models (gemma4, qwen3…) think first by default: slow, and a long prompt can use up
        // the output on thinking and leave the answer empty. Only false is sent (any model accepts it).
        ...(opts.think === false ? { think: false } : {}),
      }),
      signal: opts.signal ? AbortSignal.any([controller.signal, opts.signal]) : controller.signal,
    });
    if (opts.stream && res.ok) streamed = await readStream(res, opts.onText);
  } catch (err) {
    if (opts.signal?.aborted) throw new OllamaError("Stopped.", err);
    if (err instanceof OllamaError) throw err;
    if (controller.signal.aborted) {
      throw new OllamaError(`Ollama (model "${config.model}") did not finish within ${Math.round(timeoutMs / 60_000)} minutes. Ask for less at once, or use a faster model.`, err);
    }
    throw new OllamaError(
      `Could not reach Ollama at ${config.host} (model "${config.model}"). Is Ollama running and is the host/model configured correctly in Settings?`,
      err
    );
  } finally {
    clearTimeout(timeout);
  }

  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new OllamaError(`Ollama returned ${res.status} ${res.statusText}: ${body.slice(0, 500)}`);
  }

  const data = streamed !== null ? { response: streamed } : ((await res.json()) as { response?: string });
  if (!data.response || !data.response.trim()) {
    throw new OllamaError("Ollama returned an empty response.");
  }
  return data.response;
}

/** Joins a streamed reply: one JSON object a line, each with the next piece of text. */
async function readStream(res: Response, onText?: (text: string) => void): Promise<string> {
  const reader = res.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = "", text = "", done = false;
  const line = (l: string) => {
    if (!l.trim()) return;
    const o = JSON.parse(l) as { response?: string; done?: boolean; error?: string };
    if (o.error) throw new OllamaError(`Ollama stopped: ${o.error}`);
    text += o.response ?? "";
    done ||= !!o.done;
  };
  for (;;) {
    const part = await reader.read();
    if (part.done) break;
    buffer += decoder.decode(part.value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    lines.forEach(line);
    if (text) onText?.(text);
  }
  line(buffer);
  if (!done) throw new OllamaError("Ollama closed the connection before finishing its reply.");
  return text;
}

export type OllamaModelInfo = {
  name: string;
  size: number;
  modifiedAt: string | null;
};

/** GET {host}/api/tags — used by Settings to verify connectivity/model availability. */
export async function ollamaListModels(host: string): Promise<OllamaModelInfo[]> {
  const url = `${host.replace(/\/+$/, "")}/api/tags`;
  const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new OllamaError(`Ollama returned ${res.status} ${res.statusText}`);
  const data = (await res.json()) as { models?: { name: string; size?: number; modified_at?: string }[] };
  return (data.models ?? []).map((m) => ({
    name: m.name,
    size: m.size ?? 0,
    modifiedAt: m.modified_at ?? null,
  }));
}

/** GET {host}/api/version — cheapest possible reachability probe. */
export async function ollamaPing(host: string): Promise<{ ok: boolean; version?: string; error?: string }> {
  try {
    const res = await fetch(`${host.replace(/\/+$/, "")}/api/version`, { signal: AbortSignal.timeout(5_000) });
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
    const data = (await res.json()) as { version?: string };
    return { ok: true, version: data.version };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Unreachable" };
  }
}

/** DELETE {host}/api/delete — removes a previously-pulled model. */
export async function ollamaDeleteModel(host: string, model: string): Promise<void> {
  const res = await fetch(`${host.replace(/\/+$/, "")}/api/delete`, {
    method: "DELETE",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new OllamaError(`Failed to delete model "${model}": ${res.status} ${body.slice(0, 300)}`);
  }
}

export type OllamaPullProgress = {
  status: string;
  digest?: string;
  total?: number;
  completed?: number;
};

/**
 * POST {host}/api/pull — streams newline-delimited JSON progress events as
 * Ollama downloads the model's layers. Ollama itself performs and owns the
 * download (to its own models directory); this just consumes the stream
 * and forwards each event to onProgress so the caller can persist/poll it.
 * Resolves once Ollama reports the pull complete ({status:"success"}).
 */
export async function ollamaPullModel(
  host: string,
  model: string,
  onProgress: (progress: OllamaPullProgress) => void
): Promise<void> {
  const res = await fetch(`${host.replace(/\/+$/, "")}/api/pull`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model, stream: true }),
  });

  if (!res.ok || !res.body) {
    const body = await res.text().catch(() => "");
    throw new OllamaError(`Failed to start pull for "${model}": ${res.status} ${body.slice(0, 300)}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let sawSuccess = false;

  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      if (!line.trim()) continue;
      let evt: OllamaPullProgress;
      try {
        evt = JSON.parse(line);
      } catch {
        continue;
      }
      if (evt.status === "success") sawSuccess = true;
      onProgress(evt);
    }
  }

  if (!sawSuccess) {
    throw new OllamaError(`Pull for "${model}" ended without a success confirmation from Ollama.`);
  }
}
