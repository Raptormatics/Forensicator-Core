/**
 * Multi-provider LLM completion client for Forensicator AI. Mirrors the
 * free collector's ForensicatorAiClient.ps1 provider support (same
 * provider names, same design: local-first, but commercial APIs are a
 * first-class option for customers who'd rather not run their own LLM).
 *
 * Model management (list/pull/delete pulled weights — see ollama.ts) is
 * Ollama-specific and has no equivalent for hosted commercial APIs, so it
 * stays in ollama.ts; this file is just "send a prompt, get text back"
 * across all providers.
 */
import { ollamaGenerate, OllamaError } from "./ollama";

export type AiProvider = "ollama" | "openai" | "openai_compatible" | "azure_openai" | "anthropic";

export type AiProviderConfig = {
  provider: AiProvider;
  /**
   * Ollama: base URL of the Ollama daemon (e.g. http://localhost:11434).
   * openai_compatible: base URL of the OpenAI-shaped API, with or without its version (see chatUrl).
   * azure_openai: the FULL chat-completions URL for your deployment,
   *   including ?api-version=... (Azure's URL shape is deployment-based,
   *   not model-based, so there's no clean way to derive it from a plain
   *   host+model pair) — e.g.
   *   https://my-resource.openai.azure.com/openai/deployments/my-gpt4/chat/completions?api-version=2024-06-01
   * openai / anthropic: ignored — their public API endpoint is used.
   */
  host: string;
  model: string;
  apiKey: string | null;
};

export class AiProviderError extends Error {
  constructor(message: string, public readonly cause?: unknown, /** HTTP status, when the service answered. */ public readonly status?: number) {
    super(message);
    this.name = "AiProviderError";
  }
}

const OPENAI_BASE = "https://api.openai.com";
const ANTHROPIC_BASE = "https://api.anthropic.com";

export async function generateAiCompletion(
  config: AiProviderConfig,
  prompt: string,
  opts: {
    timeoutMs?: number; contextTokens?: number; think?: boolean;
    /** Ask for a JSON object reply (Ollama format, OpenAI response_format; Anthropic: the prompt asks). */
    json?: boolean;
    /** Longest reply, in tokens (Anthropic needs a limit; default 1024). */
    maxTokens?: number;
    /** Ollama: read the reply as it is written, for answers that take over 5 minutes. */
    stream?: boolean;
    /** Stops the request. */
    signal?: AbortSignal;
  } = {}
): Promise<string> {
  const timeoutMs = opts.timeoutMs ?? 120_000;

  switch (config.provider) {
    case "ollama": {
      try {
        return await ollamaGenerate({ host: config.host, model: config.model }, prompt, { timeoutMs, contextTokens: opts.contextTokens, think: opts.think, ...(opts.json ? { format: "json" as const } : {}), maxTokens: opts.maxTokens, stream: opts.stream, signal: opts.signal });
      } catch (err) {
        if (err instanceof OllamaError) throw new AiProviderError(err.message, err);
        throw err;
      }
    }

    case "openai":
    case "openai_compatible": {
      if (!config.apiKey) throw new AiProviderError(`An API key is required for the "${config.provider}" provider.`);
      const url = chatUrl(config.provider === "openai" ? OPENAI_BASE : config.host);
      return chatCompletion(url, { Authorization: `Bearer ${config.apiKey}` }, { model: config.model }, prompt, timeoutMs, opts, { own: config.provider === "openai", headroom: isExternalAi(config) });
    }

    case "azure_openai": {
      if (!config.host) throw new AiProviderError("azure_openai requires the full deployment chat-completions URL in the host field.");
      if (!config.apiKey) throw new AiProviderError("An API key is required for the \"azure_openai\" provider.");
      return chatCompletion(config.host, { "api-key": config.apiKey }, {}, prompt, timeoutMs, opts, { own: true, headroom: true });
    }

    case "anthropic": {
      if (!config.apiKey) throw new AiProviderError("An API key is required for the \"anthropic\" provider.");
      // Not config.host: the setting still holds the last Ollama address.
      const base = ANTHROPIC_BASE;
      const data = await postJson(`${base}/v1/messages`, timeoutMs, {
        "x-api-key": config.apiKey,
        "anthropic-version": "2023-06-01",
      }, {
        model: config.model,
        max_tokens: opts.maxTokens ? opts.maxTokens + REASONING_TOKENS : 1024,
        messages: [{ role: "user", content: prompt }],
      }, opts.signal);
      const text = Array.isArray(data?.content) ? data.content.filter((b: { type?: string }) => b?.type === "text").map((b: { text?: string }) => b.text ?? "").join("") : undefined;
      if (typeof text !== "string" || !text.trim()) {
        throw new AiProviderError(data?.stop_reason === "max_tokens" ? `${config.model} used its whole reply allowance without writing an answer.` : "Anthropic returned no completion text.");
      }
      return text;
    }

    default: {
      const exhaustiveCheck: never = config.provider;
      throw new AiProviderError(`Unknown AI provider: ${exhaustiveCheck}`);
    }
  }
}

/** The chat endpoint of an OpenAI-shaped service: most take /v1 after the host; an address that
 *  already names its version (Gemini's …/v1beta/openai) is used as it is. */
export function chatUrl(host: string): string {
  const base = host.trim().replace(/\/+$/, "").replace(/\/chat\/completions$/, "");
  return /\/v\d\w*(\/|$)/.test(new URL(base).pathname) ? `${base}/chat/completions` : `${base}/v1/chat/completions`;
}

/**
 * Whether case data sent to this provider leaves the network: shown before anything is sent. An
 * OpenAI-compatible service may be LM Studio on the next desk or a cloud one, so its address decides.
 */
export function isExternalAi(config: Pick<AiProviderConfig, "provider" | "host" | "model">): boolean {
  if (config.provider !== "ollama" && config.provider !== "openai_compatible") return true;
  // Ollama runs these on ollama.com, through the local server.
  if (config.provider === "ollama" && /[:-]cloud$/.test(config.model)) return true;
  let host: string;
  try { host = new URL(config.host).hostname.toLowerCase().replace(/^\[|\]$/g, ""); } catch { return true; }
  if (!host.includes(".") && !host.includes(":")) return false; // localhost, a container or a local name
  if (/\.(local|lan|internal|intranet|home|corp|localdomain|home\.arpa)$/.test(host)) return false;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)\d/.test(host)) return false;
  return !/^(::1|f[cd][0-9a-f]{2}:|fe80:)/.test(host);
}

/** Cloud models' hidden reasoning counts towards the reply limit: a limit meant for the answer
 *  needs this much room on top, or the answer comes back empty. */
const REASONING_TOKENS = 4000;

/** One question to an OpenAI-shaped chat API. `own`: OpenAI's models (also on Azure), which take
 *  max_completion_tokens. */
async function chatCompletion(url: string, headers: Record<string, string>, model: object, prompt: string, timeoutMs: number, opts: { json?: boolean; maxTokens?: number; signal?: AbortSignal }, service: { own: boolean; headroom: boolean }): Promise<string> {
  const limit = opts.maxTokens ? opts.maxTokens + (service.headroom ? REASONING_TOKENS : 0) : undefined;
  const body = (name: string, json: boolean) => ({
    ...model, messages: [{ role: "user", content: prompt }],
    ...(limit ? { [name]: limit } : {}), ...(json ? { response_format: { type: "json_object" } } : {}),
  });
  let name = service.own ? "max_completion_tokens" : "max_tokens", json = !!opts.json;
  let data: any;
  for (let tries = 0; ; tries++) {
    try { data = await postJson(url, timeoutMs, headers, body(name, json), opts.signal); break; }
    catch (e) {
      // Newer models take only max_completion_tokens, older services only max_tokens; some have no
      // JSON mode (the prompt asks for JSON anyway).
      const m = e instanceof AiProviderError && e.status === 400 ? e.message : "";
      if (tries < 2 && /max_(completion_)?tokens/.test(m)) name = name === "max_tokens" ? "max_completion_tokens" : "max_tokens";
      else if (tries < 2 && json && /response_format|json/i.test(m)) json = false;
      else throw e;
    }
  }
  const choice = data?.choices?.[0];
  const content = choice?.message?.content;
  if (typeof content !== "string" || !content.trim()) {
    throw new AiProviderError(choice?.finish_reason === "length" ? "The model used its whole reply allowance on reasoning and wrote no answer. Ask for less at once, or use another model."
      : choice?.finish_reason === "content_filter" ? "The AI service's content filter blocked the answer." : "The AI service returned no completion text.");
  }
  return content;
}

async function postJson(
  url: string,
  timeoutMs: number,
  headers: Record<string, string>,
  body: unknown,
  signal?: AbortSignal,
): Promise<any> {
  const until = Date.now() + timeoutMs;
  for (let tries = 0; ; tries++) {
    let res: Response, text: string;
    try {
      res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
        signal: AbortSignal.any([AbortSignal.timeout(Math.max(1, until - Date.now())), ...(signal ? [signal] : [])]),
      });
      text = await res.text();
    } catch (err) {
      if (signal?.aborted) throw new AiProviderError("Stopped.", err);
      if (Date.now() >= until) throw new AiProviderError(`${new URL(url).host} did not finish within ${Math.max(1, Math.round(timeoutMs / 60_000))} minutes.`, err);
      throw new AiProviderError(`Could not reach ${url}. Check the host/endpoint configuration in Settings.`, err);
    }
    if (res.ok) {
      try { return JSON.parse(text); } catch (err) { throw new AiProviderError(`${url} did not answer with JSON. Check the address in Settings.`, err); }
    }
    // Rate limits (free plans allow a few requests a minute) and brief outages: wait and try again.
    const wait = Math.min(60, Number(res.headers.get("retry-after")) || 10 * 2 ** tries) * 1000;
    if ([429, 502, 503, 529].includes(res.status) && tries < 3 && Date.now() + wait < until && !/insufficient_quota|billing/i.test(text)) {
      await new Promise<void>((r) => {
        const done = () => { clearTimeout(t); signal?.removeEventListener("abort", done); r(); };
        const t = setTimeout(done, wait);
        signal?.addEventListener("abort", done);
      });
      continue;
    }
    throw new AiProviderError(`${url} returned ${res.status} ${res.statusText}: ${text.slice(0, 500)}`, undefined, res.status);
  }
}

/** Cheap reachability probe used by the Settings > AI page's "Test Connection". */
export async function testAiProviderConnection(config: AiProviderConfig): Promise<{ ok: boolean; error?: string }> {
  try {
    await generateAiCompletion(config, "Reply with the single word: ok", { timeoutMs: 20_000 });
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Unknown error" };
  }
}
