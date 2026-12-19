/**
 * The one way case data goes to the AI service: checks the organization's AI policy, masks what it
 * says to mask in the whole prompt, and restores the real values in the reply, so callers work with
 * real names throughout. Do not call generateAiCompletion with case data directly.
 */
import { generateAiCompletion, isExternalAi, AiProviderError, type AiProviderConfig } from "./provider";
import { aiPolicy, caseMasker, type AiPolicy, type AiUse, type MaskScope } from "./policy";
import type { AuthActor } from "@/lib/auth/api-guard";

type Options = NonNullable<Parameters<typeof generateAiCompletion>[2]>;

export type CaseAi = {
  policy: AiPolicy;
  external: boolean;
  /** jsonReply: the prompt asks for JSON without using json mode. */
  complete(prompt: string, opts?: Options & { jsonReply?: boolean }): Promise<string>;
  /** Values masked so far, by kind; null when masking is off. */
  masked(): Record<string, number> | null;
};

export async function openCaseAi(config: AiProviderConfig, scope: Omit<MaskScope, "external"> & { use: AiUse; actor?: AuthActor | null }): Promise<CaseAi> {
  const external = isExternalAi(config);
  const { use, actor, ...mask } = scope;
  const policy = await aiPolicy({ use, organizationId: scope.organizationId, external, actor: actor ?? null });
  const masker = policy.allowed ? await caseMasker({ ...mask, external }) : null;
  return {
    policy, external,
    masked: () => masker?.counts() ?? null,
    async complete(prompt, { jsonReply, ...opts } = {}) {
      if (!policy.allowed) throw new AiProviderError(policy.reason ?? "Your organization's AI policy does not allow this.");
      if (!masker) return generateAiCompletion(config, prompt, opts);
      const { onText } = opts;
      const reply = await generateAiCompletion(config, `${masker.note}\n\n${masker.mask(prompt)}`, {
        ...opts, ...(onText ? { onText: (t: string) => onText(masker.unmask(masker.settled(t))) } : {}),
      });
      return masker.unmask(reply, { json: opts.json || jsonReply });
    },
  };
}

/** "3 host names, 2 account names", for traces and messages. */
export function maskedText(counts: Record<string, number> | null): string | null {
  const parts = Object.entries(counts ?? {}).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`);
  return parts.length ? `masked before sending: ${parts.join(", ")}` : null;
}
