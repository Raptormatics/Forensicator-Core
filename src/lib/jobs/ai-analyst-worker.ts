/**
 * AI Analyst queue and worker. Answers run in the background (several model calls, minutes on a
 * local model) while the page polls the answer's row.
 *
 * The worker starts itself on first use (enqueueAnswer, or the page's polling via
 * ensureAnalystWorker) rather than from instrumentation.ts, which the Enterprise overlay replaces
 * with its own copy: Core and Enterprise both get it without the overlay changing.
 */
import { Queue, Worker } from "bullmq";
import { getRedisConnection } from "./redis";
import { runAnswer } from "@/lib/ai-analyst/run";

const QUEUE = "forensicator-ai-analyst";
type JobData = { answerId: string };

const g = globalThis as unknown as { __aiAnalystWorker?: Worker<JobData>; __aiAnalystQueue?: Queue<JobData> };

function queue(): Queue<JobData> {
  // One model call at a time against the same AI service (as the finding enrichment worker); no
  // automatic retry: the analyst sees the failure and asks again.
  return (g.__aiAnalystQueue ??= new Queue<JobData>(QUEUE, { connection: getRedisConnection(), defaultJobOptions: { attempts: 1, removeOnComplete: 200, removeOnFail: 200 } }));
}

export function ensureAnalystWorker(): void {
  if (g.__aiAnalystWorker || process.env.NEXT_RUNTIME === "edge") return;
  const worker = new Worker<JobData>(QUEUE, (job) => runAnswer(job.data.answerId), {
    connection: getRedisConnection(),
    concurrency: 1,
    // BullMQ renews the lock while this process lives, however long the model takes, so a short
    // one only decides how soon an answer cut off by a restart is noticed (runAnswer fails it).
    lockDuration: 60_000,
  });
  worker.on("error", (err) => console.error("[ai-analyst-worker]", err));
  g.__aiAnalystWorker = worker;
  console.log("[ai-analyst-worker] started");
}

/** Takes an answer nobody has started on out of the queue (one being worked on stops by itself). */
export async function dequeueAnswer(answerId: string): Promise<void> {
  const job = await queue().getJob(answerId);
  if (job && !(await job.isActive())) await job.remove().catch(() => {}); // just started: it stops itself
}

/** background: taken up only when nobody's own question is waiting (BullMQ: no priority goes first). */
export async function enqueueAnswer(answerId: string, opts: { background?: boolean } = {}): Promise<void> {
  ensureAnalystWorker();
  await queue().add("answer", { answerId }, { jobId: answerId, ...(opts.background ? { priority: 10 } : {}) });
}
