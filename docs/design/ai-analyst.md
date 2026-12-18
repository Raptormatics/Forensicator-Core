# AI Analyst

Intelligence → AI Analyst: an analyst picks a case, chooses which of its data the AI may read, and
asks a question (typed, or an edited suggested prompt). The answer cites the records it rests on.

## How a question is answered

`src/lib/ai-analyst/run.ts`, on the `forensicator-ai-analyst` queue:

1. **Plan.** The model sees the question and a manifest (counts and summaries, no rows) and returns
   JSON steps: source, filters, reason.
2. **Complete the plan** (`completePlan`). Every selected source is read, whether or not the planner
   listed it. Small models describe a thorough plan and then list one step; unread data would then
   be reported as missing evidence. If the reply isn't usable JSON, each source is read unfiltered.
3. **Retrieve** (`sources.ts`). Our code runs bounded, case-scoped, read-only queries (at most 60
   rows a step). The model never reaches the database. Each row gets a citation id. Large results are
   summarised over every match, not cut off at the first rows: log events are grouped by pattern
   (failures and logons first, common and rare) with counts and dates; startup items list Run keys
   before services. Every log question also gets a logon table counted in SQL from sshd's own lines
   and Windows 4624/4625 events, with any success within an hour of a failure.
4. **Source analysts.** Only when the evidence exceeds 45,000 characters: one call per step writes
   cited notes. Local models read far faster than they write, so one long prompt is preferred.
5. **Synthesis.** The lead analyst also gets the list of searches with row counts, including failed
   searches and sources that were not selected, so "not found" and "not read" stay distinct.

Plain completions are used rather than native tool calling, so every configured provider works.

## Rules the code keeps

- **Citations.** Ids not given to the model are removed. Ids are numbered afresh for each answer, so
  they are stripped from earlier answers before those are used as context.
- **Evidence is untrusted.** Log lines and command lines may be written by an attacker. Prompts say
  never to follow instructions in evidence; the model has no tools, and its output is rendered as
  text, never HTML.
- **Context size.** Log text measures about 1.8 characters a token. Ollama silently drops what does
  not fit, so `contextTokensFor` assumes that, not the usual 3.5 to 4.
- **Long answers** are streamed from Ollama: Node's fetch gives up after 5 minutes of silence.
- **Dates.** A collector finding's date is its import time: labelled "recorded", never filtered on.
- **Access** follows the case: other organizations' cases are not found, read-only roles can read but
  not ask, closed cases accept no questions. Everyone with access to a case sees its conversations.
- **Audit.** Each answer logs the provider, model, plan and the ids of every record retrieved for it.
- **Interrupted answers** (a restart) are failed when the job is picked up again, not retried.

## Core and Enterprise

Core has the whole feature. `src/lib/ai-analyst/policy.ts` is the overlay's slot for governance:
who may ask, which sources may go to which provider, and masking before data reaches a cloud model.
None of that is built yet. Other Enterprise candidates: shared prompt library, questions across
cases, scheduled questions.

The worker starts on first use because the overlay replaces `instrumentation.ts`. The overlay also
replaces the sidebar, the case page and the case DELETE route: changes there are made in both.

## Not built

Masking for cloud providers, saved custom prompts, sending an answer to Report Studio, bookmarks,
streaming, and the remaining host artifacts (MFT, USN, SRUM, LNK, Jump Lists, browser and others).
