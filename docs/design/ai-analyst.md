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
   before services. Host artifacts of every type (`host-artifacts.ts`) are read through one query and
   sorted into ten categories, entries the parsers flagged first; of a type with over 20,000 entries
   the newest are ranked, and the model is told. Network conversations are added up per client and
   server, with the interval between connections. Every log question also gets a logon table counted in SQL from sshd's own lines
   and Windows 4624/4625 events, with any success within an hour of a failure.
4. **Source analysts.** Only when the evidence exceeds 45,000 characters: one call per step writes
   cited notes. Local models read far faster than they write, so one long prompt is preferred.
5. **Synthesis.** The lead analyst also gets the list of searches with row counts, including failed
   searches and sources that were not selected, so "not found" and "not read" stay distinct.

Plain completions are used rather than native tool calling, so every configured provider works.

`completePlan` also widens plans that are too narrow: a host-artifact plan of one or two categories
gets a sweep of them all, and a single RAM or PCAP step reads both its halves.

## Rules the code keeps

- **Citations.** Ids not given to the model are removed. Ids are numbered afresh for each answer, so
  they are stripped from earlier answers before those are used as context.
- **Evidence is untrusted.** Log lines and command lines may be written by an attacker. Prompts say
  never to follow instructions in evidence; the model has no tools, and its output is rendered as
  text, never HTML.
- **Context size.** Log text measures about 1.8 characters a token. Ollama silently drops what does
  not fit, so `contextTokensFor` assumes that, not the usual 3.5 to 4.
- **Answers are streamed** from every provider: they are shown as they are written (the row is updated
  about once a second, citations checked each time), and Node's fetch gives up after 5 minutes of
  silence.
- **Dates.** A collector finding's date is its import time: labelled "recorded", never filtered on.
- **Rule findings are leads.** Prompts say what is normal on a healthy Windows; small models otherwise
  repeat a rule's title as a verdict.
- **Where data goes.** `isExternalAi` decides from the address, not the provider's name: an
  OpenAI-compatible service may be on the next desk or on the internet.
- **Access** follows the case: other organizations' cases are not found, read-only roles can read but
  not ask, closed cases accept no questions. Everyone with access to a case sees its conversations.
- **Reports** (`to-report.ts`). An answer is added as a section in a new revision marked AI-assisted,
  on top of any autosaved edits; refused while someone else is editing (autosaved in the last two
  minutes). Records Report Studio has no kind for are cited as `record`.
- **Saved prompts** are personal; the organization's shared ones are Enterprise.
- **All of a case's data is selected by default**: what isn't selected can't be found. Sources the
  planner did not ask for are then read more briefly.
- **Audit.** Once case data has been sent to the model, the answer is logged however it ends: outcome,
  provider, model, plan and the ids of every record retrieved for it.
- **Cancelling** sets the row to cancelled; the runner watches the row, drops the connection to the
  model (Ollama then stops generating) and never writes over it. Deleting the conversation does the
  same. Anyone who may ask can cancel, since one answer is worked out at a time.
- **Interrupted answers** (a restart) are failed when the job is picked up again, not retried.

## Core and Enterprise

Core has the whole feature. Every feature that sends case data to the AI service goes through
`openCaseAi` (`src/lib/ai/case-ai.ts`): the analyst, Analyze with AI, correlation explanations and
report drafts. It asks `src/lib/ai/policy.ts` what is allowed, masks the prompt and restores the
reply. Core's policy file allows everything and masks nothing; the overlay replaces it.

**AI policy (Enterprise, built 2026-12-18).** Per organization, Settings → AI Policy: who may use AI,
which data may go to a service on the network and to one outside it, what is masked. Defaults: all
allowed, everything masked for a cloud service. Checked when asking and again when the answer is
worked out, as either the policy or the service may have changed; earlier answers that used data the
service may not get are left out of the history. Records with no organization get the strictest of
all policies. A lapsed license stops editing, not enforcement.

**Masking (Enterprise, `src/lib/ai/masking.ts`).** The whole prompt is masked, not only the evidence:
questions, summaries and history name things too. One code per value for the whole answer, so the
planner can filter by a code and the search runs on the real value. Names come from the case's
records (hosts, accounts, owners of profile folders) and from the form of the text. Not recognised:
names only in free text (organizations list their own words), encoded data.

**Shared prompts (Enterprise, built 2026-12-19).** `AiSharedPrompt`, one list per organization. Any
analyst may share; the author and organization admins change and delete; only admins pin. Shown in the
Prompts menu through the slot `components/enterprise-slots/ai-analyst.tsx`.

**Questions across cases (Enterprise, built 2026-12-19).** The runner in Core reads any number of cases
(`AiConversation.comparedCaseIds`); `cross-case.ts` decides who may add them, and Core's stub refuses.
A conversation belongs to the case it was asked from: that one must be open, the others may be closed.
Up to four others, all of the same organization, fixed for the conversation.

- *Shared values come from SQL, not the model.* `sharedValues` compares hosts, findings, indicators,
  accounts, programs and hashes over every record of the selected sources, leaving out private
  addresses, built-in accounts and the correlation whitelist. The model gets 30 telling and 8 ordinary
  ones at most, as `[V1]` rows; the planner sees 15 telling ones.
- *The code grades each value, the model does not.* Telling: hardly any host outside these cases has it,
  or threat intelligence knows it as bad. Ordinary: common services (`common-services.ts`), files in system
  folders, common programs, the same rule firing. Shown ungraded values, gemma4 was "highly confident" of a
  campaign because three cases had visited the same news site. A bare common site stays ordinary even
  when a feed lists it: one rates https://github.com/ at 100.
- *Names in the question are looked up exactly* in every case and source (`namesToLookUp`), and the result,
  found or NOT FOUND per case, is given next to the question. Without it the model placed an account in
  two cases whose searches had found nothing.
- *Each case is read separately.* A planner step names a case or "all"; `planAcross` then completes the
  plan for each case. Rows per step shrink with the number of cases.
- *One prompt if it fits* (45,000 characters), so the model compares the rows themselves. If not, one
  analyst per case writes notes and the lead analyst compares those.
- *Every citation says which case it is from.* In a report, a record of another case is cited as
  "CASE-0007 finding", never as one of the report's own.
- *Access* to the conversation needs access to every case in it. It is deleted with any of them, as the
  answers quote them all. The audit log gets one entry per case, with that case's records.

**Scheduled questions (Enterprise, built 2026-12-19).** `AiSchedule`: asked when evidence is added, daily or
weekly. `schedule-runner.ts` looks once a minute, in the web process, where the analyst's worker is: a second
worker in the workers process would run two model calls at once.

- *What is new is worked out in code* (`schedule-changes.ts`), by comparing what the case holds with what it
  held at the last answer. The model gets it as a list (`AiMessage.changes`) and the page shows the same list.
  Asked to find out by itself, a model reports whatever its last answer left out as new.
- *New evidence is read by itself first* (`freshSteps`, `CaseContext.limitedTo`): a new log's 60 rows would
  otherwise be lost among 200,000 old ones.
- *Only its own last answer is given as history*, not the follow-ups people asked in between.
- *It runs with its author's rights*, and the license, case, policy and access are checked at every run. What
  waiting can't put right (a lost account, a deleted case) pauses it.
- *People go first*: scheduled answers have a lower queue priority, and at most two are queued at once, so
  none waits long enough to be taken for lost (`STALE_MS`).
- *An empty list of sources means everything*, decided when it is asked, so a kind of data added later is read.
- *Emails* say that there is an answer and link to it, never what it says.

The worker starts on first use because the overlay replaces `instrumentation.ts`. The overlay also
replaces the sidebar, the case page and the case DELETE route: changes there are made in both.

## Not built

Core: bookmarking cited records.

## Signing in with a ChatGPT or Gemini account

Looked at on 2026-12-18 and not built. Google forbids other software from using Gemini account
sign-in. OpenAI offers "Sign in with ChatGPT" to selected commercial partners (waitlist) and to open
source apps; its pages don't say whether a source-available (BSL) product counts. The open source
flow returns to 127.0.0.1 on the user's own computer, and credentials may not be shared, so one
person's plan could not serve everyone on a Forensicator server. Use API keys.
