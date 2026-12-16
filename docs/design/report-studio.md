# Report Studio

Status: decided (2026-12-16); R1–R4 built. Follows the Evidence Store
(`evidence-store-and-disk-images.md`), whose items reports will cite.

## 1. Why

Core's reports today (`src/lib/reports/`, `/api/reports/generate`) are generated, fixed
documents: an executive or technical PDF (pdfmake), or CSV/JSON/XLSX/ZIP exports of a case's
data. An analyst can't write in them, choose what goes in, cite evidence, or produce the
document a client or a court actually receives. That document is today written in Word, by hand,
from copied screens and tables.

The Report Studio is where that document is written: a draft per case, started from the case's
own data, edited in Forensicator, citing evidence that stays linked to its hash and chain of
custody, reviewed, frozen, and exported as PDF and Word.

## 2. What Kogarasu does (studied for ideas; its code is AGPL and not used)

- Drafts per case, generated from case facts, with a "what is included and why" panel: cited
  observations in; unresolved, false-positive, detector-only and duplicate records out, each
  counted, with the selection rules shown.
- A contenteditable editor (`execCommand`) with tables, links, page breaks, paste sanitising.
- Numbered revisions with optimistic concurrency ("a newer revision is available").
- English and French drafts.
- Literal masking rules applied at export, with a preview the analyst must confirm.
- Word output by round-tripping through LibreOffice Writer, with per-case Office templates.
- Incident intake and destruction certificates derived from case facts.

What we keep: the scoped first draft with its reasons, revisions, masking with confirmed
preview. What we do differently: a structured editor instead of `execCommand` (deprecated, and
it produces HTML we would have to sanitise and re-parse for every export), and exports built
from that structure, with no LibreOffice on the server.

## 3. Concepts

| Concept | Meaning |
|---|---|
| **Report** | A document for one case: title, template, language, status, the latest revision. A case can have several (an interim and a final report, a client and an internal version). |
| **Revision** | An immutable saved state of the report's content (editor JSON). Saving makes a new revision; nothing is overwritten. |
| **Block** | A piece of the document: paragraph, heading, list, table, image, page break, and Forensicator's own blocks below. |
| **Live block** | A block that shows case data and can be refreshed: a findings table, a timeline excerpt, an IOC list, an evidence register. It stores its query and the rows it showed at the last refresh, so a frozen report never changes. |
| **Citation** | An inline reference to an evidence item, a finding, a timeline event, a host-artifact record or a file inside a disk image. Rendered as a numbered reference; the **Evidence cited** appendix lists each with its hash, where it came from and its custody summary. |
| **Template** | The skeleton a new report starts from (sections, live blocks, wording), and its look (cover page, header/footer, logo, fonts). Built-in: Incident report, Forensic examination report, Executive summary. Organisations add their own. |
| **Masking rule** | A literal or alias applied at export only ("j.smith@corp.com" → "User A", hostnames, IPs, any text). The stored report is never altered. |
| **Final** | A revision marked final: locked, its exports generated and hashed (SHA-256), recorded with who finalised it and when. Later changes start a new version. |

## 4. Writing

- **Editor:** TipTap (ProseMirror; MIT, so compatible with Core's BSL). Structured JSON
  document, collaborative-safe schema, custom nodes for live blocks and citations, clean
  paste (only the schema's marks and nodes survive).
- **Toolbar:** headings, bold/italic/underline, lists, tables (add/remove rows and columns,
  header row), links, images (from the Evidence Store or uploaded into it), page break,
  callout (note/warning), code/monospace for paths, hashes and commands.
- **Insert from the case:** a side panel with tabs Findings, Timeline, IOCs, Evidence,
  Host Artifacts, Disk images. Drag or click to insert a citation or a live block; filters as on
  the case pages.
- **Citations** are typed (`[[evidence:<id>]]`, `[[finding:<id>]]`, …) in the JSON. A cited item
  deleted later stays cited by its frozen snapshot (name, hash), shown as "no longer in the
  case".
- **Revisions:** autosave every few seconds of idle time into a working copy; **Save**
  creates a revision with an optional comment. Opening a revision older than the latest is read
  only, with "Restore as new revision". Concurrent editors: optimistic (Kogarasu's approach),
  with a clear "someone saved a newer revision" banner and a side-by-side diff. Real-time
  co-editing (Yjs) is possible later on the same editor but is not in this design.

## 5. Starting a report

**New report** on the case page (and a **Reports** section in the sidebar listing every case's
reports). Choose a template, language and title. The first draft is assembled from the case:

- Case summary, scope and timeline of the investigation from the case record and notes.
- Findings: confirmed and true-positive findings in; false positives, unreviewed detector-only
  hits and duplicates out, each counted in a **What is included and why** panel (as Kogarasu),
  with the rule that put it there. The analyst can bring any back.
- Evidence register: every Evidence Store item of the case with hashes, acquisition notes and
  custody summary; images with their verify result.
- Host/log/PCAP/RAM analyses: one section each when the case has them, with their key findings
  as live blocks.
- IOCs table; Recommendations and Conclusion left as headed placeholders.

**AI assistance (optional):** when the case's organisation has Forensicator AI configured
(Ollama, as already used for finding analysis), "Draft this section" writes a first version of
narrative sections (executive summary, conclusion) from the cited data. It is inserted as a
suggestion the analyst accepts or edits, marked as AI-drafted in the revision history. Off when
AI is not configured.

## 6. Review and final

Statuses: **Draft → In review → Final**. "Request review" (any analyst), "Approve" (another
analyst; with the Enterprise overlay, a role able to approve) and "Return with comments".
Comments anchored to text ranges (our own comment mark; TipTap's ready-made comments
extension is a paid Pro add-on, and only the MIT core and free extensions are used). **Finalise** locks the revision,
refreshes nothing (live blocks keep the rows they showed), generates the exports, stores them
in the case's **Evidence Store** under `Reports/<report title>/<version>/` with their SHA-256,
and records finalisation in each cited item's custody ("cited in final report …"). Closed cases:
reports can be read and exported, not edited (as the Evidence Store).

## 7. Export

- **PDF** with pdfmake (already in Core): the editor JSON mapped node by node; cover page,
  header/footer, page numbers, table of contents from headings, citation numbering and the
  Evidence cited appendix. No headless browser on the server.
- **Word (.docx)** with the `docx` library (MIT): the same mapping; styles named so an
  organisation's Word template can restyle it. Organisation letterhead: a `.docx` template whose
  header/footer and styles are applied (via `docx` patching), not LibreOffice.
- **HTML** (single file, for e-mail or a portal) and **Markdown** (for tickets) as cheap extras.
- **Masking at export:** choose masking rules (saved per case or organisation), preview the masked
  document, tick "I reviewed the masked preview", then export. The export records which rules
  were applied.
- Every export is generated server-side by a BullMQ job (large reports, images), and every
  final export is hashed and stored in the Evidence Store.

## 8. Data model (sketch)

```prisma
model CaseReport {          // "Report" is taken by the generated reports
  id, caseId, organizationId, title, templateId, language, status (draft|review|final),
  currentRevisionId, finalRevisionId?, createdById, createdAt, updatedAt
}
model CaseReportRevision {
  id, reportId, number, content Json, comment?, createdById, createdAt,
  aiAssisted Boolean, snapshot Json?   // rows of live blocks and cited items as of this revision
}
model CaseReportComment { id, reportId, revisionId, anchor Json, body, authorId, resolvedAt? }
model ReportTemplate { id, organizationId?, name, description, content Json, style Json, builtIn }
model ReportMaskRule { id, organizationId?, caseId?, find, replace, kind (literal|alias|regex) }
model CaseReportExport { id, reportId, revisionId, format, masked Json, evidenceItemId?, sha256, createdById, createdAt }
```

Plain id columns, as the Evidence Store, so `shared-models.prisma` (overlay) is untouched.

## 9. Phases

| Phase | Delivers |
|---|---|
| **R1. Editor and revisions** | CaseReport + revisions, TipTap editor with toolbar, Insert-from-case panel with citations and live blocks, templates (built-in), generated first draft with the included/why panel, PDF export. |
| **R2. Word and masking** | DOCX export, organisation letterhead template, masking rules with confirmed preview, HTML/Markdown export. |
| **R3. Review and final** | Statuses, comments, approval, finalisation into the Evidence Store with hashes and custody entries, closed-case rules. |
| **R4. AI and more** | AI-drafted sections, French (and other) language packs for built-in wording, incident documents (intake form, evidence destruction certificate) derived from the case. |

## 10. Decisions needed

1. **Core or Enterprise?** The Evidence Store went to Core. The Report Studio could be Core
   entirely, or Core with R3's approval workflow and organisation templates/letterheads as
   Enterprise.
2. **Editor:** TipTap (recommended) or a simpler Markdown editor with preview (less to build,
   weaker tables and layout control).
3. **Word export without LibreOffice** (recommended: `docx` library, templates for letterhead and
   styles), or install LibreOffice on the server to convert from HTML/ODT (heavier, closer
   fidelity to arbitrary Word templates).
4. **AI drafting** in R4 as described (optional, off without AI configured), or leave AI out.
5. **Existing generated reports** (executive/technical PDF): keep them as they are next to the
   studio, or turn them into built-in templates of the studio and retire the old generator.

## 11. Decisions (2026-12-16)

1. **Core, with Enterprise parts:** the studio is Core; the review/approval workflow (R3's
   Request review / Approve / Return) and organisation letterheads (R2's .docx letterhead
   templates) are Enterprise (overlay). Core keeps Draft → Final (finalise without approval).
2. **Editor:** TipTap (MIT core and free extensions only).
3. **Word export:** the `docx` library; no LibreOffice.
4. **AI drafting:** yes (R4), optional, off without AI configured.
5. **Existing generated reports:** become built-in studio templates (Executive summary,
   Technical report); the old generator is retired. Reports generated before stay downloadable.

## 12. Notes from building R1–R2

- **Word's table of contents** is written as a plain TOC field, not the `docx` library's
  TableOfContents: its content-control wrapper makes Word 16 crash when a document is closed
  after "Save as PDF" (found by converting exports through Word). Word fills the field in when
  the document opens.
- **Letterheads** are poured in with `docx`'s patchDocument; placeholders split across runs
  (as Word writes them after editing) are filled in. Lists are typed bullets and numbers in
  letterhead exports, since the letterhead's numbering definitions can't be relied on.
- **Masking** runs on the export model, so every format is masked alike; the preview's token
  binds the user, the exact content and the rules, for an hour. Text split by formatting is not
  matched: the preview, with every replacement highlighted, is the check.
- **Evidence register:** files extracted from an image are one summary row per image by default
  (`includeDerived` lists them all).
- **Comments** are anchored by quote (the text, with up to 40 characters around it, within one
  text block) instead of a mark in the document: commenting never changes the report, so a
  report locked in review can be commented on, and a comment whose text was edited away says so.
- **Finalise** claims the report in the database (status `finalising`, only from the expected
  status and revision) so it runs once; exports are rendered before anything is stored, and the
  status is restored if anything fails. Final exports are stored with `finalizeStoredItem` like
  any upload. Approval (Enterprise) finalises in the same call, as the approver.
- **Comments are Enterprise** (decided 2026-12-16, after R3): Core has a comments slot; the
  model, routes and panel are in the overlay.
- **Languages:** one typed `Phrases` object per language (`i18n.ts`): templates, table titles and
  columns, severity names, custody actions and what exports add. Case data is never translated.
- **AI drafting** gives the model grouped findings, deduplicated timeline events and the evidence
  with short ids ([F3], [T2], [E1]) that become citations; made-up ids are dropped. Ollama calls
  for drafts set a context size from the prompt length and `think: false` (thinking models were
  slow and could return an empty answer). Revisions saved after an insert are AI-assisted; each
  request is audited with provider and model.
- **Final reports' stored files** are left out of evidence registers and AI facts: they are the
  case's output, not evidence.

