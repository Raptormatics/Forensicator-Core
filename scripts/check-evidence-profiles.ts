/**
 * Checks that every destination in the Analyse image profiles (src/lib/evidence/profiles/)
 * is a path the Host Artifacts collector-folder intake parses, so the profiles and
 * collector-layout.ts (which mirrors the collector) can't drift apart.
 *
 *   npx tsx scripts/check-evidence-profiles.ts
 */
import fs from "fs";
import path from "path";
import { classifyCollectorPath, SUPPORTED_COLLECTOR_ROLES } from "../src/lib/windows-artifacts/collector-layout";

type Rule = { label: string; src: string; dest: string };
const SAMPLE: Record<string, string> = {
  u: "alice", f: "", s: "", p: "Default", d: "Entries", q: "ReportArchive", sid: "S-1-5-21-1-2-3-1001",
  c: "L.alice", i: "{0d1b4e1a-0000-0000-0000-000000000000}",
};
// A file name that fits each rule's last source segment, for the {f} placeholder.
const SAMPLE_F: [RegExp, string][] = [
  [/setupapi/, "setupapi.dev.log"], [/SYSTEM\|SOFTWARE/, "SYSTEM"], [/Amcache/, "Amcache.hve"], [/NTUSER/, "NTUSER.DAT"], [/UsrClass/, "UsrClass.dat"],
  [/\\\.pf/, "CMD.EXE-0BD30981.pf"], [/\\\.lnk/, "report.docx.lnk"], [/automaticDestinations/, "5f7b5f1e01b83767.automaticDestinations-ms"],
  [/customDestinations/, "5f7b5f1e01b83767.customDestinations-ms"], [/SRUDB/, "SRUDB.dat"], [/Windows\\\.edb/, "Windows.edb"],
  [/\\\.log\)$/, "MPLog-20261201.log"], [/\\\$\[IR\]/, "$IABC123.txt"], [/wpndatabase/, "wpndatabase.db"], [/qmgr/, "qmgr.db"],
  [/\\\.job/, "At1.job"], [/pca/i, "PcaAppLaunchDic.txt"], [/setupapi/, "setupapi.dev.log"], [/\\\.mdb/, "Current.mdb"],
  [/History\|Shortcuts/, "History"], [/places/, "places.sqlite"], [/WebCacheV01/, "WebCacheV01.dat"], [/bin\|bmc/, "Cache0000.bin"],
  [/thumbcache/, "thumbcache_256.db"], [/PowerShell_transcript/, "PowerShell_transcript.HOST.abc.20261201.txt"],
  [/hosts\|lmhosts/, "hosts"], [/\\\.log\(\?:\\\.old\)\?/, "pfirewall.log"], [/\\\.xml/, "{guid}.xml"], [/lo_/, "CcmExec.log"], [/\\\.evtx/, "Security.evtx"],
];

let failures = 0;
const dir = path.join(__dirname, "..", "src", "lib", "evidence", "profiles");
for (const file of fs.readdirSync(dir).filter((f) => f.endsWith(".json"))) {
  const profile = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")) as { rules: Rule[] };
  for (const rule of profile.rules) {
    const fSample = SAMPLE_F.find(([re]) => re.test(rule.src))?.[1] ?? "x";
    const rest = /Artifacts\/Files\//.test(rule.dest) ? "conf.d/file.conf" : /WER/.test(rule.dest) ? "Report1/Report.wer" : /Tasks\//.test(rule.dest) ? "Microsoft/Windows/Defrag/ScheduledDefrag" : "file.bin";
    const dest = rule.dest.replace(/\{(\w+)\}/g, (_m, k: string) => (k === "f" ? fSample : k === "rest" ? rest : SAMPLE[k] ?? "x"));
    if (dest.startsWith("EVTX/")) continue; // event logs go to Log Analysis, not Host Artifacts
    const c = classifyCollectorPath(dest);
    // "log": Linux/macOS logs, which the folder send passes to Log Analysis.
    const ok = (c.kind === "artifact" && SUPPORTED_COLLECTOR_ROLES.has(c.role)) || c.kind === "sidecar" || c.kind === "log";
    if (!ok) { failures++; console.error(`${file}: ${rule.label}: ${dest} -> ${JSON.stringify(c)}`); }
  }
  console.log(`${file}: ${profile.rules.length} rules checked`);
}
if (failures) { console.error(`${failures} destination(s) the collector intake would not parse`); process.exit(1); }
