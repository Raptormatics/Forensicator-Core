/**
 * Suggested prompts for the AI Analyst. Each names the context it works best with: choosing one
 * fills the prompt box (the analyst edits it freely) and selects those sources, where the case has
 * them. Written the way a good DFIR question is asked: a goal, the evidence to weigh, and the shape
 * of the answer wanted.
 */
import type { SourceId } from "./sources";

export type PromptTemplate = { id: string; group: string; title: string; prompt: string; sources: SourceId[] };

export const PROMPT_TEMPLATES: PromptTemplate[] = [
  {
    id: "triage-summary", group: "Triage", title: "What happened here?",
    prompt: "Give me a triage summary of this case: what most likely happened, which hosts and accounts are involved, and how confident you are. List the three most important findings with why each matters, and what I should look at next.",
    sources: ["findings", "timeline", "iocs", "notes"],
  },
  {
    id: "attack-timeline", group: "Triage", title: "Attack timeline with ATT&CK",
    prompt: "Build a chronological attack timeline from the earliest suspicious activity to the latest. For each step give the time (UTC), host, what happened, and the MITRE ATT&CK tactic and technique it maps to. Mark gaps where the evidence does not show how one step led to the next.",
    sources: ["findings", "timeline", "logs", "host"],
  },
  {
    id: "gaps", group: "Triage", title: "What haven't I looked at?",
    prompt: "Based on what has been collected and the findings so far, what parts of this case are under-examined? Point out hosts, data sources or time periods with activity but no analysis, and questions the current evidence raises but does not answer.",
    sources: ["findings", "timeline", "notes", "iocs"],
  },
  {
    id: "persistence", group: "Hunting", title: "Find persistence",
    prompt: "Look for persistence mechanisms: autorun keys, services, scheduled tasks, startup items and anything executed repeatedly from unusual paths. Rank what you find by how suspicious it is and explain why, separating likely-malicious from likely-legitimate software.",
    sources: ["host", "findings", "logs"],
  },
  {
    id: "lateral", group: "Hunting", title: "Lateral movement",
    prompt: "Find evidence of lateral movement between hosts: remote logons, admin share or remote service use, PsExec/WMI/WinRM/RDP, and internal connections from unexpected processes. For each, give source host, destination, account, time and the evidence.",
    sources: ["logs", "ram", "pcap", "findings"],
  },
  {
    id: "exfil", group: "Hunting", title: "Data exfiltration",
    prompt: "Is there evidence of data leaving the environment? Look at large or long outbound flows, unusual destinations and domains, archive or staging tools, and cloud-storage or file-transfer activity. Give volumes and times where the data shows them.",
    sources: ["pcap", "ram", "logs", "iocs"],
  },
  {
    id: "c2", group: "Hunting", title: "Command and control",
    prompt: "Look for command-and-control: beacon-like repeated connections, suspicious DNS names, rare external destinations, and the processes that made them. Tie each network indicator to a process and host where the evidence allows.",
    sources: ["pcap", "ram", "iocs", "findings"],
  },
  {
    id: "memory-vs-disk", group: "Correlation", title: "Memory vs disk",
    prompt: "Compare the processes in memory with the execution evidence on disk (Prefetch, Amcache, Shimcache, BAM). Which processes in memory have no matching disk evidence, run from unusual paths, or have unusual parents? Which disk artifacts show tools that are no longer running?",
    sources: ["ram", "host", "findings"],
  },
  {
    id: "ioc-sweep", group: "Correlation", title: "Sweep the indicators",
    prompt: "Take the case's indicators and check where each one appears across the other data: logs, memory connections, network captures and host artifacts. For every indicator seen in more than one place, explain what the combination shows.",
    sources: ["iocs", "logs", "ram", "pcap", "host"],
  },
  {
    id: "account", group: "Correlation", title: "Follow an account",
    prompt: "Follow the account <username> through the case: where and when it logged on, what it ran, and what it connected to. Flag anything unusual for that account.",
    sources: ["logs", "host", "ram", "findings"],
  },
  {
    id: "process", group: "Correlation", title: "Explain a process",
    prompt: "Tell me everything the evidence shows about <process name>: when and where it ran, its parent and command line, its network connections, how it got onto the host, and whether it persists. Is it malicious?",
    sources: ["ram", "host", "logs", "findings"],
  },
  {
    id: "exec-summary", group: "Reporting", title: "Executive summary draft",
    prompt: "Write a short executive summary of this incident for non-technical leadership: what happened, the business impact the evidence supports, whether it is contained, and the recommended actions. No jargon; state uncertainty plainly.",
    sources: ["findings", "timeline", "notes"],
  },
];
