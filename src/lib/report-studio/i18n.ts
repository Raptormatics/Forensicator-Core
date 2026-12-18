/**
 * The wording Forensicator writes into reports, per language: template headings and guidance,
 * table titles and columns, and what exports add (contents, cover, "Evidence cited", DRAFT).
 * Case data (finding titles, file names, notes) is kept as recorded.
 *
 * A language is one Phrases object: adding one is adding an object here and to LANGUAGES. The
 * type makes sure no phrase is missing.
 */
import type { LiveKind, CitationKind } from "./doc";

export type Lang = "en" | "fr";
export const LANGUAGES: { id: Lang; name: string }[] = [{ id: "en", name: "English" }, { id: "fr", name: "Français" }];
export const langOf = (v: unknown): Lang => (v === "fr" ? "fr" : "en");

type N = (n: number) => string;

export type Phrases = {
  // Severity names as shown in reports
  severity: Record<string, string>;
  evidenceKind: Record<string, string>;
  citationKind: Record<CitationKind, string>;
  custodyAction: Record<string, string>;
  // Case facts
  facts: { case: string; severityStatus: string; opened: string; closed: string; hosts: string; preparedBy: string; reportDate: string; caseNotes: string; tags: string };
  // Tables of case data
  live: {
    titles: Record<LiveKind, string>;
    columns: Record<LiveKind, string[]>;
    analysesPerformed: string; keyEvents: string; mostSerious: string; findingsOf: (source: string) => string;
    hashed: string; matchesExpected: string; doesNotMatch: string; imageVerified: string; imageMismatch: string; linkedFrom: (loc: string) => string;
    extractedFrom: (n: number, image: string) => string; extractedFiles: string; eachHashed: string; listedInStore: string; someMismatch: string;
    imageGone: string;
  };
  // Exports
  out: {
    contents: string; preparedBy: (who: string) => string; draftBanner: string; draft: string; confidential: string;
    evidenceCited: string; showing: (shown: number, total: number) => string; dataAsOf: (when: string) => string; none: string;
    revision: (final: boolean, n: number, edits: boolean) => string; updateToc: string; imageNotExported: string; imageNotInMarkdown: string;
    custodyEvents: (n: number, since: string) => string; expectedHash: (h: string, ok: boolean) => string; heldInStore: string; linkedFromLoc: (loc: string, path: string) => string; notHashed: string;
  };
  // Templates
  tpl: {
    summary: (d: { caseNo: string; title: string; analyses: number; hosts: number; opened: string; findings: number; parts: string; high: number; evidence: number; extracted: number; iocs: number }) => string;
    fromSource: (n: number, source: string) => string;
    incident: { title: (t: string) => string; s1: string; s1ph: string; s2: string; s2ph: string; s3: string; s4: string; s4ph: string; s5: string; s6: string; s6ph: string; s7: string; s7ph: string; appendix: string };
    forensic: { title: (t: string) => string; s1: string; s1ph: string; s2: string; s2text: string; s3: string; s3text: string; s3ph: string; s4: string; s4ph: string; s5: string; s6: string; s6ph: string; s7: string; declaration: (who: string) => string };
    executive: { title: (t: string) => string; summary: string; summaryPh: string; keyFigures: string; figures: string[]; serious: string; recommendations: string; recommendationsPh: string };
    technical: { title: (t: string) => string; iocs: string; timeline: string; evidence: string };
    intake: {
      title: (t: string) => string; intro: string; reported: string; reportedRows: string[]; incident: string; incidentRows: string[];
      affected: string; affectedPh: string; indicators: string; indicatorsPh: string; actions: string; actionsPh: string;
      contacts: string; contactCols: string[]; contactRoles: string[]; ack: string; ackText: string; signCols: string[]; signRoles: string[];
    };
    custody: { title: (t: string) => string; intro: string; register: string; log: string; logNote: string; sign: string; signCols: string[]; signRoles: string[] };
    destruction: {
      title: (t: string) => string; intro: string; items: string; itemsNote: string; method: string; methodRows: string[]; methodPh: string;
      declaration: string; declarationText: string; sign: string; signCols: string[]; signRoles: string[];
    };
  };
  plural: { analyses: N; hosts: N; findings: N; items: N; files: N; indicators: N };
};

const en: Phrases = {
  severity: { Important: "Important", Notable: "Notable", Interesting: "Interesting", Informational: "Informational" },
  evidenceKind: { disk_image: "disk image", memory_image: "memory image", pcap: "network capture", evtx: "event log", archive: "archive", document: "document", file: "file", log: "log", report: "report" },
  citationKind: { evidence: "evidence", finding: "finding", timeline: "timeline event", ioc: "indicator", analysis: "analysis", record: "case record" },
  custodyAction: {
    added: "Added", hashed: "Hashed", verified: "Hash verified", hash_mismatch: "Hash mismatch", renamed: "Renamed", moved: "Moved", notes_changed: "Notes changed",
    previewed: "Previewed", downloaded: "Downloaded", sent_to_analysis: "Sent to analysis", deleted: "Deleted", collected: "Files collected from the image",
    bitlocker_unlocked: "Encrypted volume unlocked", bitlocker_locked: "Keys forgotten", bitlocker_unlock_failed: "Unlock attempt failed", analysed: "Analysed",
    previewed_in_image: "File inside the image previewed", image_verified: "Image data verified", image_hash_mismatch: "Image data does NOT match its hash", image_hashed: "Image data hashed",
    cited_in_final_report: "Cited in a final report",
  },
  facts: { case: "Case", severityStatus: "Severity / status", opened: "Opened", closed: "Closed", hosts: "Hosts", preparedBy: "Prepared by", reportDate: "Report date", caseNotes: "Case notes", tags: "Tags: " },
  live: {
    titles: { findings: "Findings", findingSummary: "Findings by analysis and severity", timeline: "Timeline", iocs: "Indicators of compromise", evidence: "Evidence register", analyses: "Analyses", custody: "Chain of custody" },
    columns: {
      findings: ["Analysis", "Severity", "Finding", "Rule / category", "Hosts", "Count"],
      findingSummary: ["Analysis", "Important", "Notable", "Interesting", "Informational", "Total"],
      timeline: ["Time (UTC)", "Severity", "Event", "Category", "Host"],
      iocs: ["Type", "Value", "Seen in"],
      evidence: ["Item", "Type", "Size", "SHA-256", "Verification", "Custody events"],
      analyses: ["Analysis", "Name", "Host", "Status", "Findings", "Added"],
      custody: ["Item", "Time (UTC)", "Action", "By", "Details"],
    },
    analysesPerformed: "Analyses performed", keyEvents: "Key events", mostSerious: "Most serious findings", findingsOf: (s) => `${s} findings`,
    hashed: "hashed", matchesExpected: "matches expected hash", doesNotMatch: "DOES NOT match expected hash", imageVerified: "image data verified", imageMismatch: "image data MISMATCH",
    linkedFrom: (l) => `linked from ${l}`,
    extractedFrom: (n, i) => `${n} file${n === 1 ? "" : "s"} extracted from ${i}`, extractedFiles: "extracted files", eachHashed: "each file hashed", listedInStore: "listed in the Evidence Store",
    someMismatch: "some DO NOT match expected hash; ", imageGone: "an image no longer in the store",
  },
  out: {
    contents: "Contents", preparedBy: (w) => `Prepared by ${w}`, draftBanner: "DRAFT — not for distribution", draft: "DRAFT", confidential: "Confidential",
    evidenceCited: "Evidence cited", showing: (s, t) => `Showing ${s} of ${t}. `, dataAsOf: (w) => `Data as of ${w} UTC.`, none: "None.",
    revision: (f, n, e) => `${f ? "Final" : "Draft"}, revision ${n}${e ? " + unsaved edits" : ""}`,
    updateToc: "Right-click here and choose Update Field to build the contents.",
    imageNotExported: "[image: only PNG and JPEG images are exported]", imageNotInMarkdown: "*(image not included in Markdown)*",
    custodyEvents: (n, since) => `Chain of custody: ${n} recorded event(s) since ${since}`,
    expectedHash: (h, ok) => `Expected hash ${h}: ${ok ? "matches" : "DOES NOT match"}`, heldInStore: "held in the Evidence Store",
    linkedFromLoc: (l, p) => `linked from ${l}: ${p}`, notHashed: "(not yet hashed)",
  },
  tpl: {
    summary: (d) => `Case ${d.caseNo}, "${d.title}", covers ${d.analyses} ${en.plural.analyses(d.analyses)} across ${d.hosts} ${en.plural.hosts(d.hosts)}, opened ${d.opened}. ` +
      `It surfaced ${d.findings} ${en.plural.findings(d.findings)}${d.parts ? ` (${d.parts})` : ""}, ${d.high} of them rated Important or Notable. ` +
      `${d.evidence} evidence ${en.plural.items(d.evidence)} ${d.evidence === 1 ? "is" : "are"} held in the Evidence Store${d.extracted ? `, with ${d.extracted} ${en.plural.files(d.extracted)} extracted from images,` : ""} and ${d.iocs} ${en.plural.indicators(d.iocs)} ${d.iocs === 1 ? "was" : "were"} identified.`,
    fromSource: (n, s) => `${n} from ${s}`,
    incident: {
      title: (t) => `Incident report: ${t}`, s1: "1. Executive summary", s1ph: "Summarise the incident, its impact and the main recommendation in plain language.",
      s2: "2. Background and scope", s2ph: "What was reported, by whom, and what the investigation was asked to establish.", s3: "3. Timeline of events",
      s4: "4. Findings", s4ph: "Explain what the findings mean: how the attacker got in, what they did, what was affected.", s5: "5. Indicators of compromise",
      s6: "6. Recommendations", s6ph: "Containment, eradication, recovery and lessons learned.", s7: "7. Conclusion", s7ph: "The answer to the questions in the scope.",
      appendix: "Appendix A. Evidence register",
    },
    forensic: {
      title: (t) => `Forensic examination report: ${t}`, s1: "1. Instructions", s1ph: "Who instructed the examination, when, and the questions to be answered.",
      s2: "2. Evidence received", s2text: "The following items were received and held in Forensicator's Evidence Store. Each was hashed (SHA-256, SHA-1, MD5) on arrival and every action on it is recorded in its chain of custody.",
      s3: "3. Methodology", s3text: "Disk images were examined read-only; where an image stores an acquisition hash, its data was verified against it. Files of interest were extracted with their location in the image recorded. Analyses were performed with Forensicator.",
      s3ph: "Add the tools, versions and procedures relevant to this examination.", s4: "4. Examination and findings", s4ph: "Describe each relevant finding, citing the evidence it was found in.",
      s5: "5. Timeline", s6: "6. Conclusions", s6ph: "Answer each question in the instructions, stating the level of confidence.", s7: "7. Declaration",
      declaration: (w) => `I, ${w}, confirm that this report is accurate to the best of my knowledge and that the evidence was handled as recorded in its chain of custody.`,
    },
    executive: {
      title: (t) => `Executive summary: ${t}`, summary: "Summary", summaryPh: "Add the business impact and the decisions needed.", keyFigures: "Key figures",
      figures: ["Findings", "Important", "Notable", "Evidence items", "Indicators"], serious: "Most serious findings", recommendations: "Recommendations", recommendationsPh: "What should be done now.",
    },
    technical: { title: (t) => `Technical report: ${t}`, iocs: "Indicators of compromise", timeline: "Timeline", evidence: "Evidence register" },
    intake: {
      title: (t) => `Incident intake form: ${t}`, intro: "Record of how the incident was reported and what was known when the investigation started. Complete the blank fields with the reporter.",
      reported: "1. Report", reportedRows: ["Reported by (name, role, organization)", "Contact details", "Date and time reported", "How it was reported", "Received by"],
      incident: "2. Incident", incidentRows: ["What was observed", "When it was first noticed", "Incident type (e.g. ransomware, account compromise, data loss)", "Business impact so far", "Is it ongoing?"],
      affected: "3. Affected systems and people", affectedPh: "Systems, accounts, data and locations affected. Hosts already known to the case are listed in the case details.",
      indicators: "4. Initial indicators", indicatorsPh: "Indicators reported or found so far (file names, addresses, accounts).",
      actions: "5. Actions already taken", actionsPh: "Containment or changes made before the investigation (isolated hosts, reset passwords, restored backups), by whom and when.",
      contacts: "6. Contacts", contactCols: ["Role", "Name", "Phone", "E-mail"], contactRoles: ["Incident owner", "IT contact", "Legal / compliance", "Communications"],
      ack: "7. Authorization", ackText: "The signatories authorize the investigation described above, including the collection and examination of the systems and data it requires.",
      signCols: ["Role", "Name", "Signature", "Date"], signRoles: ["Requested by", "Accepted by (investigator)"],
    },
    custody: {
      title: (t) => `Chain of custody record: ${t}`, intro: "The evidence held for this case and every action recorded on it in Forensicator's Evidence Store: received, hashed, verified, accessed, moved, exported.",
      register: "1. Evidence", log: "2. Custody log", logNote: "Each entry was recorded by Forensicator at the time of the action, with the user and network address.",
      sign: "3. Transfers outside Forensicator", signCols: ["Date and time", "Item", "Released by", "Received by", "Purpose"], signRoles: ["", ""],
    },
    destruction: {
      title: (t) => `Evidence destruction certificate: ${t}`, intro: "Certifies that the evidence listed below was destroyed as described, when the case no longer required it.",
      items: "1. Evidence destroyed", itemsNote: "The items held for the case in Forensicator's Evidence Store, with their hashes. Remove any item that is kept.",
      method: "2. Destruction", methodRows: ["Authorized by (name, role)", "Reason (e.g. case closed, retention period ended)", "Method (e.g. secure erase, physical destruction, deletion from storage)", "Date and place", "Copies elsewhere (backups, exports) and how they were handled"],
      methodPh: "Note anything that is retained, and why.",
      declaration: "3. Declaration", declarationText: "We certify that the evidence listed above, and every copy known to us, was destroyed as described.",
      sign: "Signatures", signCols: ["Role", "Name", "Signature", "Date"], signRoles: ["Destroyed by", "Witness", "Authorized by"],
    },
  },
  plural: {
    analyses: (n) => (n === 1 ? "analysis" : "analyses"), hosts: (n) => (n === 1 ? "host" : "hosts"), findings: (n) => (n === 1 ? "finding" : "findings"),
    items: (n) => (n === 1 ? "item" : "items"), files: (n) => (n === 1 ? "file" : "files"), indicators: (n) => (n === 1 ? "indicator" : "indicators"),
  },
};

const fr: Phrases = {
  severity: { Important: "Important", Notable: "Notable", Interesting: "Intéressant", Informational: "Informatif" },
  evidenceKind: { disk_image: "image disque", memory_image: "image mémoire", pcap: "capture réseau", evtx: "journal d'événements", archive: "archive", document: "document", file: "fichier", log: "journal", report: "rapport" },
  citationKind: { evidence: "preuve", finding: "constat", timeline: "événement", ioc: "indicateur", analysis: "analyse", record: "donnée du dossier" },
  custodyAction: {
    added: "Ajouté", hashed: "Empreinte calculée", verified: "Empreinte vérifiée", hash_mismatch: "Empreinte non conforme", renamed: "Renommé", moved: "Déplacé", notes_changed: "Notes modifiées",
    previewed: "Consulté", downloaded: "Téléchargé", sent_to_analysis: "Envoyé en analyse", deleted: "Supprimé", collected: "Fichiers extraits de l'image",
    bitlocker_unlocked: "Volume chiffré déverrouillé", bitlocker_locked: "Clés oubliées", bitlocker_unlock_failed: "Échec de déverrouillage", analysed: "Analysé",
    previewed_in_image: "Fichier de l'image consulté", image_verified: "Données de l'image vérifiées", image_hash_mismatch: "Données de l'image NON conformes", image_hashed: "Empreinte des données de l'image calculée",
    cited_in_final_report: "Cité dans un rapport final",
  },
  facts: { case: "Dossier", severityStatus: "Gravité / statut", opened: "Ouvert le", closed: "Clos le", hosts: "Hôtes", preparedBy: "Rédigé par", reportDate: "Date du rapport", caseNotes: "Notes du dossier", tags: "Étiquettes : " },
  live: {
    titles: { findings: "Constats", findingSummary: "Constats par analyse et par gravité", timeline: "Chronologie", iocs: "Indicateurs de compromission", evidence: "Registre des preuves", analyses: "Analyses", custody: "Chaîne de traçabilité" },
    columns: {
      findings: ["Analyse", "Gravité", "Constat", "Règle / catégorie", "Hôtes", "Nombre"],
      findingSummary: ["Analyse", "Important", "Notable", "Intéressant", "Informatif", "Total"],
      timeline: ["Heure (UTC)", "Gravité", "Événement", "Catégorie", "Hôte"],
      iocs: ["Type", "Valeur", "Vu dans"],
      evidence: ["Élément", "Type", "Taille", "SHA-256", "Vérification", "Événements de traçabilité"],
      analyses: ["Analyse", "Nom", "Hôte", "Statut", "Constats", "Ajoutée le"],
      custody: ["Élément", "Heure (UTC)", "Action", "Par", "Détails"],
    },
    analysesPerformed: "Analyses réalisées", keyEvents: "Événements clés", mostSerious: "Constats les plus graves", findingsOf: (s) => `Constats ${s}`,
    hashed: "empreinte calculée", matchesExpected: "conforme à l'empreinte attendue", doesNotMatch: "NON conforme à l'empreinte attendue", imageVerified: "données de l'image vérifiées", imageMismatch: "données de l'image NON conformes",
    linkedFrom: (l) => `lié depuis ${l}`,
    extractedFrom: (n, i) => `${n} fichier${n === 1 ? "" : "s"} extrait${n === 1 ? "" : "s"} de ${i}`, extractedFiles: "fichiers extraits", eachHashed: "empreinte de chaque fichier calculée", listedInStore: "répertoriés dans le stockage des preuves",
    someMismatch: "certains NON conformes à l'empreinte attendue ; ", imageGone: "une image qui n'est plus dans le stockage",
  },
  out: {
    contents: "Sommaire", preparedBy: (w) => `Rédigé par ${w}`, draftBanner: "PROJET — ne pas diffuser", draft: "PROJET", confidential: "Confidentiel",
    evidenceCited: "Preuves citées", showing: (s, t) => `${s} sur ${t} affichés. `, dataAsOf: (w) => `Données au ${w} UTC.`, none: "Aucun.",
    revision: (f, n, e) => `${f ? "Version finale" : "Projet"}, révision ${n}${e ? " + modifications non enregistrées" : ""}`,
    updateToc: "Clic droit ici, puis Mettre à jour les champs, pour construire le sommaire.",
    imageNotExported: "[image : seules les images PNG et JPEG sont exportées]", imageNotInMarkdown: "*(image non incluse en Markdown)*",
    custodyEvents: (n, since) => `Chaîne de traçabilité : ${n} événement(s) enregistré(s) depuis le ${since}`,
    expectedHash: (h, ok) => `Empreinte attendue ${h} : ${ok ? "conforme" : "NON conforme"}`, heldInStore: "conservé dans le stockage des preuves",
    linkedFromLoc: (l, p) => `lié depuis ${l} : ${p}`, notHashed: "(empreinte pas encore calculée)",
  },
  tpl: {
    summary: (d) => `Le dossier ${d.caseNo}, « ${d.title} », ouvert le ${d.opened}, couvre ${d.analyses} ${fr.plural.analyses(d.analyses)} sur ${d.hosts} ${fr.plural.hosts(d.hosts)}. ` +
      `${d.findings} ${fr.plural.findings(d.findings)} ${d.findings === 1 ? "a été relevé" : "ont été relevés"}${d.parts ? ` (${d.parts})` : ""}, dont ${d.high} de gravité Important ou Notable. ` +
      `${d.evidence} ${fr.plural.items(d.evidence)} de preuve ${d.evidence === 1 ? "est conservé" : "sont conservés"} dans le stockage des preuves${d.extracted ? `, avec ${d.extracted} ${fr.plural.files(d.extracted)} extrait${d.extracted === 1 ? "" : "s"} d'images` : ""}, et ${d.iocs} ${fr.plural.indicators(d.iocs)} ${d.iocs === 1 ? "a été identifié" : "ont été identifiés"}.`,
    fromSource: (n, s) => `${n} par ${s}`,
    incident: {
      title: (t) => `Rapport d'incident : ${t}`, s1: "1. Synthèse", s1ph: "Résumez l'incident, son impact et la principale recommandation en termes simples.",
      s2: "2. Contexte et périmètre", s2ph: "Ce qui a été signalé, par qui, et ce que l'investigation devait établir.", s3: "3. Chronologie des événements",
      s4: "4. Constats", s4ph: "Expliquez ce que signifient les constats : comment l'attaquant est entré, ce qu'il a fait, ce qui a été touché.", s5: "5. Indicateurs de compromission",
      s6: "6. Recommandations", s6ph: "Confinement, éradication, remise en service et retour d'expérience.", s7: "7. Conclusion", s7ph: "La réponse aux questions du périmètre.",
      appendix: "Annexe A. Registre des preuves",
    },
    forensic: {
      title: (t) => `Rapport d'expertise technique : ${t}`, s1: "1. Mission", s1ph: "Qui a ordonné l'expertise, quand, et les questions posées.",
      s2: "2. Éléments reçus", s2text: "Les éléments suivants ont été reçus et conservés dans le stockage des preuves de Forensicator. L'empreinte de chacun (SHA-256, SHA-1, MD5) a été calculée à réception, et chaque action le concernant est consignée dans sa chaîne de traçabilité.",
      s3: "3. Méthodologie", s3text: "Les images disque ont été examinées en lecture seule ; lorsqu'une image contient une empreinte d'acquisition, ses données ont été vérifiées par rapport à celle-ci. Les fichiers utiles ont été extraits avec leur emplacement dans l'image. Les analyses ont été réalisées avec Forensicator.",
      s3ph: "Ajoutez les outils, versions et procédures propres à cette expertise.", s4: "4. Examen et constats", s4ph: "Décrivez chaque constat pertinent, en citant l'élément dans lequel il a été trouvé.",
      s5: "5. Chronologie", s6: "6. Conclusions", s6ph: "Répondez à chaque question de la mission, en indiquant le niveau de certitude.", s7: "7. Déclaration",
      declaration: (w) => `Je soussigné(e), ${w}, atteste que le présent rapport est exact à ma connaissance et que les éléments ont été traités comme consigné dans leur chaîne de traçabilité.`,
    },
    executive: {
      title: (t) => `Synthèse pour la direction : ${t}`, summary: "Synthèse", summaryPh: "Ajoutez l'impact pour l'activité et les décisions attendues.", keyFigures: "Chiffres clés",
      figures: ["Constats", "Important", "Notable", "Éléments de preuve", "Indicateurs"], serious: "Constats les plus graves", recommendations: "Recommandations", recommendationsPh: "Ce qu'il faut faire maintenant.",
    },
    technical: { title: (t) => `Rapport technique : ${t}`, iocs: "Indicateurs de compromission", timeline: "Chronologie", evidence: "Registre des preuves" },
    intake: {
      title: (t) => `Fiche de signalement d'incident : ${t}`, intro: "Comment l'incident a été signalé et ce qui était connu au début de l'investigation. Complétez les champs vides avec la personne qui le signale.",
      reported: "1. Signalement", reportedRows: ["Signalé par (nom, fonction, organisation)", "Coordonnées", "Date et heure du signalement", "Moyen de signalement", "Reçu par"],
      incident: "2. Incident", incidentRows: ["Ce qui a été observé", "Date de la première observation", "Type d'incident (ex. rançongiciel, compromission de compte, perte de données)", "Impact pour l'activité à ce jour", "L'incident est-il en cours ?"],
      affected: "3. Systèmes et personnes concernés", affectedPh: "Systèmes, comptes, données et sites concernés. Les hôtes déjà connus du dossier figurent dans les informations du dossier.",
      indicators: "4. Premiers indicateurs", indicatorsPh: "Indicateurs signalés ou relevés à ce stade (noms de fichiers, adresses, comptes).",
      actions: "5. Mesures déjà prises", actionsPh: "Confinement ou changements réalisés avant l'investigation (hôtes isolés, mots de passe réinitialisés, sauvegardes restaurées), par qui et quand.",
      contacts: "6. Contacts", contactCols: ["Fonction", "Nom", "Téléphone", "E-mail"], contactRoles: ["Responsable de l'incident", "Contact informatique", "Juridique / conformité", "Communication"],
      ack: "7. Autorisation", ackText: "Les signataires autorisent l'investigation décrite ci-dessus, y compris la collecte et l'examen des systèmes et des données qu'elle nécessite.",
      signCols: ["Fonction", "Nom", "Signature", "Date"], signRoles: ["Demandée par", "Acceptée par (enquêteur)"],
    },
    custody: {
      title: (t) => `Registre de chaîne de traçabilité : ${t}`, intro: "Les éléments de preuve conservés pour ce dossier et chaque action consignée dans le stockage des preuves de Forensicator : réception, empreinte, vérification, consultation, déplacement, export.",
      register: "1. Éléments de preuve", log: "2. Journal de traçabilité", logNote: "Chaque entrée a été consignée par Forensicator au moment de l'action, avec l'utilisateur et l'adresse réseau.",
      sign: "3. Remises hors de Forensicator", signCols: ["Date et heure", "Élément", "Remis par", "Reçu par", "Objet"], signRoles: ["", ""],
    },
    destruction: {
      title: (t) => `Certificat de destruction des preuves : ${t}`, intro: "Atteste que les éléments de preuve ci-dessous ont été détruits comme décrit, une fois le dossier sans besoin de les conserver.",
      items: "1. Éléments détruits", itemsNote: "Les éléments conservés pour le dossier dans le stockage des preuves de Forensicator, avec leurs empreintes. Retirez ceux qui sont conservés.",
      method: "2. Destruction", methodRows: ["Autorisée par (nom, fonction)", "Motif (ex. dossier clos, fin de la durée de conservation)", "Méthode (ex. effacement sécurisé, destruction physique, suppression du stockage)", "Date et lieu", "Copies ailleurs (sauvegardes, exports) et leur traitement"],
      methodPh: "Indiquez ce qui est conservé, et pourquoi.",
      declaration: "3. Déclaration", declarationText: "Nous certifions que les éléments de preuve listés ci-dessus, et toutes les copies dont nous avons connaissance, ont été détruits comme décrit.",
      sign: "Signatures", signCols: ["Fonction", "Nom", "Signature", "Date"], signRoles: ["Détruits par", "Témoin", "Autorisée par"],
    },
  },
  plural: {
    analyses: (n) => (n === 1 ? "analyse" : "analyses"), hosts: (n) => (n === 1 ? "hôte" : "hôtes"), findings: (n) => (n === 1 ? "constat" : "constats"),
    items: (n) => (n === 1 ? "élément" : "éléments"), files: (n) => (n === 1 ? "fichier" : "fichiers"), indicators: (n) => (n === 1 ? "indicateur" : "indicateurs"),
  },
};

const PHRASES: Record<Lang, Phrases> = { en, fr };
export const phrases = (lang: unknown): Phrases => PHRASES[langOf(lang)];
