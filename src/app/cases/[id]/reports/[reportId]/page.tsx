"use client";
/** A case report in the Report Studio editor. */
import { useParams } from "next/navigation";
import { ReportEditor } from "@/components/report-studio/report-editor";

export default function CaseReportPage() {
  const { id, reportId } = useParams<{ id: string; reportId: string }>();
  return <ReportEditor caseId={id} reportId={reportId} />;
}
