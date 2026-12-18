import { Suspense } from "react";
import { AiAnalyst } from "@/components/ai-analyst/ai-analyst";

export const metadata = { title: "AI Analyst" };

export default function AiAnalystPage() {
  return (
    <Suspense fallback={null}>
      <AiAnalyst />
    </Suspense>
  );
}
