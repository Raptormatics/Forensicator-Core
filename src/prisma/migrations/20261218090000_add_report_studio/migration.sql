-- CreateTable
CREATE TABLE "case_reports" (
    "id" UUID NOT NULL,
    "case_id" UUID NOT NULL,
    "organization_id" UUID,
    "title" TEXT NOT NULL,
    "template" TEXT NOT NULL,
    "language" TEXT NOT NULL DEFAULT 'en',
    "status" TEXT NOT NULL DEFAULT 'draft',
    "latest_revision" INTEGER NOT NULL DEFAULT 0,
    "final_revision" INTEGER,
    "working_content" JSONB,
    "working_base" INTEGER,
    "working_by_id" UUID,
    "working_at" TIMESTAMP(3),
    "scope" JSONB,
    "created_by_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "case_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "case_report_revisions" (
    "id" UUID NOT NULL,
    "report_id" UUID NOT NULL,
    "number" INTEGER NOT NULL,
    "content" JSONB NOT NULL,
    "comment" TEXT,
    "ai_assisted" BOOLEAN NOT NULL DEFAULT false,
    "created_by_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "case_report_revisions_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "case_reports_case_id_idx" ON "case_reports"("case_id");

-- CreateIndex
CREATE UNIQUE INDEX "case_report_revisions_report_id_number_key" ON "case_report_revisions"("report_id", "number");

-- AddForeignKey
ALTER TABLE "case_report_revisions" ADD CONSTRAINT "case_report_revisions_report_id_fkey" FOREIGN KEY ("report_id") REFERENCES "case_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;

