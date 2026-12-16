-- AlterTable
ALTER TABLE "case_report_exports" ADD COLUMN     "evidence_item_id" UUID,
ADD COLUMN     "final_id" UUID;

-- CreateTable
CREATE TABLE "case_report_finals" (
    "id" UUID NOT NULL,
    "report_id" UUID NOT NULL,
    "version" INTEGER NOT NULL,
    "revision" INTEGER NOT NULL,
    "finalized_by_id" UUID NOT NULL,
    "finalized_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "approved_by_id" UUID,
    "folder_id" UUID,
    "note" TEXT,

    CONSTRAINT "case_report_finals_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "case_report_comments" (
    "id" UUID NOT NULL,
    "report_id" UUID NOT NULL,
    "parent_id" UUID,
    "quote" TEXT,
    "prefix" TEXT,
    "suffix" TEXT,
    "body" TEXT NOT NULL,
    "revision" INTEGER NOT NULL,
    "author_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "edited_at" TIMESTAMP(3),
    "resolved_at" TIMESTAMP(3),
    "resolved_by_id" UUID,

    CONSTRAINT "case_report_comments_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "case_report_finals_report_id_version_key" ON "case_report_finals"("report_id", "version");

-- CreateIndex
CREATE INDEX "case_report_comments_report_id_idx" ON "case_report_comments"("report_id");

-- AddForeignKey
ALTER TABLE "case_report_finals" ADD CONSTRAINT "case_report_finals_report_id_fkey" FOREIGN KEY ("report_id") REFERENCES "case_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "case_report_comments" ADD CONSTRAINT "case_report_comments_report_id_fkey" FOREIGN KEY ("report_id") REFERENCES "case_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;

