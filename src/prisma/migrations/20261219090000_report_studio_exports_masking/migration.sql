-- CreateTable
CREATE TABLE "report_mask_rules" (
    "id" UUID NOT NULL,
    "organization_id" UUID,
    "case_id" UUID,
    "find" TEXT NOT NULL,
    "replace" TEXT NOT NULL,
    "kind" TEXT NOT NULL DEFAULT 'literal',
    "case_sensitive" BOOLEAN NOT NULL DEFAULT false,
    "created_by_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "report_mask_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "case_report_exports" (
    "id" UUID NOT NULL,
    "report_id" UUID NOT NULL,
    "revision" INTEGER NOT NULL,
    "from_working" BOOLEAN NOT NULL DEFAULT false,
    "format" TEXT NOT NULL,
    "masked" JSONB,
    "letterhead_id" UUID,
    "sha256" TEXT NOT NULL,
    "size_bytes" INTEGER NOT NULL,
    "created_by_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "case_report_exports_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "report_mask_rules_case_id_idx" ON "report_mask_rules"("case_id");

-- CreateIndex
CREATE INDEX "report_mask_rules_organization_id_idx" ON "report_mask_rules"("organization_id");

-- CreateIndex
CREATE INDEX "case_report_exports_report_id_idx" ON "case_report_exports"("report_id");

-- AddForeignKey
ALTER TABLE "case_report_exports" ADD CONSTRAINT "case_report_exports_report_id_fkey" FOREIGN KEY ("report_id") REFERENCES "case_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;

