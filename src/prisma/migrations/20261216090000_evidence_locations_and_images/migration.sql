-- AlterTable
ALTER TABLE "evidence_items" ADD COLUMN     "derived_from" JSONB,
ADD COLUMN     "derived_from_id" UUID,
ADD COLUMN     "image_info" JSONB,
ADD COLUMN     "image_verify" JSONB,
ADD COLUMN     "location_id" UUID,
ADD COLUMN     "location_path" TEXT,
ALTER COLUMN "sha256" DROP NOT NULL,
ALTER COLUMN "sha1" DROP NOT NULL,
ALTER COLUMN "md5" DROP NOT NULL;

-- CreateTable
CREATE TABLE "evidence_locations" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "root_path" TEXT NOT NULL,
    "organization_ids" UUID[] DEFAULT ARRAY[]::UUID[],
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "note" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "evidence_locations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "evidence_jobs" (
    "id" UUID NOT NULL,
    "case_id" UUID NOT NULL,
    "organization_id" UUID,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'queued',
    "item_id" UUID,
    "params" JSONB NOT NULL,
    "label" TEXT NOT NULL,
    "total_bytes" BIGINT NOT NULL DEFAULT 0,
    "done_bytes" BIGINT NOT NULL DEFAULT 0,
    "result_item_ids" UUID[] DEFAULT ARRAY[]::UUID[],
    "error" TEXT,
    "created_by_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "evidence_jobs_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "evidence_locations_root_path_key" ON "evidence_locations"("root_path");

-- CreateIndex
CREATE INDEX "evidence_jobs_case_id_created_at_idx" ON "evidence_jobs"("case_id", "created_at");

-- CreateIndex
CREATE INDEX "evidence_jobs_status_idx" ON "evidence_jobs"("status");

-- CreateIndex
CREATE INDEX "evidence_items_location_id_idx" ON "evidence_items"("location_id");

-- CreateIndex
CREATE INDEX "evidence_items_derived_from_id_idx" ON "evidence_items"("derived_from_id");

-- AddForeignKey
ALTER TABLE "evidence_items" ADD CONSTRAINT "evidence_items_location_id_fkey" FOREIGN KEY ("location_id") REFERENCES "evidence_locations"("id") ON DELETE SET NULL ON UPDATE CASCADE;

