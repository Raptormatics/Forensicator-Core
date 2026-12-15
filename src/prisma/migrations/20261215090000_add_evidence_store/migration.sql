-- CreateTable
CREATE TABLE "evidence_storage_sources" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "path" TEXT NOT NULL,
    "accepts_new" BOOLEAN NOT NULL DEFAULT true,
    "organization_ids" UUID[] DEFAULT ARRAY[]::UUID[],
    "reserve_bytes" BIGINT,
    "is_default" BOOLEAN NOT NULL DEFAULT false,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "evidence_storage_sources_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "evidence_quotas" (
    "scope" TEXT NOT NULL,
    "quota_bytes" BIGINT,
    "updated_at" TIMESTAMP(3) NOT NULL,
    "updated_by_id" UUID,

    CONSTRAINT "evidence_quotas_pkey" PRIMARY KEY ("scope")
);

-- CreateTable
CREATE TABLE "evidence_blobs" (
    "id" UUID NOT NULL,
    "source_id" UUID NOT NULL,
    "scope" TEXT NOT NULL,
    "sha256" TEXT NOT NULL,
    "size_bytes" BIGINT NOT NULL,
    "rel_path" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "evidence_blobs_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "evidence_folders" (
    "id" UUID NOT NULL,
    "case_id" UUID NOT NULL,
    "parent_id" UUID,
    "name" TEXT NOT NULL,
    "created_by_id" UUID NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "evidence_folders_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "evidence_items" (
    "id" UUID NOT NULL,
    "case_id" UUID NOT NULL,
    "organization_id" UUID,
    "folder_id" UUID,
    "name" TEXT NOT NULL,
    "kind" TEXT NOT NULL DEFAULT 'file',
    "storage" TEXT NOT NULL DEFAULT 'stored',
    "blob_id" UUID,
    "size_bytes" BIGINT NOT NULL,
    "sha256" TEXT NOT NULL,
    "sha1" TEXT NOT NULL,
    "md5" TEXT NOT NULL,
    "expected_hash" TEXT,
    "hash_status" TEXT NOT NULL DEFAULT 'hashed',
    "original_path" TEXT,
    "notes" TEXT,
    "added_by_id" UUID NOT NULL,
    "upload_token_id" UUID,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "evidence_items_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "evidence_uploads" (
    "id" UUID NOT NULL,
    "case_id" UUID NOT NULL,
    "organization_id" UUID,
    "folder_id" UUID,
    "filename" TEXT NOT NULL,
    "relative_path" TEXT,
    "total_bytes" BIGINT NOT NULL,
    "received_bytes" BIGINT NOT NULL DEFAULT 0,
    "source_id" UUID NOT NULL,
    "staging_rel_path" TEXT NOT NULL,
    "expected_hash" TEXT,
    "status" TEXT NOT NULL DEFAULT 'uploading',
    "item_id" UUID,
    "uploaded_by_id" UUID NOT NULL,
    "upload_token_id" UUID,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "evidence_uploads_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "evidence_custody_events" (
    "id" UUID NOT NULL,
    "item_id" UUID NOT NULL,
    "case_id" UUID NOT NULL,
    "action" TEXT NOT NULL,
    "actor_id" UUID,
    "actor_email" TEXT,
    "actor_ip" TEXT,
    "details" JSONB,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "evidence_custody_events_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "evidence_storage_sources_path_key" ON "evidence_storage_sources"("path");

-- CreateIndex
CREATE INDEX "evidence_blobs_scope_idx" ON "evidence_blobs"("scope");

-- CreateIndex
CREATE UNIQUE INDEX "evidence_blobs_source_id_scope_sha256_key" ON "evidence_blobs"("source_id", "scope", "sha256");

-- CreateIndex
CREATE INDEX "evidence_folders_case_id_parent_id_idx" ON "evidence_folders"("case_id", "parent_id");

-- CreateIndex
CREATE INDEX "evidence_items_case_id_folder_id_idx" ON "evidence_items"("case_id", "folder_id");

-- CreateIndex
CREATE INDEX "evidence_items_blob_id_idx" ON "evidence_items"("blob_id");

-- CreateIndex
CREATE INDEX "evidence_items_sha256_idx" ON "evidence_items"("sha256");

-- CreateIndex
CREATE INDEX "evidence_uploads_case_id_idx" ON "evidence_uploads"("case_id");

-- CreateIndex
CREATE INDEX "evidence_uploads_status_expires_at_idx" ON "evidence_uploads"("status", "expires_at");

-- CreateIndex
CREATE INDEX "evidence_custody_events_item_id_at_idx" ON "evidence_custody_events"("item_id", "at");

-- CreateIndex
CREATE INDEX "evidence_custody_events_case_id_at_idx" ON "evidence_custody_events"("case_id", "at");

-- AddForeignKey
ALTER TABLE "evidence_blobs" ADD CONSTRAINT "evidence_blobs_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "evidence_storage_sources"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "evidence_folders" ADD CONSTRAINT "evidence_folders_parent_id_fkey" FOREIGN KEY ("parent_id") REFERENCES "evidence_folders"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "evidence_items" ADD CONSTRAINT "evidence_items_folder_id_fkey" FOREIGN KEY ("folder_id") REFERENCES "evidence_folders"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "evidence_items" ADD CONSTRAINT "evidence_items_blob_id_fkey" FOREIGN KEY ("blob_id") REFERENCES "evidence_blobs"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "evidence_uploads" ADD CONSTRAINT "evidence_uploads_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "evidence_storage_sources"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

