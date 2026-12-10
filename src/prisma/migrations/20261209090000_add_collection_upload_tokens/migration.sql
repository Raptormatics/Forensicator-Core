-- AlterTable
ALTER TABLE "windows_artifact_staged_files" ADD COLUMN     "upload_token_id" UUID;

-- CreateTable
CREATE TABLE "collection_upload_tokens" (
    "id" UUID NOT NULL,
    "label" TEXT NOT NULL,
    "token_hash" TEXT NOT NULL,
    "token_prefix" TEXT NOT NULL,
    "case_id" UUID NOT NULL,
    "organization_id" UUID,
    "created_by_id" UUID NOT NULL,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "single_host" BOOLEAN NOT NULL DEFAULT true,
    "bound_hostname" TEXT,
    "revoked_at" TIMESTAMP(3),
    "revoked_by_id" UUID,
    "last_used_at" TIMESTAMP(3),
    "last_used_ip" TEXT,
    "use_count" INTEGER NOT NULL DEFAULT 0,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "collection_upload_tokens_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "collection_upload_tokens_token_hash_key" ON "collection_upload_tokens"("token_hash");

-- CreateIndex
CREATE INDEX "collection_upload_tokens_case_id_idx" ON "collection_upload_tokens"("case_id");
