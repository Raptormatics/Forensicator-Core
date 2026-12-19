-- Other cases an AI Analyst conversation reads (questions across cases are Enterprise).
ALTER TABLE "ai_conversations" ADD COLUMN "compared_case_ids" UUID[] NOT NULL DEFAULT ARRAY[]::UUID[];
