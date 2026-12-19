-- AI Analyst: what is new since a scheduled question was last answered (Enterprise).
ALTER TABLE "ai_messages" ADD COLUMN "changes" JSONB;
