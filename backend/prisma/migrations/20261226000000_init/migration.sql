-- CreateEnum
CREATE TYPE "ThreatCategory" AS ENUM ('phishing', 'scam', 'malware', 'redirect', 'popup_abuse', 'other');

-- CreateEnum
CREATE TYPE "EventType" AS ENUM ('url_threat', 'redirect_chain', 'popup_abuse', 'download_intercept', 'file_scan', 'ad_block');

-- CreateEnum
CREATE TYPE "RiskLevel" AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL');

-- CreateEnum
CREATE TYPE "Verdict" AS ENUM ('SAFE', 'SUSPICIOUS', 'MALICIOUS');

-- CreateTable
CREATE TABLE "threat_reports" (
    "id" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "domain" TEXT NOT NULL,
    "category" "ThreatCategory" NOT NULL,
    "description" VARCHAR(500),
    "signals" JSONB,
    "ip_hash" TEXT NOT NULL,
    "user_agent" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "deleted_at" TIMESTAMP(3),

    CONSTRAINT "threat_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "detection_events" (
    "id" TEXT NOT NULL,
    "event_type" "EventType" NOT NULL,
    "domain" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "risk_score" INTEGER NOT NULL,
    "risk_level" "RiskLevel" NOT NULL,
    "signals" JSONB,
    "ai_explanation" TEXT,
    "verdict" "Verdict",
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "detection_events_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "domain_scores" (
    "domain" TEXT NOT NULL,
    "risk_score" INTEGER NOT NULL,
    "report_count" INTEGER NOT NULL DEFAULT 0,
    "categories" TEXT[],
    "last_updated" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "domain_scores_pkey" PRIMARY KEY ("domain")
);

-- CreateTable
CREATE TABLE "file_scans" (
    "id" TEXT NOT NULL,
    "filename" TEXT NOT NULL,
    "extension" TEXT NOT NULL,
    "mime_type" TEXT NOT NULL,
    "size_bytes" BIGINT NOT NULL,
    "source_url" TEXT NOT NULL,
    "verdict" "Verdict" NOT NULL,
    "confidence" DOUBLE PRECISION NOT NULL,
    "ai_explanation" TEXT NOT NULL,
    "indicators" TEXT[],
    "action" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "file_scans_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "threat_reports_domain_idx" ON "threat_reports"("domain");
CREATE INDEX "threat_reports_created_at_idx" ON "threat_reports"("created_at");
CREATE INDEX "threat_reports_category_idx" ON "threat_reports"("category");
CREATE INDEX "threat_reports_ip_hash_domain_idx" ON "threat_reports"("ip_hash", "domain");
CREATE INDEX "detection_events_domain_idx" ON "detection_events"("domain");
CREATE INDEX "detection_events_event_type_idx" ON "detection_events"("event_type");
CREATE INDEX "detection_events_created_at_idx" ON "detection_events"("created_at");
CREATE INDEX "file_scans_verdict_idx" ON "file_scans"("verdict");
CREATE INDEX "file_scans_created_at_idx" ON "file_scans"("created_at");
