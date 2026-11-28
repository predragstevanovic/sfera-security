-- Remediation workflow, threat intelligence, teams, campaigns, saved views, webhooks, scheduled scans.

CREATE TABLE teams (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        VARCHAR(120) NOT NULL,
    description VARCHAR(500),
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_team_name UNIQUE (tenant_id, name)
);

CREATE TABLE campaigns (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        VARCHAR(160) NOT NULL,
    description VARCHAR(1000),
    owner       VARCHAR(160),
    target_date TIMESTAMP WITH TIME ZONE,
    status      VARCHAR(20) NOT NULL,
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX ix_campaigns_tenant ON campaigns(tenant_id);

ALTER TABLE systems ADD COLUMN team_id UUID REFERENCES teams(id) ON DELETE SET NULL;
ALTER TABLE components ADD COLUMN scan_cadence VARCHAR(10) NOT NULL DEFAULT 'NONE';

ALTER TABLE findings ADD COLUMN workflow VARCHAR(30) NOT NULL DEFAULT 'TRIAGE';
ALTER TABLE findings ADD COLUMN assignee_id UUID REFERENCES app_users(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN team_id UUID REFERENCES teams(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN campaign_id UUID REFERENCES campaigns(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN kev BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE findings ADD COLUMN epss DOUBLE PRECISION;
ALTER TABLE findings ADD COLUMN priority_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN priority VARCHAR(4) NOT NULL DEFAULT 'P4';
ALTER TABLE findings ADD COLUMN status_reason VARCHAR(1000);
ALTER TABLE findings ADD COLUMN exception_expires_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE findings ADD COLUMN exception_approved_by VARCHAR(190);
ALTER TABLE findings ADD COLUMN due_date_reason VARCHAR(500);
ALTER TABLE findings ADD COLUMN breach_notified BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX ix_findings_tenant_priority ON findings(tenant_id, priority_score DESC);
CREATE INDEX ix_findings_assignee ON findings(assignee_id);
CREATE INDEX ix_findings_campaign ON findings(campaign_id);

CREATE TABLE finding_activity (
    id           UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    finding_id   UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    author_email VARCHAR(190),
    kind         VARCHAR(20) NOT NULL,
    body         TEXT NOT NULL,
    created_at   TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX ix_activity_finding ON finding_activity(finding_id, created_at);

CREATE TABLE saved_views (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    name       VARCHAR(120) NOT NULL,
    query      VARCHAR(2000) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX ix_views_owner ON saved_views(tenant_id, user_id);

CREATE TABLE webhooks (
    id               UUID PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name             VARCHAR(120) NOT NULL,
    url              VARCHAR(500) NOT NULL,
    secret           VARCHAR(80) NOT NULL,
    events           VARCHAR(300) NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMP WITH TIME ZONE NOT NULL,
    last_status      VARCHAR(120),
    last_delivery_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX ix_webhooks_tenant ON webhooks(tenant_id);

-- Global (not tenant-owned) cache of public threat intelligence per CVE.
CREATE TABLE threat_intel (
    cve        VARCHAR(40) PRIMARY KEY,
    kev        BOOLEAN NOT NULL DEFAULT FALSE,
    kev_added  VARCHAR(20),
    epss       DOUBLE PRECISION,
    percentile DOUBLE PRECISION,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL
);
