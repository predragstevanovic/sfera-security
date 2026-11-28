-- Sfera Security core schema. Every tenant-owned table carries tenant_id and is always
-- queried together with it; the tenant comes from the verified JWT, never from the client.

CREATE TABLE tenants (
    id              UUID PRIMARY KEY,
    name            VARCHAR(120) NOT NULL,
    slug            VARCHAR(80)  NOT NULL UNIQUE,
    industry        VARCHAR(80),
    sla_critical_days INTEGER NOT NULL DEFAULT 30,
    sla_high_days     INTEGER NOT NULL DEFAULT 60,
    sla_medium_days   INTEGER NOT NULL DEFAULT 90,
    sla_low_days      INTEGER NOT NULL DEFAULT 120,
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE TABLE app_users (
    id              UUID PRIMARY KEY,
    email           VARCHAR(190) NOT NULL UNIQUE,
    full_name       VARCHAR(120) NOT NULL,
    password_hash   VARCHAR(100) NOT NULL,
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL,
    last_login_at   TIMESTAMP WITH TIME ZONE
);

CREATE TABLE memberships (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role            VARCHAR(20) NOT NULL,
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_membership UNIQUE (user_id, tenant_id)
);

CREATE TABLE systems (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name            VARCHAR(120) NOT NULL,
    description     VARCHAR(500),
    owner           VARCHAR(120),
    business_criticality VARCHAR(20) NOT NULL DEFAULT 'MEDIUM',
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX ix_systems_tenant ON systems(tenant_id);

CREATE TABLE components (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    system_id       UUID NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    name            VARCHAR(120) NOT NULL,
    component_type  VARCHAR(20)  NOT NULL DEFAULT 'APPLICATION',
    language_stack  VARCHAR(20)  NOT NULL,
    detected_stack  VARCHAR(200),
    source_type     VARCHAR(20)  NOT NULL,
    repository_url  VARCHAR(400),
    branch          VARCHAR(120),
    archive_name    VARCHAR(255),
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL,
    last_scan_at    TIMESTAMP WITH TIME ZONE
);
CREATE INDEX ix_components_tenant_system ON components(tenant_id, system_id);

CREATE TABLE scans (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    component_id    UUID NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    status          VARCHAR(20) NOT NULL,
    triggered_by    VARCHAR(190),
    queued_at       TIMESTAMP WITH TIME ZONE NOT NULL,
    started_at      TIMESTAMP WITH TIME ZONE,
    finished_at     TIMESTAMP WITH TIME ZONE,
    new_findings    INTEGER NOT NULL DEFAULT 0,
    updated_findings INTEGER NOT NULL DEFAULT 0,
    resolved_findings INTEGER NOT NULL DEFAULT 0,
    scanner_summary VARCHAR(500),
    error_message   VARCHAR(2000)
);
CREATE INDEX ix_scans_tenant_queued ON scans(tenant_id, queued_at DESC);
CREATE INDEX ix_scans_component ON scans(component_id, queued_at DESC);

CREATE TABLE findings (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    component_id    UUID NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    fingerprint     VARCHAR(64) NOT NULL,
    scanner         VARCHAR(20) NOT NULL,
    category        VARCHAR(20) NOT NULL,
    rule_id         VARCHAR(255) NOT NULL,
    title           VARCHAR(500) NOT NULL,
    description     TEXT,
    severity        VARCHAR(20) NOT NULL,
    severity_rank   INTEGER NOT NULL,
    file_path       VARCHAR(1000),
    line_number     INTEGER,
    package_name    VARCHAR(255),
    installed_version VARCHAR(120),
    fixed_version   VARCHAR(255),
    reference_url   VARCHAR(1000),
    status          VARCHAR(20) NOT NULL,
    first_seen_at   TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen_at    TIMESTAMP WITH TIME ZONE NOT NULL,
    due_date        TIMESTAMP WITH TIME ZONE NOT NULL,
    resolved_at     TIMESTAMP WITH TIME ZONE,
    last_scan_id    UUID,
    CONSTRAINT uq_finding_fingerprint UNIQUE (component_id, fingerprint)
);
CREATE INDEX ix_findings_tenant_status ON findings(tenant_id, status, severity);
CREATE INDEX ix_findings_tenant_due ON findings(tenant_id, due_date);
CREATE INDEX ix_findings_component_status ON findings(component_id, status);

CREATE TABLE audit_events (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_email     VARCHAR(190),
    action          VARCHAR(60) NOT NULL,
    target_type     VARCHAR(40),
    target_id       UUID,
    details         VARCHAR(1000),
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX ix_audit_tenant_created ON audit_events(tenant_id, created_at DESC);
