"""Modular scanner integrations, scan profiles & schedules, compliance auditing, and reports.

- `app.scanner_integration`: per-tenant configuration and encrypted credentials for OpenVAS,
  Wazuh, OpenSCAP, Nuclei, and DefectDojo, plus live health/version tracking.
- `app.scan_profile`: reusable scan profiles across built-in and external engines.
- `app.scan_schedule`: recurring scan schedules bound to an authorized scope group.
- `app.compliance_assessment` and `app.compliance_control`: OpenSCAP and Wazuh SCA configuration
  and compliance benchmark assessments (CIS, NIST 800-53, NIST CSF, PCI DSS, ISO 27001).
- `app.report`: generated security assessment reports (full, executive, technical, asset,
  compliance, remediation, historical comparison) with JSON/CSV/HTML/PDF export support.
- Extends `app.finding` with `source_engine`, `cwes`, `references`, `affected_component`,
  `cvss_version`, and `raw_evidence` (all backward-compatible defaults).
- Extends `app.scan` with `engine`, `integration_id`, `profile_id`, `schedule_id`,
  and `engine_scan_id`.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-15
"""

from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

NEW_TABLES = (
    "app.scanner_integration",
    "app.scan_profile",
    "app.scan_schedule",
    "app.compliance_assessment",
    "app.compliance_control",
    "app.report",
)


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE app.scanner_integration (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id uuid NOT NULL REFERENCES app.tenant (id),
          engine text NOT NULL
            CHECK (engine IN ('openvas', 'wazuh', 'openscap', 'nuclei', 'defectdojo')),
          name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
          endpoint_url text NOT NULL DEFAULT '' CHECK (length(endpoint_url) <= 500),
          config jsonb NOT NULL DEFAULT '{}',
          credentials_ciphertext bytea,
          credentials_configured boolean NOT NULL DEFAULT false,
          enabled boolean NOT NULL DEFAULT true,
          verify_tls boolean NOT NULL DEFAULT true,
          timeout_seconds integer NOT NULL DEFAULT 300 CHECK (timeout_seconds BETWEEN 10 AND 86400),
          max_concurrent_scans integer NOT NULL DEFAULT 2
            CHECK (max_concurrent_scans BETWEEN 1 AND 32),
          rate_limit_rpm integer NOT NULL DEFAULT 60 CHECK (rate_limit_rpm BETWEEN 1 AND 6000),
          health_status text NOT NULL DEFAULT 'unconfigured'
            CHECK (health_status IN ('healthy', 'degraded', 'unreachable', 'unconfigured')),
          detected_version text CHECK (length(detected_version) <= 120),
          last_health_check_at timestamptz,
          last_health_error text CHECK (length(last_health_error) <= 1000),
          last_sync_at timestamptz,
          created_by uuid REFERENCES auth.account (id),
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE (tenant_id, id),
          UNIQUE (tenant_id, name)
        )
        """
    )
    op.execute(
        "CREATE INDEX scanner_integration_engine_idx ON app.scanner_integration (tenant_id, engine)"
    )

    op.execute(
        """
        CREATE TABLE app.scan_profile (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id uuid NOT NULL REFERENCES app.tenant (id),
          name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
          description text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
          engine text NOT NULL
            CHECK (engine IN ('builtin', 'openvas', 'wazuh', 'openscap', 'nuclei')),
          intensity text NOT NULL DEFAULT 'safe'
            CHECK (intensity IN ('safe', 'standard', 'deep')),
          options jsonb NOT NULL DEFAULT '{}',
          timeout_seconds integer NOT NULL DEFAULT 1800
            CHECK (timeout_seconds BETWEEN 30 AND 86400),
          is_default boolean NOT NULL DEFAULT false,
          created_by uuid REFERENCES auth.account (id),
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE (tenant_id, id),
          UNIQUE (tenant_id, name)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE app.scan_schedule (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id uuid NOT NULL REFERENCES app.tenant (id),
          name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
          scope_group_id uuid NOT NULL,
          asset_ids uuid[] NOT NULL,
          engine text NOT NULL DEFAULT 'builtin'
            CHECK (engine IN ('builtin', 'openvas', 'wazuh', 'openscap', 'nuclei')),
          integration_id uuid,
          profile_id uuid,
          cron_expression text NOT NULL CHECK (length(cron_expression) BETWEEN 9 AND 100),
          timezone text NOT NULL DEFAULT 'UTC' CHECK (length(timezone) <= 64),
          enabled boolean NOT NULL DEFAULT true,
          next_run_at timestamptz,
          last_run_at timestamptz,
          last_scan_id uuid,
          last_error text CHECK (length(last_error) <= 1000),
          created_by uuid REFERENCES auth.account (id),
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE (tenant_id, id),
          UNIQUE (tenant_id, name),
          FOREIGN KEY (tenant_id, scope_group_id) REFERENCES app.scope_group (tenant_id, id),
          FOREIGN KEY (tenant_id, integration_id)
            REFERENCES app.scanner_integration (tenant_id, id) ON DELETE SET NULL (integration_id),
          FOREIGN KEY (tenant_id, profile_id)
            REFERENCES app.scan_profile (tenant_id, id) ON DELETE SET NULL (profile_id),
          FOREIGN KEY (tenant_id, last_scan_id)
            REFERENCES app.scan (tenant_id, id) ON DELETE SET NULL (last_scan_id)
        )
        """
    )
    op.execute(
        "CREATE INDEX scan_schedule_due_idx ON app.scan_schedule (tenant_id, enabled, next_run_at)"
    )

    # Extend app.scan with engine/integration/profile/schedule references.
    op.execute(
        """
        ALTER TABLE app.scan
          ADD COLUMN engine text NOT NULL DEFAULT 'builtin'
            CHECK (engine IN ('builtin', 'openvas', 'wazuh', 'openscap', 'nuclei', 'defectdojo')),
          ADD COLUMN integration_id uuid,
          ADD COLUMN profile_id uuid,
          ADD COLUMN schedule_id uuid,
          ADD COLUMN engine_scan_id text CHECK (length(engine_scan_id) <= 200),
          ADD CONSTRAINT scan_integration_fk FOREIGN KEY (tenant_id, integration_id)
            REFERENCES app.scanner_integration (tenant_id, id) ON DELETE SET NULL (integration_id),
          ADD CONSTRAINT scan_profile_fk FOREIGN KEY (tenant_id, profile_id)
            REFERENCES app.scan_profile (tenant_id, id) ON DELETE SET NULL (profile_id),
          ADD CONSTRAINT scan_schedule_fk FOREIGN KEY (tenant_id, schedule_id)
            REFERENCES app.scan_schedule (tenant_id, id) ON DELETE SET NULL (schedule_id)
        """
    )
    # Allow external engine profiles in app.scan.profile.
    op.execute("ALTER TABLE app.scan DROP CONSTRAINT IF EXISTS scan_profile_check")
    op.execute(
        """
        ALTER TABLE app.scan
          ADD CONSTRAINT scan_profile_check
          CHECK (profile IN ('scope_check', 'discovery', 'openvas', 'wazuh', 'openscap', 'nuclei'))
        """
    )

    # Extend app.finding with multi-engine provenance & metadata.
    op.execute(
        """
        ALTER TABLE app.finding
          ADD COLUMN source_engine text NOT NULL DEFAULT 'builtin'
            CHECK (source_engine IN (
              'builtin', 'openvas', 'wazuh', 'openscap', 'nuclei', 'defectdojo')),
          ADD COLUMN cwes text[] NOT NULL DEFAULT '{}',
          ADD COLUMN "references" jsonb NOT NULL DEFAULT '[]',
          ADD COLUMN affected_component text CHECK (length(affected_component) <= 250),
          ADD COLUMN cvss_version text CHECK (length(cvss_version) <= 20),
          ADD COLUMN raw_evidence jsonb NOT NULL DEFAULT '{}'
        """
    )
    op.execute("CREATE INDEX finding_engine_idx ON app.finding (tenant_id, source_engine)")

    # Compliance assessments & controls (OpenSCAP & Wazuh SCA).
    op.execute(
        """
        CREATE TABLE app.compliance_assessment (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id uuid NOT NULL REFERENCES app.tenant (id),
          asset_id uuid,
          integration_id uuid,
          source_engine text NOT NULL CHECK (source_engine IN ('openscap', 'wazuh')),
          framework text NOT NULL
            CHECK (framework IN (
              'cis', 'nist_800_53', 'nist_csf', 'pci_dss', 'iso_27001', 'custom')),
          benchmark_name text NOT NULL CHECK (length(benchmark_name) BETWEEN 1 AND 300),
          benchmark_version text CHECK (length(benchmark_version) <= 100),
          profile_name text CHECK (length(profile_name) <= 200),
          target_host text NOT NULL CHECK (length(target_host) BETWEEN 1 AND 255),
          status text NOT NULL DEFAULT 'completed'
            CHECK (status IN ('running', 'completed', 'failed')),
          passed_count integer NOT NULL DEFAULT 0,
          failed_count integer NOT NULL DEFAULT 0,
          not_applicable_count integer NOT NULL DEFAULT 0,
          unknown_count integer NOT NULL DEFAULT 0,
          score_percent numeric(5, 2) CHECK (score_percent BETWEEN 0 AND 100),
          engine_version text CHECK (length(engine_version) <= 120),
          raw_summary jsonb NOT NULL DEFAULT '{}',
          assessed_at timestamptz NOT NULL DEFAULT now(),
          created_by uuid REFERENCES auth.account (id),
          created_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE (tenant_id, id),
          FOREIGN KEY (tenant_id, asset_id)
            REFERENCES app.asset (tenant_id, id) ON DELETE SET NULL (asset_id),
          FOREIGN KEY (tenant_id, integration_id)
            REFERENCES app.scanner_integration (tenant_id, id) ON DELETE SET NULL (integration_id)
        )
        """
    )
    op.execute(
        "CREATE INDEX compliance_assessment_idx "
        "ON app.compliance_assessment (tenant_id, assessed_at DESC)"
    )

    op.execute(
        """
        CREATE TABLE app.compliance_control (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id uuid NOT NULL REFERENCES app.tenant (id),
          assessment_id uuid NOT NULL,
          control_id text NOT NULL CHECK (length(control_id) BETWEEN 1 AND 200),
          title text NOT NULL CHECK (length(title) BETWEEN 1 AND 400),
          category text NOT NULL DEFAULT 'configuration' CHECK (length(category) <= 100),
          status text NOT NULL CHECK (status IN ('passed', 'failed', 'not_applicable', 'unknown')),
          severity text NOT NULL DEFAULT 'medium'
            CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
          description text NOT NULL DEFAULT '' CHECK (length(description) <= 4000),
          evidence jsonb NOT NULL DEFAULT '{}',
          remediation text NOT NULL DEFAULT '' CHECK (length(remediation) <= 4000),
          frameworks text[] NOT NULL DEFAULT '{}',
          "references" jsonb NOT NULL DEFAULT '[]',
          FOREIGN KEY (tenant_id, assessment_id)
            REFERENCES app.compliance_assessment (tenant_id, id) ON DELETE CASCADE
        )
        """
    )
    op.execute(
        "CREATE INDEX compliance_control_assessment_idx "
        "ON app.compliance_control (tenant_id, assessment_id, status)"
    )

    # Reports table.
    op.execute(
        """
        CREATE TABLE app.report (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id uuid NOT NULL REFERENCES app.tenant (id),
          title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
          report_type text NOT NULL CHECK (report_type IN (
            'full_vulnerability',
            'executive_summary',
            'technical_vulnerability',
            'asset_specific',
            'compliance_assessment',
            'remediation_progress',
            'historical_comparison'
          )),
          parameters jsonb NOT NULL DEFAULT '{}',
          summary jsonb NOT NULL DEFAULT '{}',
          payload jsonb NOT NULL DEFAULT '{}',
          created_by uuid REFERENCES auth.account (id),
          created_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE (tenant_id, id)
        )
        """
    )
    op.execute("CREATE INDEX report_list_idx ON app.report (tenant_id, created_at DESC)")

    for table in NEW_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation ON {table}
              USING (tenant_id = app.current_tenant())
              WITH CHECK (tenant_id = app.current_tenant())
            """
        )
    # Reports and compliance assessments are historical records; prevent truncate by app role.
    for table in NEW_TABLES:
        op.execute(f"REVOKE TRUNCATE ON {table} FROM vulnex_app")


def downgrade() -> None:
    op.execute("DROP TABLE app.report")
    op.execute("DROP TABLE app.compliance_control, app.compliance_assessment")
    op.execute(
        """
        ALTER TABLE app.finding
          DROP COLUMN raw_evidence,
          DROP COLUMN cvss_version,
          DROP COLUMN affected_component,
          DROP COLUMN "references",
          DROP COLUMN cwes,
          DROP COLUMN source_engine
        """
    )
    op.execute(
        """
        ALTER TABLE app.scan
          DROP CONSTRAINT IF EXISTS scan_schedule_fk,
          DROP CONSTRAINT IF EXISTS scan_profile_fk,
          DROP CONSTRAINT IF EXISTS scan_integration_fk,
          DROP CONSTRAINT IF EXISTS scan_profile_check,
          DROP COLUMN engine_scan_id,
          DROP COLUMN schedule_id,
          DROP COLUMN profile_id,
          DROP COLUMN integration_id,
          DROP COLUMN engine
        """
    )
    op.execute(
        "ALTER TABLE app.scan ADD CONSTRAINT scan_profile_check "
        "CHECK (profile IN ('scope_check', 'discovery'))"
    )
    op.execute("DROP TABLE app.scan_schedule, app.scan_profile, app.scanner_integration")
