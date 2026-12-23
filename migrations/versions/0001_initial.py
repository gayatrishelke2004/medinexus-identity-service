"""Schema of contract version 1.0.0. A frozen copy of contracts/db/identity.sql; never edit it.

The only difference: migrations/env.py has already created the schema itself.
"""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

SQL = """
CREATE FUNCTION identity.touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN NEW.updated_at := now(); RETURN NEW; END $$;

CREATE TABLE identity.users (
  id                uuid PRIMARY KEY,            -- Entra object id (oid), never generated here
  email             text NOT NULL,
  display_name      text NOT NULL,
  role              text CHECK (role IN ('clinician', 'medical_researcher', 'claims_staff', 'authorization_coordinator', 'knowledge_manager', 'reviewer_admin')),
  is_active         boolean NOT NULL DEFAULT true,
  role_sync_status  text NOT NULL CHECK (role_sync_status IN ('pending', 'synced', 'failed')) DEFAULT 'synced',
  role_sync_error   text,
  last_seen_at      timestamptz,
  created_by        uuid REFERENCES identity.users (id),   -- null when created by first sign-in
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_uq ON identity.users (lower(email));
CREATE INDEX users_role_idx ON identity.users (role) WHERE is_active;

CREATE TABLE identity.role_changes (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES identity.users (id),
  old_role    text CHECK (old_role IN ('clinician', 'medical_researcher', 'claims_staff', 'authorization_coordinator', 'knowledge_manager', 'reviewer_admin')),
  new_role    text CHECK (new_role IN ('clinician', 'medical_researcher', 'claims_staff', 'authorization_coordinator', 'knowledge_manager', 'reviewer_admin')),
  reason      text,
  changed_by  uuid NOT NULL,
  changed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX role_changes_user_idx ON identity.role_changes (user_id, changed_at DESC);

-- Reference data. Permissions are fixed in code from conventions.md; this table feeds GET /roles.
CREATE TABLE identity.role_permissions (
  role        text NOT NULL CHECK (role IN ('clinician', 'medical_researcher', 'claims_staff', 'authorization_coordinator', 'knowledge_manager', 'reviewer_admin')),
  permission  text NOT NULL CHECK (permission IN ('chat.use', 'research.use', 'documents.upload', 'cases.manage', 'approvals.decide', 'users.manage', 'documents.publish', 'gaps.review', 'audit.read', 'evaluations.read')),
  PRIMARY KEY (role, permission)
);
INSERT INTO identity.role_permissions (role, permission) VALUES
  ('clinician', 'chat.use'),
  ('medical_researcher', 'chat.use'),
  ('claims_staff', 'chat.use'),
  ('authorization_coordinator', 'chat.use'),
  ('knowledge_manager', 'chat.use'),
  ('reviewer_admin', 'chat.use'),
  ('clinician', 'research.use'),
  ('medical_researcher', 'research.use'),
  ('knowledge_manager', 'research.use'),
  ('reviewer_admin', 'research.use'),
  ('claims_staff', 'documents.upload'),
  ('authorization_coordinator', 'documents.upload'),
  ('knowledge_manager', 'documents.upload'),
  ('reviewer_admin', 'documents.upload'),
  ('claims_staff', 'cases.manage'),
  ('authorization_coordinator', 'cases.manage'),
  ('reviewer_admin', 'cases.manage'),
  ('reviewer_admin', 'approvals.decide'),
  ('reviewer_admin', 'users.manage'),
  ('knowledge_manager', 'documents.publish'),
  ('reviewer_admin', 'documents.publish'),
  ('knowledge_manager', 'gaps.review'),
  ('reviewer_admin', 'gaps.review'),
  ('reviewer_admin', 'audit.read'),
  ('reviewer_admin', 'evaluations.read');
CREATE TRIGGER users_touch BEFORE UPDATE ON identity.users FOR EACH ROW EXECUTE FUNCTION identity.touch_updated_at();

-- Transactional outbox: write the event in the same transaction as the change,
-- a relay publishes it to Service Bus and sets published_at.
CREATE TABLE identity.outbox_events (
  id            uuid PRIMARY KEY,                -- CloudEvents id, Service Bus message_id
  type          text NOT NULL,                   -- topic name
  payload       jsonb NOT NULL,                  -- the full CloudEvents envelope
  created_at    timestamptz NOT NULL DEFAULT now(),
  published_at  timestamptz,
  attempts      integer NOT NULL DEFAULT 0
);
CREATE INDEX outbox_unpublished_idx ON identity.outbox_events (created_at) WHERE published_at IS NULL;

CREATE TABLE identity.idempotency_keys (
  key              uuid NOT NULL,
  actor_id         text NOT NULL,
  operation        text NOT NULL,                -- operationId
  request_sha256   text NOT NULL,                -- a different body with the same key is 409
  response_status  integer,
  response_body    jsonb,
  created_at       timestamptz NOT NULL DEFAULT now(),   -- purge after 24 hours
  PRIMARY KEY (key, actor_id, operation)
);
"""


def upgrade() -> None:
    # no_parameters sends the text as it is, which lets the driver run several statements at once.
    op.get_bind().exec_driver_sql(SQL, execution_options={"no_parameters": True})


def downgrade() -> None:
    raise NotImplementedError("Dropping every user is not a downgrade; restore a backup instead")
