-- Migration 0011:
-- Panel-driven non-root Agent auto-upgrade policy, version tracking, circuit breaker,
-- backup capability state, and durable upgrade history.
-- Default upgrade_mode is 'manual' (click-to-upgrade) with upgrade_auto_stage=1 (silent pre-download).

ALTER TABLE servers ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN upgrade_mode TEXT NOT NULL DEFAULT 'manual'
    CHECK (upgrade_mode IN ('manual','idle','window','window_idle','immediate'));
ALTER TABLE servers ADD COLUMN upgrade_auto_stage INTEGER NOT NULL DEFAULT 1
    CHECK (upgrade_auto_stage IN (0,1));
ALTER TABLE servers ADD COLUMN upgrade_idle_seconds INTEGER NOT NULL DEFAULT 180
    CHECK (upgrade_idle_seconds >= 30 AND upgrade_idle_seconds <= 3600);
ALTER TABLE servers ADD COLUMN upgrade_window_start TEXT NOT NULL DEFAULT '03:00';
ALTER TABLE servers ADD COLUMN upgrade_window_end TEXT NOT NULL DEFAULT '05:00';
ALTER TABLE servers ADD COLUMN upgrade_timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai';
ALTER TABLE servers ADD COLUMN upgrade_status TEXT NOT NULL DEFAULT 'idle'
    CHECK (upgrade_status IN ('idle','staging','staged','waiting_idle','applying','verifying','rolled_back','failed'));
ALTER TABLE servers ADD COLUMN upgrade_staged_version TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN upgrade_error TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN upgrade_rolled_back_version TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN has_upgrade_backup INTEGER NOT NULL DEFAULT 0
    CHECK (has_upgrade_backup IN (0,1));

CREATE TABLE agent_upgrade_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    action TEXT NOT NULL,
    from_version TEXT NOT NULL DEFAULT '',
    to_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_agent_upgrade_history_server_created ON agent_upgrade_history(server_uuid, created_at DESC);
