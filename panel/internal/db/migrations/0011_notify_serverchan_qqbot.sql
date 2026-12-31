-- Add ServerChan (Turbo / SC3 / Max) and QQBot (Official OpenAPI) notification channel configurations.

CREATE TABLE IF NOT EXISTS notify_serverchan_config (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    enabled      INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    send_key_enc TEXT NOT NULL DEFAULT '',
    api_base_url TEXT NOT NULL DEFAULT '',
    channel      TEXT NOT NULL DEFAULT '',
    openid       TEXT NOT NULL DEFAULT '',
    tags         TEXT NOT NULL DEFAULT '',
    noip         INTEGER NOT NULL DEFAULT 0 CHECK (noip IN (0, 1)),
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notify_qqbot_config (
    id                INTEGER PRIMARY KEY CHECK (id = 1),
    enabled           INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    app_id            TEXT NOT NULL DEFAULT '',
    client_secret_enc TEXT NOT NULL DEFAULT '',
    target_type       TEXT NOT NULL DEFAULT 'c2c' CHECK (target_type IN ('c2c', 'group', 'channel')),
    target_id         TEXT NOT NULL DEFAULT '',
    api_base_url      TEXT NOT NULL DEFAULT 'https://api.bot.qq.com',
    token_url         TEXT NOT NULL DEFAULT '',
    updated_at        TEXT NOT NULL
);
