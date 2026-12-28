-- Broadcasts of ICQ Groupware clients. A client asks for those after the time of
-- the last one that it has shown, so no two have the same time.
CREATE TABLE icqBroadcast
(
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    sender     INTEGER NOT NULL,
    department INTEGER NOT NULL,
    subject    TEXT    NOT NULL,
    text       TEXT    NOT NULL,
    url        TEXT    NOT NULL,
    button     TEXT    NOT NULL,
    sent       INTEGER NOT NULL UNIQUE
);

ALTER TABLE users
    ADD COLUMN icq_canBroadcast BOOLEAN NOT NULL DEFAULT FALSE;
