-- Requests for an account from ICQ Groupware clients.
CREATE TABLE icqRegistrationRequest
(
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    received INTEGER NOT NULL,
    address  TEXT    NOT NULL,
    reason   TEXT    NOT NULL,
    profile  TEXT    NOT NULL -- JSON
);

ALTER TABLE users
    ADD COLUMN icq_mustChangePassword BOOLEAN NOT NULL DEFAULT FALSE;
