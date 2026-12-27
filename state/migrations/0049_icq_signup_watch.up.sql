-- Requests of legacy ICQ users about people who are not registered yet. The
-- request ends when a user publishes the email address.
CREATE TABLE icqSignupWatch
(
    watcher INTEGER NOT NULL,
    email   TEXT    NOT NULL COLLATE NOCASE,
    notify  BOOLEAN NOT NULL, -- tell the watcher
    addMe   BOOLEAN NOT NULL, -- ask the new user to add the watcher
    created INTEGER NOT NULL,
    PRIMARY KEY (watcher, email)
);
CREATE INDEX idx_icqSignupWatch_email ON icqSignupWatch (email);
