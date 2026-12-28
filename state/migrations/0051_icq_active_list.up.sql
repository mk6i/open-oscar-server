-- ActiveLists of legacy ICQ: moderated lists whose host program logs in with the
-- number of the list. The numbers are taken from those of the users.
CREATE TABLE icqActiveList
(
    uin              INTEGER PRIMARY KEY,
    owner            INTEGER NOT NULL,
    authKey          TEXT    NOT NULL,
    passHash         BLOB    NOT NULL, -- of the password of the list
    registration     TEXT    NOT NULL DEFAULT '', -- identifies the request until the first login
    title            TEXT    NOT NULL DEFAULT '',
    homepage         TEXT    NOT NULL DEFAULT '',
    shortDescription TEXT    NOT NULL DEFAULT '',
    description      TEXT    NOT NULL DEFAULT '',
    requirements     TEXT    NOT NULL DEFAULT '',
    language1        INTEGER NOT NULL DEFAULT 0,
    language2        INTEGER NOT NULL DEFAULT 0,
    category         INTEGER NOT NULL DEFAULT 0,
    keywords         TEXT    NOT NULL DEFAULT '',
    security         INTEGER NOT NULL DEFAULT 0, -- 1 = members may join, 2 = guests may log in, 4 = authorization needed
    hidden           BOOLEAN NOT NULL DEFAULT 0, -- the directory shows only the number and the online state
    members          INTEGER NOT NULL DEFAULT 0,
    membersOnline    INTEGER NOT NULL DEFAULT 0,
    created          INTEGER NOT NULL,
    deleted          BOOLEAN NOT NULL DEFAULT 0 -- the number is not given out again
);
