-- Lists that legacy ICQ clients load from the server. The id of an entry and the
-- id of its deletion come from one rising sequence per catalog.
CREATE TABLE icqCatalog
(
    catalog   VARCHAR(16) NOT NULL,
    id        INTEGER     NOT NULL,
    lastID    INTEGER     NOT NULL,
    deletedID INTEGER     NOT NULL DEFAULT 0,
    entry     TEXT        NOT NULL,
    PRIMARY KEY (catalog, id)
);
