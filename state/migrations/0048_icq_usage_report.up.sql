-- Usage reports of legacy ICQ clients. A client that got no acknowledgement
-- sends the report of the same period again with higher counts.
CREATE TABLE icqUsageReport
(
    uin         INTEGER NOT NULL,
    periodStart INTEGER NOT NULL,
    received    INTEGER NOT NULL,
    report      TEXT    NOT NULL,
    PRIMARY KEY (uin, periodStart)
);
