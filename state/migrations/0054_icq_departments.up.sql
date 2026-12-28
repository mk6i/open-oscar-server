CREATE TABLE icqDepartment
(
    code INTEGER PRIMARY KEY,
    name TEXT NOT NULL
);

-- Version of the list of departments. Clients that have version 1, the empty
-- list, ask for the list again when the version is higher.
CREATE TABLE icqDepartmentVersion
(
    version INTEGER NOT NULL
);
INSERT INTO icqDepartmentVersion (version) VALUES (1);

ALTER TABLE users
    ADD COLUMN icq_workInfo_departmentCode INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users
    ADD COLUMN icq_workInfo_pager TEXT NOT NULL DEFAULT '';
