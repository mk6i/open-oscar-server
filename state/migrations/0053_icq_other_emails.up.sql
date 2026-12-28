ALTER TABLE users
    ADD COLUMN icq_basicInfo_secondEmail TEXT NOT NULL DEFAULT '';
ALTER TABLE users
    ADD COLUMN icq_basicInfo_oldEmail TEXT NOT NULL DEFAULT '';
