-- Code page of the user's legacy ICQ client, as one of the values of
-- ICBM_LEGACY_CHARSET. Empty: the server chooses it.
ALTER TABLE users ADD COLUMN icq_charset TEXT NOT NULL DEFAULT '';
