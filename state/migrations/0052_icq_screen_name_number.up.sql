-- Numbers under which legacy ICQ clients see users who have a screen name. The
-- clients keep contacts by number, so a row is never changed or removed.
CREATE TABLE icqScreenNameNumber
(
    uin        INTEGER PRIMARY KEY,
    screenName TEXT NOT NULL UNIQUE -- identScreenName of the user
);
