-- ScreenConnect's Session.db, made up from the published table and column names
CREATE TABLE Session (SessionID BLOB PRIMARY KEY, SessionType INTEGER, Name TEXT, Host TEXT, CreatedTime INTEGER);
CREATE TABLE SessionConnection (ConnectionID BLOB PRIMARY KEY, SessionID BLOB, ProcessType INTEGER, ParticipantName TEXT, NetworkAddress TEXT, ConnectedTime INTEGER, DisconnectedTime INTEGER);
CREATE TABLE SessionEvent (EventID BLOB PRIMARY KEY, SessionID BLOB, EventType INTEGER, Time INTEGER, Host TEXT, Data TEXT);
INSERT INTO Session VALUES (x'01', 2, 'WS-ANA', 'admin', 638554107000000000);
INSERT INTO SessionConnection VALUES (x'11', x'01', 1, 'admin', '203.0.113.5', 638554107010000000, 638554107990000000);
INSERT INTO SessionEvent VALUES (x'21', x'01', 44, 638554107200000000, 'admin', 'whoami');
INSERT INTO SessionEvent VALUES (x'22', x'01', 70, 638554107210000000, NULL, 'ana-ws\system');
INSERT INTO SessionEvent VALUES (x'23', x'01', 99, 638554107220000000, NULL, NULL);
INSERT INTO SessionEvent VALUES (x'24', x'01', 85, 0, 'admin', 'setup.exe');
