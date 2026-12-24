-- A Windows Recall database (ukg.db) with the 2024 preview's tables, made up: no public ukg.db
-- exists to pin. The tables are those of the schema dump published in
-- https://gist.github.com/dfeldman/5a5630d28b8336f403123c071cfdac9e . The text index is an FTS5
-- table whose tokenizer (msft_icu) only Recall has, so its row is written into sqlite_schema, and,
-- as for anybody reading a collected ukg.db, only the tables under it can be read. Times are
-- milliseconds since 1970, as TotalRecall reads them; 1717682400123 is 2024-06-06T14:00:00.123Z.
-- Used by tests/windb.rs and tools/windb-eval/make_synthetic.py; recall-wal.sql comes after it and
-- stays in the write-ahead log.
CREATE TABLE "_MigrationMetadata" ("Id" INTEGER NOT NULL UNIQUE, "Version" INTEGER NOT NULL, PRIMARY KEY("Id"));
CREATE TABLE "WindowCapture" ("Id" INTEGER PRIMARY KEY, "Name" TEXT NOT NULL, "ImageToken" TEXT, "IsForeground" INTEGER, "WindowId" INTEGER, "WindowBounds" TEXT, "WindowTitle" TEXT, "Properties" BLOB, "TimeStamp" INTEGER NOT NULL, "IsProcessed" INTEGER NOT NULL DEFAULT 1, "ActivationUri" TEXT, "ActivityId" TEXT, "FallbackUri" TEXT);
CREATE TABLE "App" ("Id" INTEGER PRIMARY KEY, "WindowsAppId" TEXT UNIQUE NOT NULL COLLATE NOCASE, "IconUri" TEXT, "Name" TEXT NOT NULL COLLATE NOCASE, "Path" TEXT NOT NULL COLLATE NOCASE, "Properties" TEXT);
CREATE TABLE "WindowCaptureAppRelation" ("WindowCaptureId" INTEGER NOT NULL, "AppId" INTEGER NOT NULL, PRIMARY KEY(WindowCaptureId, AppId));
CREATE TABLE "File" ("Id" INTEGER PRIMARY KEY, "Path" TEXT UNIQUE NOT NULL COLLATE NOCASE, "Name" TEXT NOT NULL COLLATE NOCASE, "Extension" TEXT, "Kind" TEXT, "Type" TEXT, "Properties" TEXT, "ObjectId" TEXT, "VolumeId" TEXT);
CREATE TABLE "WindowCaptureFileRelation" ("WindowCaptureId" INTEGER NOT NULL, "FileId" INTEGER NOT NULL, PRIMARY KEY(WindowCaptureId, FileId));
CREATE TABLE "Web" ("Id" INTEGER PRIMARY KEY, "Domain" TEXT NOT NULL COLLATE NOCASE, "Uri" TEXT UNIQUE NOT NULL, "IconUri" TEXT, "Properties" TEXT);
CREATE TABLE "WindowCaptureWebRelation" ("WindowCaptureId" INTEGER NOT NULL, "WebId" INTEGER NOT NULL, PRIMARY KEY(WindowCaptureId, WebId));
CREATE TABLE "ScreenRegion" ("Id" INTEGER PRIMARY KEY, "WindowCaptureId" INTEGER NOT NULL, "RegionKind" INTEGER NOT NULL, "OcrText" TEXT, "Bounds" TEXT);
CREATE TABLE "AppDwellTime" ("Id" INTEGER PRIMARY KEY, "WindowsAppId" TEXT NOT NULL COLLATE NOCASE, "HourOfDay" INTEGER NOT NULL, "DayOfWeek" INTEGER NOT NULL, "HourStartTimestamp" INTEGER NOT NULL, "DwellTime" INTEGER NOT NULL);
CREATE TABLE "WebDomainDwellTime" ("Id" INTEGER PRIMARY KEY, "Domain" TEXT, "HourOfDay" INTEGER NOT NULL, "DayOfWeek" INTEGER NOT NULL, "HourStartTimestamp" INTEGER NOT NULL, "DwellTime" INTEGER NOT NULL);
CREATE TABLE 'WindowCaptureTextIndex_data'(id INTEGER PRIMARY KEY, block BLOB);
CREATE TABLE 'WindowCaptureTextIndex_idx'(segid, term, pgno, PRIMARY KEY(segid, term)) WITHOUT ROWID;
CREATE TABLE 'WindowCaptureTextIndex_content'(id INTEGER PRIMARY KEY, c0, c1, c2);
CREATE TABLE 'WindowCaptureTextIndex_docsize'(id INTEGER PRIMARY KEY, sz BLOB);
CREATE TABLE 'WindowCaptureTextIndex_config'(k PRIMARY KEY, v) WITHOUT ROWID;
CREATE INDEX idx_windowcapture_timestamp ON WindowCapture(TimeStamp);
INSERT INTO _MigrationMetadata VALUES (1, 7);
PRAGMA writable_schema=1;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES ('table','WindowCaptureTextIndex','WindowCaptureTextIndex',0,'CREATE VIRTUAL TABLE "WindowCaptureTextIndex" USING fts5("WindowCaptureId" UNINDEXED,
 "WindowTitle", "OcrText", tokenize = ''msft_icu'')');
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES ('trigger','trigger_windowcapture_before_delete','WindowCapture',0,'CREATE TRIGGER trigger_windowcapture_before_delete BEFORE DELETE ON "WindowCapture"
 BEGIN SELECT WindowCaptureDeleteImages(OLD.ImageToken) WHERE OLD.ImageToken IS NOT NULL;
 DELETE FROM WindowCaptureTextIndex WHERE WindowCaptureId=OLD.Id; END');
PRAGMA writable_schema=0;
INSERT INTO App VALUES (1,'{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe',NULL,'Notepad','C:\Windows\System32\notepad.exe',NULL);
INSERT INTO App VALUES (2,'MSEdge',NULL,'Microsoft Edge','C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',NULL);
INSERT INTO File VALUES (1,'C:\Users\u\Documents\plan.txt','plan.txt','.txt',NULL,NULL,NULL,NULL,NULL);
INSERT INTO Web VALUES (1,'example.org','https://example.org/b%C3%BCcher',NULL,NULL);
INSERT INTO Web VALUES (2,'example.org','https://example.org/',NULL,NULL);
INSERT INTO WindowCapture VALUES (1,'WindowCreatedEvent',NULL,0,65814,'0,0,1920,1080','Untitled - Notepad',NULL,1717682400123,1,NULL,'act-1',NULL);
INSERT INTO WindowCaptureAppRelation VALUES (1,1);
INSERT INTO WindowCapture VALUES (2,'WindowCaptureEvent','0f1c-2',1,65814,'0,0,1920,1080','plan.txt - Notepad',x'7b226d616465223a227570227d',1717682405123,1,NULL,'act-2',NULL);
INSERT INTO WindowCaptureAppRelation VALUES (2,1);
INSERT INTO WindowCaptureTextIndex_content VALUES (20,2,'plan.txt - Notepad','the plan
meet at nine');
INSERT INTO WindowCaptureFileRelation VALUES (2,1);
INSERT INTO WindowCapture VALUES (3,'WindowTitleChangedEvent',NULL,0,65814,'0,0,1920,1080','plan.txt - Notepad',NULL,1717682406123,1,NULL,'act-3',NULL);
INSERT INTO WindowCapture VALUES (4,'WindowCaptureEvent','0f1c-4',1,131402,'0,0,1920,1080','Bücher – Example',x'7b226d616465223a227570227d',1717682460123,1,NULL,'act-4',NULL);
INSERT INTO WindowCaptureAppRelation VALUES (4,2);
INSERT INTO WindowCaptureTextIndex_content VALUES (40,4,'Bücher – Example','Bücher 書籍');
INSERT INTO WindowCaptureWebRelation VALUES (4,1);
INSERT INTO WindowCaptureWebRelation VALUES (4,2);
INSERT INTO WindowCapture VALUES (5,'ForegroundChangedEvent',NULL,0,NULL,NULL,NULL,NULL,1717682461123,1,NULL,'act-5',NULL);
INSERT INTO WindowCapture VALUES (6,'WindowCreatedEvent',NULL,0,90000,'0,0,1920,1080','first',NULL,1717682470123,1,NULL,'act-6',NULL);
INSERT INTO WindowCaptureAppRelation VALUES (6,1);
INSERT INTO AppDwellTime VALUES (1,'MSEdge',14,4,1717682400000,61000);
INSERT INTO WebDomainDwellTime VALUES (1,'example.org',14,4,1717682400000,60000);
