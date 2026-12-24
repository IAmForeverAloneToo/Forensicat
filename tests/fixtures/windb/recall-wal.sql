-- Rows of the made-up Recall database (recall.sql) that only its write-ahead log has.
INSERT INTO WindowCapture VALUES (7,'WindowCreatedEvent',NULL,0,90000,'0,0,1920,1080','second',NULL,1717682480123,1,NULL,'act-7',NULL);
INSERT INTO WindowCaptureAppRelation VALUES (7,2);
INSERT INTO WindowCapture VALUES (8,'WindowDestroyedEvent',NULL,0,90000,'0,0,1920,1080',NULL,NULL,1717682481123,1,NULL,'act-8',NULL);
UPDATE WindowCapture SET WindowTitle='plan (1).txt - Notepad' WHERE Id=3;
