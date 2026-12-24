# Made-up application logs

Every file here was written by hand for this repository's tests. None comes
from a real computer: the names, addresses (RFC 5737 ranges), identifiers and
accounts are invented. The forms follow the public samples of
`tests/fixtures/applog-samples.lock` and the sources `docs/app-logs.md` lists.

ScreenConnect has no public sample, so `User.xml`, `user.config` and
`session.sql` (the server's `Session.db` as SQL) follow the published
descriptions only. A real file may hold more than they do.

`tests/applogs.rs` and `tools/applog-eval/make_synthetic.py` lay these files
out as a collection has them, turning some into UTF-16 with CRLF line ends as
the programs write them.
