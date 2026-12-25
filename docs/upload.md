# Uploading a collection

`pounce --upload` sends the collection to Azure Blob Storage, Google Cloud
Storage, Amazon S3 or any HTTPS address that takes a `PUT`, while it is being
collected and after. `pounce send` finishes an upload that was cut off, or
sends a collection that was made without `--upload`. The local copy always
stays.

```powershell
pounce.exe --upload link.txt
pounce.exe --upload link.txt --bandwidth 5MiB --part-size 500MiB
pounce.exe send pounce_HOST_20261214T101500Z.tar.zst --upload link.txt
```

It has been tested against programs that stand in for the services, not
against the services themselves; [What is tested](#what-is-tested) has the
details.

## Links, not accounts

pounce takes a **link that allows writing** and nothing else. It never holds a
key or a password of a storage account, because the host it runs on may belong
to an attacker. Make the link on your own machine, just before the run, so that

- it allows to create objects and not to read, list or delete them,
- it ends soon, but not before the upload can be done,
- it is for a container or folder of this case alone.

`--upload` takes the name of a **file with the link** in it, `-` for standard
input, or the link itself. Prefer the first two. A link on the command line is
in the host's process list, in the shell's history and in process creation
logs, all of which other people read and pounce itself collects. pounce warns
about it, and starts its detached copy in a way that does not repeat it.

The file can hold

- one link for a container or folder: every file of the collection goes there
  under its own name;
- one link for each file, a line each: the first is for the manifest, the
  others for the parts in their order. Give more than you expect to need;
- one link for one object: the collection goes there and has to be one file.
  The manifest is not sent then, but the collection holds a copy;
- one signed form, as JSON.

Lines that begin with `#` are left out.

### Azure Blob Storage

A shared access signature (SAS) for a container, with the permission to create
(`c`) and write (`w`):

```sh
az storage container generate-sas --account-name <account> --name <container> \
    --permissions cw --expiry 2026-12-15T10:00Z --https-only --auth-mode login --as-user
```

The link is `https://<account>.blob.core.windows.net/<container>?<what that printed>`.
`c` alone works too. pounce then asks for version 2026-04-06 of the
service, the first that takes blocks with only that permission.

### Google Cloud Storage

One link for each file, each of which may start a resumable upload:

```sh
gcloud storage sign-url gs://<bucket>/<case>/manifest.json gs://<bucket>/<case>/collection.tar.zst \
    --http-verb=POST --headers=x-goog-resumable=start --duration=12h \
    --impersonate-service-account=<service account> --format="value(signed_url)" > link.txt
```

Sign no other header. Links signed for `PUT`, addresses of uploads that were
started already, and signed forms (`generate_signed_post_policy_v4` in Google's Python library) work as well.

### Amazon S3

A signed form lets one link take every part. With Amazon's Python library:

```python
import boto3, json
form = boto3.client("s3").generate_presigned_post(
    "<bucket>", "<case>/${filename}", ExpiresIn=12 * 3600)
print(json.dumps(form))
```

Or one signed `PUT` link for each file (`generate_presigned_url("put_object", ...)`).
S3 takes at most 5 GB in either way, so give `--part-size` when the collection can be larger.
Links for the pieces of a multipart upload are refused: they would need a
request to finish it that such a link cannot make.

### Any HTTPS address

An address that ends in `/` is a folder: each file is sent with `PUT` to its
name below it. Any other address is one object. Whatever is in the query is
kept, and the path is treated as secret too. Redirects are not followed.

## What is sent, and when

- Each part goes as soon as it is finished, while the rest is still being
  collected. Without `--part-size` the collection is one part.
- The manifest goes last, after the collection has been verified here. **When
  the manifest has arrived, everything has.**
- The log, the status file and a `--parse` timeline are not sent.
- With `--encrypt-to` what is sent is encrypted. Without it, the
  storage service can read the collection.

pounce compares the MD5 that the service gives for what it has received with
its own, where the service gives one. `confirmed_by` in the status file says
what each file was confirmed with. Independently of that, `pounce verify` or
`forensicat verify` on a downloaded copy checks everything, against the
manifest's SHA-256 that the run printed.

Nothing that is there already is overwritten on Azure: pounce says so and
stops. `PUT` links and forms replace an object of the same name, unless the bucket forbids it.

## When the line breaks

A failed request is tried again, with growing pauses, until nothing has got
through for 15 minutes after the collecting is over. A line that breaks is
noticed at once; one that goes silent, with no error, after two to four minutes.
How much has to be sent again:

| | After a break |
|---|---|
| Azure, Google (resumable) | at most 4 MiB, or 1/50,000 of the file if that is more |
| S3, Google with `PUT` links or forms, HTTPS | the file that was being sent: use `--part-size` on a bad line |

When it gives up, or pounce is stopped or killed, the collection is not
affected. `pounce status` returns 7 and says how much is missing, and

```sh
pounce send <any file of the collection> --upload link.txt
```

goes on from there, with the same link or a new one for the same place. It
takes `--bandwidth`, `--proxy` and `--foreground`. For a resumable upload on
Google, the address of the upload is kept in `<name>.upload` beside the collection until
that file is sent. Whoever has it can finish that one file. On Linux only the
collection's owner can read it; on Windows, whoever can read the collection.

| Exit code | Meaning |
|---|---|
| 7 | The collection is finished and good, but not all of it is at the service |
| 5 | `pounce status`: it is still being sent |

Everything else is as without `--upload`. When a run has no timeline and is not all sent, the exit code is 7.

`--cleanup` deletes the file with the link after everything was sent. Before
that, it leaves pounce and the link where they are, since `pounce send` needs them.
`pounce cleanup --output` does not delete a collection that was not all sent, unless `--force` is given.

## Speed, proxy and certificates

`--bandwidth 5MiB` sends at most that many bytes a second, on average, over the
whole upload. The default is no limit.

pounce uses the proxy that `--proxy <host:port>` names, else the one in
`HTTPS_PROXY`, else on Windows the one in the Internet settings of the account
it runs as (SYSTEM often has none). A proxy that needs a password goes into
`HTTPS_PROXY`. Automatic proxy scripts (PAC) are not read.

It believes the certificate authorities that the host believes, and
Mozilla's list, which is built in for hosts whose own is old or empty. If
`SSL_CERT_FILE` or `SSL_CERT_DIR` is set, only those. On an
unknown certificate nothing is sent and nothing is tried again. Note that a
company's proxy that opens TLS connections, or an attacker who has added an
authority to the host, can read the link and what is sent: that is a reason
for `--encrypt-to`.

Plain `http://` works for the host itself only, for tests.

## Where the link can still be found

pounce keeps the link out of its output, log, status file, manifest and
settings record: what the service or the system says in an error is searched
for it as well. Still, the link is in

- the file you put on the host, until you delete it or `--cleanup` does;
- pounce's memory while it sends, and so in a memory image taken then;
- the command line, if you put it there.

Another reason to let it end soon and allow no more than creating.

## Settings file

In [`pounce.toml`](pounce.md#settings-file):

```toml
upload = "link.txt"        # beside this file
bandwidth = "5MiB"
proxy = "proxy.example:8080"
```

## What is tested

| What | How |
|---|---|
| `tools/collection/upload.py`, on every change to pounce (Linux x86-64) | Azurite (Microsoft's emulator), Google's storage-testbench, [Garage](https://garagehq.deuxfleurs.fr/) for S3 forms and links, nginx over TLS through a proxy. The line is cut three times, then goes dead; `pounce send` finishes over a line that is cut again; the bytes sent again are counted; the copy is downloaded, compared and verified; the secrets are searched for in everything pounce wrote, the collected files included. A live run of the machine does the same with its own process lists |
| `crates/pounce/tests/upload.rs`, Linux and Windows | Stand-ins written from the documentation: cut connections, lost answers, refusals, silence, a killed pounce, detached runs, the settings file |
| By hand, 2026-12-25 | Links made with boto3 1.45.8, google-cloud-storage 3.18.2 and azure-storage-blob 12.31.1, sent to Garage, fake-gcs-server and Azurite |

**Not tested:** the real services, which would need accounts. The stand-ins
differ from them. Google's testbench knows no signed links, so the script
starts the uploads itself, and the signed start is covered by the by-hand
check and the stand-in of the Rust tests. Whoever uses this for the first time against a real
account should try it with a small collection before it is needed.
