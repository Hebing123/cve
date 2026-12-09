# HedgeDoc: unauthenticated SVG upload exhausts the Node.js heap and terminates the server

## Summary

A single unauthenticated `POST /uploadimage` request carrying a valid but
element-heavy SVG makes the HedgeDoc 1.x server read the entire uploaded file
into memory and synchronously parse it twice: once through `is-svg` 6.1.0
(`XmlTextDetector` with `fullScan: true`) for MIME validation, and again through
DOMPurify 3.4.17 on jsdom 24.1.3 during SVG sanitization. The number of XML
elements, not the file's byte size, drives the memory cost: in the measured
environment the heap grows from about 214 MB to the V8 heap limit of about
2,054 MB and Node aborts with `FATAL ERROR: Ineffective mark-compacts near heap
limit Allocation failed - JavaScript heap out of memory`; the process exits and
the listening port closes.

The whole parse is synchronous, so the event loop is blocked while it runs. A
concurrent request to `/config` timed out after 8 s during the same interval.

The default configuration is vulnerable: `allowAnonymous` defaults to `true`,
which makes `enableUploads` resolve to `all` (anonymous uploads accepted), the
upload handler does not require authentication for that setting, and no upload
rate limit or per-file size limit below formidable's default 200 MiB is applied.
No account, token or note is needed.

Reproduced on HedgeDoc 1.12.3 (the latest release) with a 20,000,067-byte SVG:
the process died 3 times out of 3 runs, in 13.7-15.7 s. A 10,000,067-byte SVG
(2,500,000 `<g/>` elements) also killed it in one run. The 20,000,270-byte
multipart request is small enough to send over any connection.

## Affected versions and default exposure

- Reproduced on tag `1.12.3` (latest release, 2026-11-27), run from the release
  source on Node.js 24.19.0 with PostgreSQL 15. The official docker-compose
  deployment (application container plus database, published on port 3000) uses
  the same code and defaults.
- `lib/config/default.js:37-38` sets `allowAnonymous: true` and
  `allowAnonymousEdits: false`. `lib/config/index.js:82-88` then resolves
  `enableUploads` to `'all'`:
  `if (!config.allowAnonymousEdits && !config.allowAnonymous) enableUploads = 'registered' else enableUploads = 'all'`.
  Uploads are therefore enabled for anonymous visitors unless the operator
  explicitly disables anonymous access or sets `CMD_ENABLE_UPLOADS`.
- `lib/web/imageRouter/index.js:100-114` rejects the request only when uploads
  are `none`, or when uploads are `registered` and the user is not
  authenticated. With the default `all`, an anonymous session is sufficient;
  no login is performed in the reproduction below.
- The latest `master` is not fixed: `lib/web/imageRouter/index.js` at master
  (blob `9b953bdcb39abc82d7e1413783302fd03c138313`, 2026-08-21) has the same
  route, the same full-file `readFileSync`/`isSvg` check, the same
  `DOMPurify.sanitize` call, and still passes no `maxFileSize` to formidable.
  The upload-history commits (`f910000d` "feat(security): sanitize SVG files on
  upload", `65b39de2` "refactor: formidable usage") introduced and kept this
  path.

## Root cause

The upload route is mounted at `app.js:278` and defined at
`lib/web/imageRouter/index.js:100`. The relevant chain:

- `lib/web/imageRouter/index.js:117-124` creates the formidable parser with only
  `keepExtensions`, `uploadDir` and a random filename. It sets no `maxFileSize`
  or `maxTotalFileSize`, so formidable 3.5.4 falls back to its defaults:
  `maxFileSize: 200 * 1024 * 1024` and `maxTotalFileSize` derived from it
  (`Formidable.js:26-27,89-90`). Up to 200 MiB per upload is written to a
  temporary directory and accepted.
- `lib/web/imageRouter/index.js:34-45` (`checkUploadType`) determines the MIME
  type. For a file whose extension is `.svg` and whose magic bytes look like
  XML, it does:
  `const fileContent = fs.readFileSync(filePath)` and
  `if (isSvg(fileContent.toString()))`. `fileContent.toString()` creates a
  second full-size copy of the file as a JavaScript string, then `is-svg`
  6.1.0 (`node_modules/is-svg/index.js`) runs
  `new XmlTextDetector({fullScan: validate})` and `xmlTextDetector.write(string)`
  over the complete document. `validate` defaults to `true`, so `fullScan` is
  enabled: every element and attribute of the file is parsed, synchronously,
  before any upload is stored.
- `lib/web/imageRouter/index.js:143` then calls `sanitizeSvg` for `.svg` files.
  `sanitizeSvg` (`lib/web/imageRouter/index.js:74-91`) performs
  `fs.readFileSync(filePath, 'utf8')` (a third full copy) and
  `DOMPurify.sanitize(svgContent, { USE_PROFILES: { svg: true, svgFilters: true } })`.
  With DOMPurify 3.4.17 and jsdom 24.1.3, sanitization builds a complete DOM
  tree for the entire document.

All three steps are synchronous and run back to back inside one request; the
`await` on `checkUploadType` does not yield while these synchronous calls run.
There is no element-count, nesting, or parse-time budget. A small file composed
of millions of empty elements is valid XML and valid SVG, so it passes
`is-svg`, and the resulting in-memory DOM is hundreds of times larger than the
file. Each empty `<g/>` element still becomes a DOM node; about 400 bytes of
heap per element is enough to exceed the 2 GB V8 heap with 2.5-5 million
elements, i.e. a 10-20 MB upload.

The crash is not caused by storing or publishing the file: the temporary file
is written under the OS temp directory and the server aborts before the upload
provider stores it. This distinguishes it from the earlier SVG sanitization
XSS advisories (GHSA-672m, GHSA-x74j, GHSA-3983): small malicious SVGs are
correctly sanitized, and script content is stripped. The problem is
unbounded synchronous parsing of a large, valid SVG.

## Reproduction

Environment: HedgeDoc `1.12.3` launched from the release source on Node.js
24.19.0 with PostgreSQL 15, default configuration (no `CMD_ENABLE_UPLOADS`,
anonymous access left at its default). `CMD_DOMAIN` was set to the lab address
and `CMD_PORT`/`CMD_URL_ADDPORT` to expose the app on a TCP port; nothing else
that affects this path was changed. No user was logged in; the client used only
the anonymous session cookie the app issues on first contact.

The payload is a well-formed SVG with the prolog and root element followed by
5,000,000 empty `<g/>` elements:

```text
<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><g/><g/>...<g/></svg>
```

File size: 20,000,067 bytes (61-byte prolog plus opening tag, 5,000,000 four-byte
`<g/>` elements, 6-byte closing tag). `poc/build_payload.py` generates it, and
`poc/upload.sh` sends it.

### Step 1 - the unauthenticated upload request

The request as sent by curl (request line and headers are copied from the
captured verbose trace; the body is the multipart form, 20,000,270 bytes total
including 203 bytes of multipart framing):

```text
POST /uploadimage HTTP/1.1
Host: 127.0.0.1:18760
User-Agent: curl/8.5.0
Accept: */*
Content-Length: 20000270
Content-Type: multipart/form-data; boundary=------------------------UdZ2hGZUZcqbDJql5V25fE
Expect: 100-continue
```

The file part contains the 20,000,067-byte SVG with `Content-Type:
image/svg+xml`. No `Authorization` header, login cookie or API token is sent.

### Step 2 - the response and server outcome

The only bytes the server returned before dying were the interim response
header (complete raw capture, 25 bytes):

```text
HTTP/1.1 100 Continue

```

After the body was uploaded, the connection was closed without a final
response. Curl reported status code 100 (the interim response), 20,000,270
uploaded bytes, 0 downloaded bytes, and exited with code 52 ("Empty reply from
server") after 15.7 s.

Server-side, the RSS sampled every 200 ms rose from 214,396 KB to a peak of
2,223,964 KB, and Node wrote to stderr:

```text
[360727:0x452b5000]   52716 ms: Mark-Compact (reduce) 2042.1 (2054.5) -> 2038.3 (2044.5) MB, ...
FATAL ERROR: Ineffective mark-compacts near heap limit Allocation failed - JavaScript heap out of memory
```

The process exited, the listening socket on port 18760 closed, and the app was
no longer reachable. No note was created and no upload was stored in the
uploads directory.

### Step 3 - the event loop is blocked during the parse

Four seconds after the upload started, while the server was parsing the SVG, a
second unauthenticated request was sent on another connection:

```text
GET /config HTTP/1.1
Host: 127.0.0.1:18760
```

It produced no response: curl recorded status code 000 after the 8.003 s client
timeout. The synchronous `readFileSync`/`isSvg`/`DOMPurify.sanitize` chain holds
the event loop for the entire parse, so all other requests are stalled as well.

### Step 4 - a smaller payload is sufficient

A 10,000,067-byte SVG with 2,500,000 `<g/>` elements (multipart body 10,000,270
bytes) was uploaded anonymously with the same command. The server again
returned only `HTTP/1.1 100 Continue` (25 bytes), curl exited 52 after 13.9 s,
and the Node process aborted with the same V8 out-of-memory error. Two
additional 20 MB runs reproduced the crash; the server never survived the
request.

## Impact

- A single unauthenticated request of about 10-20 MB takes the whole HedgeDoc
  process down: the V8 heap is exhausted, Node aborts, and every connected user
  loses the service. The request can be repeated immediately (and the official
  compose file restarts the container, so the attacker simply crashes it
  again).
- While the parse runs, the event loop is blocked; even before the crash the
  server answers no requests for the 8-16 s duration.
- The attacker needs no account, no note, and no prior interaction. The default
  configuration accepts anonymous uploads, and the payload is a valid SVG that
  passes the magic-byte and XML checks; nothing is stored or published.
- Availability only: no file read/write, code execution, or data exposure was
  observed.

CVSS 3.1: `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (7.5).

## Fix recommendations

- Pass an explicit, small `maxFileSize` (and `maxTotalFileSize`) to formidable
  for `/uploadimage`, and reject requests above it before touching the file.
- Bound SVG processing by both byte size and element count: reject SVGs above a
  few hundred kilobytes, or parse with a hard node/time budget. Do not call
  `is-svg` with full-document validation on an unbounded input; a lightweight
  header/root-element check plus a size cap is enough for MIME detection.
- Cap the input length passed to `DOMPurify.sanitize`, and perform SVG
  validation/sanitization in a worker or child process with its own memory
  limit and timeout so that a pathological document cannot take down the main
  process.
- Add per-IP/per-session rate limiting on `/uploadimage`, and consider making
  `enableUploads` default to `registered` or `none`.

## References

- HedgeDoc 1.12.3 release: https://github.com/hedgedoc/hedgedoc/releases/tag/1.12.3
- Upload route (master): https://github.com/hedgedoc/hedgedoc/blob/master/lib/web/imageRouter/index.js
- Upload configuration default: https://github.com/hedgedoc/hedgedoc/blob/master/lib/config/index.js
- is-svg 6.1.0 (`XmlTextDetector({fullScan})`): https://github.com/sindresorhus/is-svg/blob/v6.1.0/index.js
- DOMPurify: https://github.com/cure53/DOMPurify
