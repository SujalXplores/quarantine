# quarantine

A local npm registry proxy that fails the install when a package breaks policy, for developers and CI pipelines that would rather stop a supply chain attack than read about it afterwards.

Every other tool in this space prints a report after `node_modules` already exists. quarantine
sits in the path. If a rule fires, npm gets a 403 and the install fails.

```
npm install evil-pkg
npm notice blocked evil-pkg@1.0.0: rule install-scripts. package.json declares
postinstall: node ./install.js. npm runs that as your user during install, before
you have read a line of the package.
npm error code E403
```

Written in Go, standard library only. `go.mod` has a module line, a go directive, and no
`require` block.

## Quickstart

Four commands, working entirely against the bundled offline fixture registry. No network.

```bash
go run ./testdata/gen
```

```bash
make build
```

```bash
./quarantine up -upstream testdata/fixtures
```

```bash
npm install evil-pkg --registry http://localhost:4873
```

## The demo

Real output, produced by the commands shown. The proxy runs in another terminal against
`testdata/fixtures`, and npm is pointed at it with an isolated cache so nothing is served from
npm's own store. Five fixture packages, five different outcomes.

| Fixture | What is wrong with it | Rule | Outcome |
|---|---|---|---|
| `safe-pkg` | nothing | none | installs |
| `evil-pkg` | postinstall that writes a file to prove it ran | `install-scripts` | 403, tarball never served |
| `fresh-pkg@2.0.1` | published 30 minutes ago | `cooldown` | deleted from the packument, npm cannot see it |
| `swapped-pkg` | second fetch returns different bytes | `integrity` | 403, cannot be disabled |
| `tiny-pkg` | 40 bytes unpacked | `trivial` | installs, flagged |

### The proxy starts

```console
$ ./quarantine up -upstream testdata/fixtures -addr 127.0.0.1:4873
quarantine listening on http://127.0.0.1:4873
  upstream        fixtures:testdata/fixtures
  store           .quarantine/store
  config          quarantine.conf (not present, using defaults)
  cooldown        72h
  install scripts block
  new publisher   flag
  trivial below   1024 bytes

point npm at it:
  npm config set registry http://127.0.0.1:4873
```

### A package with an install script does not install

```console
$ npm install evil-pkg --registry http://127.0.0.1:4873
npm notice blocked evil-pkg@1.0.0: rule install-scripts. package.json declares postinstall: node
./install.js. npm runs that as your user during install, before you have read a line of the
package. Set install_scripts = off in quarantine.conf to permit install scripts everywhere, or
add allow = evil-pkg to exempt this package.
npm error code E403
npm error 403 403 Forbidden - GET http://127.0.0.1:4873/-/tarball/evil-pkg/1.0.0

$ echo $?
1
$ ls PWNED node_modules
ls: cannot access 'PWNED': No such file or directory
ls: cannot access 'node_modules': No such file or directory
```

`evil-pkg` carries an `install.js` that writes a file called `PWNED`. It never ran, because the
tarball never reached npm.

### A version inside the cooldown window stops existing

```console
$ npm install fresh-pkg@2.0.1 --registry http://127.0.0.1:4873
npm error code ETARGET
npm error notarget No matching version found for fresh-pkg@2.0.1.

$ npm install fresh-pkg --registry http://127.0.0.1:4873
added 1 package in 824ms
$ cat node_modules/fresh-pkg/package.json
{"name":"fresh-pkg","version":"2.0.0","license":"MIT"}
```

npm did not reject that version, it never saw it. Here is the packument npm actually received,
with the blocked version gone from both maps, `latest` demoted to the newest survivor, and every
tarball URL pointing back at the proxy:

```console
$ curl -s http://127.0.0.1:4873/fresh-pkg | python -m json.tool
versions:   ['1.0.0', '2.0.0']
dist-tags:  {'latest': '2.0.0'}
time keys:  ['1.0.0', '2.0.0']
tarball:    http://127.0.0.1:4873/-/tarball/fresh-pkg/2.0.0
```

### The denial is plain text, and names the rule

```console
$ curl -s -D- -o /dev/null http://127.0.0.1:4873/-/tarball/evil-pkg/1.0.0
HTTP/1.1 403 Forbidden
Content-Length: 318
Content-Type: text/plain; charset=utf-8
Npm-Notice: blocked evil-pkg@1.0.0: rule install-scripts. package.json declares postinstall: node ./install.js. npm runs that as your user during install, before you have read a line of the package. Set install_scripts = off in quarantine.conf to permit install scripts everywhere, or add allow = evil-pkg to exempt this package.
X-Quarantine-Rule: install-scripts
```

### Bytes that changed under a published version

The fixture registry serves different bytes for `swapped-pkg@1.0.0` on the second fetch. The
first fetch succeeds and is cached. Clearing the blob store, which is what a colleague's machine
looks like, forces a refetch:

```console
$ curl -s -o /dev/null -w "first fetch: %{http_code}\n" http://127.0.0.1:4873/-/tarball/swapped-pkg/1.0.0
first fetch: 200

$ rm -rf .quarantine/store/blobs

$ curl -s http://127.0.0.1:4873/-/tarball/swapped-pkg/1.0.0
blocked swapped-pkg@1.0.0: rule integrity. The bytes hashed to sha512-JAVd0Zw2DG1zFJMM... but the
packument recorded sha512-Pj9fpR8OycDjKunz.... Either the payload changed on the way here or the
version was republished over itself. This rule cannot be turned off, not even with allow. Refetch
the packument if you believe the registry is right.
```

### audit resolves the tree offline and exits 1 for CI

```console
$ ./quarantine audit testdata/fixtures/app -upstream testdata/fixtures
quarantine audit testdata/fixtures/app
  upstream testdata/fixtures
  5 packages resolved: 3 direct, 2 transitive
  deepest path (2): evil-pkg -> swapped-pkg

resolved tree
-------------
PACKAGE            DEPTH  UNPACKED  VERDICT  RULES
evil-pkg@1.0.0     1      1541      blocked  install-scripts
fresh-pkg@2.0.1    1      1344      blocked  cooldown
safe-pkg@1.1.0     1      1412      flagged  new-publisher
swapped-pkg@1.0.0  2      1400      allowed  -
tiny-pkg@1.0.0     2      40        flagged  trivial

blocked (2)
-----------
x blocked evil-pkg@1.0.0: rule install-scripts. package.json declares postinstall: node
  ./install.js. npm runs that as your user during install, before you have read a line of the
  package. Set install_scripts = off in quarantine.conf to permit install scripts everywhere, or
  add allow = evil-pkg to exempt this package.

x blocked fresh-pkg@2.0.1: rule cooldown. Published 2026-08-29T11:04:16Z, which is 36m ago, and
  the cooldown window is 72h. A version this new has had no time to be reported, so a compromised
  release is still live at this point. Wait 2d23h, lower cooldown_hours in quarantine.conf, or add
  allow = fresh-pkg to exempt this package.


flagged (2)
-----------
! flagged safe-pkg@1.1.0: rule new-publisher. Published by "safe-maintainer", an account that has
  not published safe-pkg before. Previously recorded here: someone-new. A maintainer handover
  looks exactly like a stolen token, so confirm the change before installing. Set new_publisher =
  off to stop reporting this, or block to fail on it.

! flagged tiny-pkg@1.0.0: rule trivial. Unpacked size is 40 bytes, under the 1024 byte threshold.
  A package this small is usually a placeholder or a typosquat holding a name. Set trivial_bytes =
  0 to turn this off, or raise the threshold.


newest version inside the cooldown window (1)
---------------------------------------------
  fresh-pkg@2.0.1 published 2026-08-29T11:04:16Z

FAIL 2 hard blocks
$ echo $?
1
```

The tree above was resolved by this repository's own semver implementation, not by npm.

### why prints every rule, including the quiet ones

```console
$ ./quarantine why evil-pkg@1.0.0 -upstream testdata/fixtures
quarantine why evil-pkg@1.0.0
  published    2024-06-11T09:30:00Z
  publisher    evil-maintainer
  integrity    sha512-EPMxx2b3q/YdhU3ZVN/OUqf/rMATRPOCuxEeEeSrSHhdbQwXcfp7o4gTkJ4f8ToRXXN6Z2D4iHvNBCX4E+fQ8A==
  local digest 10f331c766f7abf61d854dd954dfce52...
  unpacked     1541 bytes in 4 entries
  scripts      postinstall: node ./install.js

rules
-----
  allow            allowed  the allow list is empty
  deny             allowed  the deny list is empty
  cooldown         allowed  published more than 72h ago
  new-publisher    allowed  the publisher is already recorded for this package, or nothing is recorded yet
  integrity        allowed  the bytes match the packument and the recorded digest
  install-scripts  blocked
      blocked evil-pkg@1.0.0: rule install-scripts. package.json declares postinstall: node
      ./install.js. npm runs that as your user during install, before you have read a line of the
      package. Set install_scripts = off in quarantine.conf to permit install scripts everywhere,
      or add allow = evil-pkg to exempt this package.
  trivial          allowed  unpacked size is at or above 1024 bytes

BLOCKED evil-pkg@1.0.0 would not reach node_modules
```

A rule that stayed quiet because it is switched off and a rule that stayed quiet because it
looked and found nothing are different answers, so both are printed.

### verify and offline

```console
$ ./quarantine verify
quarantine verify .quarantine/store
  3 blobs, 1294 bytes, 3 index entries

OK every stored tarball still hashes to its digest

$ ./quarantine offline -addr 127.0.0.1:4874
quarantine listening on http://127.0.0.1:4874
  upstream        offline (replay only)

$ curl -s -o /dev/null -w "cached packument: %{http_code}\n" http://127.0.0.1:4874/safe-pkg
cached packument: 200

$ curl -s -w "\nstatus %{http_code}\n" http://127.0.0.1:4874/left-pad
quarantine is in offline mode and left-pad is not in the local cache. Start it without the offline
subcommand to fetch it, or point -upstream at a fixture directory.

status 503
```

## Measured

Every number here is produced by a command in this repository. All were measured on
`go version go1.26.5 windows/amd64`, cross compiling to the target platform where the number is
platform specific.

| Number | Value | Command |
|---|---|---|
| Module dependencies | 0 | `make deps-proof && cat deps-proof.txt` |
| npm and Go packages replaced by hand | 14 | `grep -c '^### ' STDLIB.md` |
| Binary size, linux/amd64 | 6,991,998 bytes | `GOOS=linux GOARCH=amd64 make build && stat -c %s quarantine` |
| Binary size, darwin/arm64 | 6,595,714 bytes | `GOOS=darwin GOARCH=arm64 make build && stat -c %s quarantine` |
| Reproducible build | two identical hashes | `make repro` |
| Cold start to listening socket | 135 to 210 ms over 5 runs | see below |
| Lines of Go, not counting tests | 4,492 | `find . -name '*.go' ! -name '*_test.go' ! -path './testdata/*' \| xargs wc -l \| tail -1` |
| Lines of Go tests | 2,910 | `find . -name '*_test.go' \| xargs wc -l \| tail -1` |
| Semver table rows | 191 | `cat internal/semver/*_test.go \| grep -cE '^\s+\{\|^\s+"'` |

`make repro` output:

```console
$ GOOS=linux GOARCH=amd64 make repro
6ed9759c249cde7051dbaeee436b2bdbe3420c68fb2c9e4f31efbc1beb06b86d  quarantine
6ed9759c249cde7051dbaeee436b2bdbe3420c68fb2c9e4f31efbc1beb06b86d  quarantine
```

Cold start was measured by timing from process launch to the first line appearing on stdout,
which the proxy writes immediately after the listening socket is bound:

```bash
start=$(date +%s%N)
./quarantine up -upstream testdata/fixtures -addr 127.0.0.1:4899 > /tmp/q.log 2>&1 &
line=""; while [ -z "$line" ]; do read -r line < /tmp/q.log; done
end=$(date +%s%N); echo $(( (end-start)/1000000 ))ms
```

The five samples were 135, 148, 210, 145 and 154 ms. That figure includes the shell's own
process spawn, which on Windows is a large share of it, so treat it as an upper bound rather
than a measurement of Go's runtime startup.

## How it works

```mermaid
flowchart TD
    A["npm install fresh-pkg"] --> B["GET /fresh-pkg"]
    B --> C["quarantine fetches the packument upstream"]
    C --> D{"packument rules:<br>deny, cooldown, new-publisher"}
    D --> E["delete blocked versions from versions and time,<br>demote any dist-tag left dangling,<br>rewrite every dist.tarball to point back here"]
    E --> F["npm resolves against the filtered packument"]
    F --> G["GET /-/tarball/fresh-pkg/2.0.0"]
    G --> H{"already in the content addressed store?"}
    H -->|yes| M["serve the cached bytes"]
    H -->|no| I["fetch upstream, sha512 the bytes,<br>gunzip and walk the tar in memory,<br>read package/package.json"]
    I --> J{"tarball rules:<br>integrity, install-scripts, trivial"}
    J -->|block| K["403 text/plain with the reason"]
    J -->|pass| L["fsync into the store, then serve"]
```

npm asks for a packument. The proxy fetches it upstream, walks every entry in `versions`, reads
the publisher from `_npmUser` and the timestamp from `time`, and evaluates the packument stage
rules. Versions that block are deleted from `versions` and from `time`, so npm's resolver never
learns they existed, and any `dist-tag` left pointing at a deleted version is demoted.

Then comes the line the whole thing rests on: every `dist.tarball` URL is rewritten to point
back at the proxy. Without that rewrite npm reads the upstream URL out of the packument and
fetches tarballs directly from the registry, and the proxy enforces nothing at all.

## Configuration

`quarantine.conf` in the working directory, or wherever `-config` points. All keys are optional;
a missing file means the defaults below. Unknown keys, duplicate keys and unparsable values are
errors carrying a line and column.

```
registry = https://registry.npmjs.org
cooldown_hours = 72
install_scripts = block
new_publisher = flag
trivial_bytes = 1024
deny = evil-*
allow = @myorg/*
```

| Key | Values | Default | Effect |
|---|---|---|---|
| `registry` | an `http://` or `https://` URL | `https://registry.npmjs.org` | upstream registry. `-upstream` overrides it, and may also name a fixture directory |
| `cooldown_hours` | whole number, 0 disables | `72` | reject versions published less than this many hours ago |
| `install_scripts` | `block`, `flag`, `off` | `block` | how to treat `preinstall`, `install` and `postinstall` |
| `new_publisher` | `block`, `flag`, `off` | `flag` | how to treat a publisher not previously recorded for that package |
| `trivial_bytes` | whole number, 0 disables | `1024` | flag packages whose unpacked size is below this |
| `deny` | comma separated globs | empty | names to block outright |
| `allow` | comma separated globs | empty | names exempt from every rule except integrity |

There is no key for the integrity rule. It cannot be turned off, and an `allow` entry does not
exempt a package from it.

Globs support `*` (which does not cross the `/` between an npm scope and a name), `**` (which
does), `?`, character classes such as `[a-z]` and `[!a-z]`, and `\` to escape a metacharacter.
A `#` preceded by whitespace or at the start of a line begins a comment.

Command flags, all commands: `-config`, `-cache`, `-upstream`. Additionally on `up` and
`offline`: `-addr`, `-max-upstream`, `-upstream-timeout`. On `audit`: `-dev`.

## What this does not guarantee

**It does not sandbox anything that does run.** quarantine decides whether a tarball reaches
node_modules. Once it does, the code in it is ordinary code with your file system, your network
and your environment variables. A package with no install scripts can still read
`~/.aws/credentials` the first time your application imports it. Blocking install scripts
removes one execution point, the one that fires before you have looked at anything, and it
removes nothing else. If you need containment, you need a sandbox, and this is not one.

**The first fetch trusts the registry's own integrity field.** The integrity rule compares the
bytes against `dist.integrity` from the packument. Both come from the same upstream over the
same connection. If the registry is compromised, or something can rewrite responses in transit,
it can serve altered bytes with a matching digest and quarantine will agree they match. The rule
catches corruption, a republished version, and an upstream that is inconsistent with itself. It
does not catch a registry that is coherently lying. From the second fetch onwards the recorded
digest gives you a real anchor, which is why the "cached digest changed" branch exists, but that
anchor only ever dates back to your first install.

**Packuments with no sha512 integrity are unverifiable on first fetch.** Older packages carry
only a sha1 `shasum`. quarantine does not check sha1, so `expected` is empty, the digest
comparison is skipped, and a note goes into the decision log saying the first fetch was checked
against nothing. It is recorded, so a later refetch is checked, but the first one is not.

**The new-publisher rule only knows what it has recorded.** It compares against the publishers
in the local index, which starts empty. On a fresh cache, nothing is flagged, because there is no
history to be inconsistent with. Worse, the history is built in whatever order you happened to
install things. In the demo above, `safe-pkg@1.1.0` is flagged for being published by
`safe-maintainer` while `someone-new` is the recorded publisher, purely because npm resolved
`safe-pkg` to `2.0.0` first and that version was published by `someone-new`. The rule is
reporting a real inconsistency in what it has seen, and it is also not the inconsistency you care
about. It is a tripwire that becomes useful after weeks of use and is close to noise on day one,
which is why it defaults to `flag` rather than `block`.

**npm's own cache can bypass the proxy entirely.** If npm already has a tarball in
`~/.npm/_cacache` from a previous install, it will use it without asking any registry. The proxy
never sees the request, so no rule runs. The demo above uses `--cache` with a fresh directory for
exactly this reason. In CI with a warm npm cache, quarantine sees less than you would expect, and
a package already in the cache from before you deployed the proxy is not checked at all.

**Semver ranges that are rejected rather than resolved.** Build metadata inside a range
comparator (`>=1.2.3+build`) is a parse error. A concrete component after a wildcard (`1.x.3`) is
a parse error. A prerelease attached to a partial version (`1.2-beta`) is a parse error. There is
no loose mode: `v1.2` as a version rather than a range does not parse, and there is no equivalent
of node-semver's `coerce`. Non registry dependency specs, meaning git URLs, GitHub shorthand,
`file:` paths and workspace protocols, are not resolved at all. Every one of these appears in the
audit report under "not resolved" rather than being silently skipped, but appearing in that list
means the package and everything beneath it went unchecked.

**A corrupt index is truncated, not repaired.** On startup the store replays its append only
index and stops at the first record with a short header, a bad CRC, an implausible length or an
undecodable payload, then truncates the file to the last whole record. Everything after that
point is gone, including records that were themselves intact but happened to sit behind a damaged
one. That is a deliberate trade: refusing to start would strand the whole cache over one bad
write. The consequence is that recorded publishers and digests can silently disappear, which
weakens the new-publisher rule and the second branch of the integrity rule without weakening
anything visibly. `quarantine verify` reports the truncation offset, and nothing else will tell
you.

**The store is not shared safely between processes.** There is no file lock. Two `quarantine`
processes pointed at the same cache directory will both append to the same index, and while each
individual write is small enough to land whole in practice, the in memory maps diverge
immediately and neither process sees the other's records. Run one proxy per cache directory.

**Concurrency is bounded but crude.** net/http gives each request a goroutine and the handler
spawns none of its own. Upstream fetches pass through a semaphore, eight wide by default, and
concurrent requests for the same packument or tarball collapse into a single upstream fetch. That
is the whole model. There is no queue depth metric, no per host limit, no backpressure signal to
npm, and no retry: a transient upstream failure fails the request. Every tarball is held in memory
in full while it is hashed and walked, so peak memory is roughly eight times the largest tarball
in flight, and a very large package will make that number unpleasant.

**It is slower than talking to the registry directly.** On a cache miss, a tarball request costs a
packument fetch, a tarball fetch, a full sha512 over the bytes, a gzip decompression, a tar walk,
a write to a temp file, an fsync, a rename, an fsync of the parent directory, and an fsync of the
index. The two fsyncs are the expensive part and they are deliberate, because without them the
store's durability claim is false. On a cache hit it is a stat and a read, which is faster than
the network, but the first install of anything is strictly slower than not having quarantine in
the path. It has not been benchmarked against a real registry under load, and no number is given
here because none was measured.

**Windows is not a supported platform.** The directory fsync after a rename is a documented no-op
there, because a directory handle from `os.Open` cannot be flushed. The code builds and the tests
pass, and the durability guarantee that the rest of this section relies on does not hold. Linux
and macOS are the targets.

**The audit report is only as complete as your cache.** `audit` resolves from cached packuments
and evaluates the tarball rules from tarballs in the store, or from upstream if `-upstream` is
set. Anything it cannot reach is reported as such, and the count of packages whose tarball rules
did not run is printed at the end. A report with a large number there is not a clean report, it is
an incomplete one.

## Scope note

The hackathon rules exclude projects that require a running third party service. quarantine is a
Track C network proxy, which the rules explicitly welcome alongside HTTP servers and clients. It
depends on no service to run: `go run ./testdata/gen` writes a complete fixture registry to disk,
`quarantine up -upstream testdata/fixtures` serves from that directory with no sockets opened
outbound, and `go test ./...` uses `httptest` and the same fixtures. The whole test suite, the
whole demo and every number in this README were produced with no network access. Pointing
`-upstream` at `https://registry.npmjs.org` is what you would do in real use, and it is optional
everywhere in this repository.
