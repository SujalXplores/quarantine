# What quarantine would have installed, and what it used instead

Every entry below is a package quarantine genuinely replaced, not a package it
merely avoided importing. The "where it is worse" line is the point of the
list: each substitution gave something up.

### node-semver -> internal/semver
**Would normally install:** `semver` (npm)
**Used instead:** `strconv`, `strings`, `sort`, hand written recursive descent parser over bytes
**What it cost:** prerelease precedence per spec section 11 took the longest. A version with a prerelease ranks below the same version without one, numeric identifiers compare numerically, and a numeric identifier is always below an alphanumeric one. The npm rule that a prerelease only satisfies a range when the range names a prerelease at the same major.minor.patch is a second, separate piece of logic that lives in `matchSet`. 191 table rows.
**Where it is worse:** build metadata inside a range comparator is rejected outright. `>=1.2.3+build` is a parse error where node-semver accepts and ignores it. A concrete component after a wildcard, `1.x.3`, is also rejected rather than reinterpreted as `1.x`. There is no loose mode, so `1.2` as a version (not a range) fails to parse, and node-semver's `coerce` has no equivalent.

### verdaccio -> internal/proxy
**Would normally install:** `verdaccio` (npm, plus its own dependency tree)
**Used instead:** `net/http`, `net/url`
**What it cost:** routing the four paths npm actually uses, and getting scoped package escaping right, which needs `r.URL.EscapedPath()` rather than `r.URL.Path` because Go decodes `%2F` into a real slash.
**Where it is worse:** read only. There is no publish, no login, no user database, no token handling, no plugin system, no web UI, and no upstream failover to a second registry. Verdaccio is a registry; this is a filter that speaks enough of the protocol to sit in front of one.

### pacote -> internal/registry + internal/tarball
**Would normally install:** `pacote` (npm)
**Used instead:** `archive/tar`, `compress/gzip`, `encoding/json`, `crypto/sha512`
**What it cost:** the manifest lives at `<root>/package.json` inside the archive, and the root directory is conventionally but not always called `package`, so the walk matches on depth rather than on the literal name.
**Where it is worse:** only registry tarballs are understood. Pacote resolves git URLs, GitHub shorthand, `file:` paths, workspace protocols and directory specs; quarantine treats every one of those as an unresolvable dependency and says so in the audit report rather than pretending it handled them.

### npm-registry-fetch -> internal/registry.HTTPSource
**Would normally install:** `npm-registry-fetch` (npm)
**Used instead:** `net/http`, `context`
**What it cost:** very little. `http.NewRequestWithContext` plus a body limit is most of it.
**Where it is worse:** no authentication at all. No bearer tokens, no `_auth`, no `.npmrc` parsing, no per-scope registry configuration. A private registry that requires credentials cannot be used as an upstream. There is also no retry with backoff, so a transient upstream 500 fails the request instead of being retried.

### npm tar -> archive/tar + compress/gzip
**Would normally install:** `tar` (npm)
**Used instead:** `archive/tar`, `compress/gzip`, `io.LimitReader`
**What it cost:** bounding decompression. `io.LimitReader` around the gzip stream and a running total of entry sizes are what stop a decompression bomb, and both limits had to be picked deliberately.
**Where it is worse:** the archive is walked, never extracted, so there is no path traversal handling, no symlink policy, no permission or ownership handling, and no streaming to disk. A tarball larger than the limits is rejected rather than processed incrementally, and the whole archive is held in memory, which npm's tar does not require.

### minimatch -> internal/glob
**Would normally install:** `minimatch` (npm)
**Used instead:** hand written two pointer matcher with a single backtrack point
**What it cost:** getting `*` and `**` to coexist. The classic greedy backtracking algorithm allows one restart point, and mixing two star kinds only stays correct because the restart checks whether the byte it is about to absorb is one that particular star may cover.
**Where it is worse:** no brace expansion. `{a,b}-pkg` is treated as literal text, so a pattern that works in minimatch silently matches nothing here. No extglob (`+(a|b)`), no POSIX classes (`[[:alpha:]]`), and matching is byte oriented, so a character class over multibyte characters does not behave sensibly.

### viper -> internal/config
**Would normally install:** `viper` and its dependency tree (Go), or `dotenv` plus a schema validator (npm)
**Used instead:** `strings`, `strconv`, hand written line scanner
**What it cost:** column tracking. Reporting `test.conf:4:19: install_scripts: "maybe" is not one of block, flag, off` means carrying the offset of the value through the parse, which is more bookkeeping than the parse itself.
**Where it is worse:** one flat namespace, string and integer values only. No nested sections, no arrays beyond a comma separated list, no environment variable overrides, no command line binding, no config file discovery across a search path, and no live reload. Adding a key means editing `knownKeys` and `assign` in two places.

### ssri -> internal/cas
**Would normally install:** `ssri` (npm)
**Used instead:** `crypto/sha512`, `encoding/base64`, `encoding/hex`
**What it cost:** nothing much. `sha512-<base64>` in, lowercase hex out, with the decoded length checked so a short base64 string cannot pass as a digest.
**Where it is worse:** sha512 only. An integrity string naming sha1, sha256 or sha384 is a hard error, not a fallback, so a package whose packument records only a legacy digest cannot have its first fetch verified at all. Multiple integrity values in one string, which ssri supports, are not parsed.

### cacache -> internal/cas
**Would normally install:** `cacache` (npm)
**Used instead:** `os`, `crypto/sha512`, `hash/crc32`, `encoding/binary`
**What it cost:** durability. Writing a blob is temp file, fsync, rename, then fsync the parent directory, because a rename is not durable until the directory entry is flushed. The index is an append only log with a length prefix and a CRC per record so a torn tail can be found and cut instead of taken as truth. There is a test that kills the process mid record to prove it.
**Where it is worse:** nothing is ever evicted. There is no size cap, no LRU, no TTL and no garbage collection, so the store grows until the disk does not. There is also no locking between processes: two `quarantine up` instances sharing a cache directory will interleave appends to the same index and one of them will lose records.

### p-limit -> a buffered channel
**Would normally install:** `p-limit` (npm), or `golang.org/x/sync/semaphore` (Go)
**Used instead:** `chan struct{}` with a select on `ctx.Done()`
**What it cost:** four lines.
**Where it is worse:** no weighted acquisition, no fairness guarantee, and no queue depth metric. Under load you cannot tell whether requests are waiting on the semaphore or on the upstream, because nothing counts the wait.

### golang.org/x/sync/singleflight -> internal/proxy.flightGroup
**Would normally install:** `golang.org/x/sync` (Go, and explicitly not part of the standard library)
**Used instead:** `sync.Mutex`, `sync.WaitGroup`, a map
**What it cost:** about thirty lines, most of it the lock ordering around registering and deleting the in flight call.
**Where it is worse:** no `Forget`, so a call cannot be cancelled or invalidated once it has started, and every waiter shares the winner's result including its error. There is no panic recovery: a panic in the worker leaves waiters blocked on the WaitGroup forever, where singleflight propagates it.

### chalk -> raw ANSI in ui.go
**Would normally install:** `chalk` (npm)
**Used instead:** raw escape sequences, `os.File.Stat` to detect a character device, `NO_COLOR`
**What it cost:** terminal detection without a third party package. `info.Mode()&os.ModeCharDevice != 0` on the writer is the whole test.
**Where it is worse:** eight colours and two attributes, no 256 colour or truecolor support, no nesting or composition, and no Windows console mode probing, so an old `cmd.exe` without virtual terminal processing gets escape codes printed as literal text. Colour is decided once when the writer is wrapped, so redirecting one stream but not another inside a single command is not handled.

### cli-table -> text/tabwriter
**Would normally install:** `cli-table` or `cli-table3` (npm)
**Used instead:** `text/tabwriter`
**What it cost:** nothing, it is in the standard library.
**Where it is worse:** no borders, no per column alignment, no colour aware width calculation and no cell wrapping. A long reason string cannot live in a table cell at all, which is why the audit report prints the table and the reasons as two separate sections instead of one.

### nock -> httptest and a fixture directory
**Would normally install:** `nock` (npm)
**Used instead:** `net/http/httptest`, `registry.DirSource`, `testdata/gen`
**What it cost:** the fixture generator is a real program that builds real gzipped tarballs and computes real sha512 digests, so the tests exercise the same code path production does rather than a mocked one.
**Where it is worse:** the fixtures are regenerated by a command, not checked in as immutable golden files, and one of them deliberately depends on the wall clock: `fresh-pkg@2.0.1` is written as thirty minutes before generation time so the cooldown rule has something to catch. That makes the fixture set non reproducible byte for byte across runs, which a recorded HTTP interaction would not be. The tests work around it with an injected clock; the demo does not, and needs `go run ./testdata/gen` to be recent.
