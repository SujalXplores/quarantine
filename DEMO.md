# Three minute demo script

Two terminals, side by side. Left is the proxy, right is npm. Nothing has network access.

Before recording:

```bash
go run ./testdata/gen
make build
rm -rf .quarantine /tmp/qdemo
mkdir -p /tmp/qdemo/app
printf '{\n  "name": "demo-app",\n  "version": "0.1.0",\n  "private": true\n}\n' > /tmp/qdemo/app/package.json
```

Set a shell alias in the right hand terminal so the recording is not full of flags:

```bash
alias npmq='npm --registry http://127.0.0.1:4873 --cache /tmp/qdemo/npm-cache --no-audit --no-fund'
```

The `--cache` matters. npm serves tarballs out of its own cache without asking any registry,
so a warm cache would make the proxy look like it did nothing.

---

## 0:00 to 0:20, the problem

On screen: `testdata/fixtures/tarballs/evil-pkg-1.0.0.tgz` unpacked, showing `install.js`.

Say:

> This package has a postinstall script. It writes a file called PWNED to prove it ran. npm
> runs that script as you, during install, before you have read a line of the package. Every
> tool I know of tells you about this after the install. I wanted one that stops the install.

Show the one line in the packument that matters:

```bash
grep -A2 '"scripts"' testdata/fixtures/packuments/evil-pkg.json
```

---

## 0:20 to 1:50, the block

Left terminal, start the proxy. Leave it visible for the whole demo, the decision log streams
into it live.

```bash
./quarantine up -upstream testdata/fixtures -addr 127.0.0.1:4873
```

Point at the header: cooldown 72h, install scripts block, upstream is a directory on disk.

Right terminal:

```bash
cd /tmp/qdemo/app
npmq install evil-pkg
```

It fails. Read the `npm notice` line out loud, it names the rule, the script, the command the
script runs, and the two ways to override it. Then:

```bash
ls PWNED node_modules
```

Both missing. The script never ran because the tarball never arrived.

Point at the left terminal: the same reason is in the decision log, timestamped.

Now the cooldown rule, which works differently. It does not deny the request, it removes the
version from the packument so npm's resolver never considers it.

```bash
npmq install fresh-pkg@2.0.1
```

`No matching version found`. From npm's point of view that version does not exist.

```bash
npmq install fresh-pkg
cat node_modules/fresh-pkg/package.json
```

2.0.0. The `latest` dist-tag pointed at 2.0.1, which was removed, so it was demoted.

Show why npm never had a choice:

```bash
curl -s http://127.0.0.1:4873/fresh-pkg | python -m json.tool | grep -E 'tarball|"latest"'
```

Say:

> Every tarball URL points back at the proxy. That rewrite is the whole design. Without it npm
> reads the upstream URL out of the packument and fetches straight from the registry, and this
> thing enforces nothing.

Finish with the CI story:

```bash
./quarantine audit testdata/fixtures/app -upstream testdata/fixtures; echo "exit $?"
```

Exit 1. Point at the deepest path line and the two blocks.

---

## 1:50 to 2:05, the dependency manifest

Left terminal:

```bash
cat go.mod
go mod graph
go list -deps ./... | grep '\.' | grep -vE '^(vendor/|crypto/internal/)'
```

Say:

> Module line, go directive, no require block. The two lines from go mod graph are the go and
> toolchain pseudo-modules that Go 1.21 and later always print. Nothing imported comes from any
> module except this one. Fourteen npm and Go packages are replaced by hand, and STDLIB.md says
> what each substitution gave up.

Scroll STDLIB.md fast, stop on the semver entry.

---

## 2:05 to 2:25, one honest limitation

Stay on screen, do not rush this.

Say:

> The new-publisher rule is the weakest thing in here and I want to be straight about it. It
> compares against publishers recorded in the local index, and that index starts empty. On a
> fresh cache nothing is flagged, because there is no history to be inconsistent with.

Show it flagging the wrong thing:

```bash
./quarantine audit testdata/fixtures/app -upstream testdata/fixtures | grep -A4 'new-publisher'
```

> That flag is on safe-pkg 1.1.0, published by safe-maintainer. It fired because npm resolved
> safe-pkg to 2.0.0 first, 2.0.0 was published by someone-new, and that is the only publisher
> the index has ever seen for this package. The rule is reporting a real inconsistency in what
> it has recorded, and it is also not the inconsistency anyone cares about. It becomes useful
> after weeks of use. On day one it is close to noise, which is why it defaults to flag rather
> than block. That trade-off is in the README, in the section about what this does not
> guarantee, which is the longest section in the file.

---

## 2:25 to 3:00, close

```bash
./quarantine why evil-pkg@1.0.0 -upstream testdata/fixtures
```

Every rule, including the five that had nothing to say and why each of them had nothing to say.

Say:

> Cooldown, integrity, install scripts, tarball URL rewriting, offline replay, a crash
> consistent store with a test that kills the process mid write. Go standard library only,
> one static binary, builds and demos with the network off.

End on the terminal showing the 403 and `ls: cannot access 'PWNED'`.
