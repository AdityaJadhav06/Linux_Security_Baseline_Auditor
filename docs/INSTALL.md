# Installing and Verifying LINSBA (Linux)

LINSBA v1.0.0 requires **Python 3.9+** and has **no runtime dependencies**.

Packages are **not published to PyPI** in v1.0.0. Install from a local wheel
(`.whl`) obtained from the GitHub release or workflow artifact (`linsba-dist`),
or built locally from a trusted checkout.

## 1. Obtain and Verify Artifacts Offline

Download the release assets or the `linsba-dist` workflow artifact. It
contains:

- `linsba-1.0.0-py3-none-any.whl`
- `linsba-1.0.0.tar.gz`
- `SHA256SUMS.txt`

To build those files locally from a checkout instead:

```bash
python3 -m venv .build-venv
. .build-venv/bin/activate
python3 -m pip install --upgrade build
python3 -m build --outdir dist
cd dist
sha256sum linsba-*.whl linsba-*.tar.gz > SHA256SUMS.txt
```

Verify the checksums before installing (and again after transferring files to
an air-gapped or target host):

```bash
sha256sum -c SHA256SUMS.txt
```

Optional read-only archive inspection before installing:

```bash
# Confirm the wheel includes the CLI entry point and bundled example policy
python3 -m zipfile -l linsba-1.0.0-py3-none-any.whl

# Confirm the sdist includes the canonical example policy
tar -tzf linsba-1.0.0.tar.gz
```

Look for `linsba/__main__.py` and `linsba/data/server-policy.json` in the wheel,
and `examples/server-policy.json` in the sdist.

> **Integrity vs. provenance:** `SHA256SUMS.txt` detects accidental corruption
> or mismatch against the recorded digest. It does not provide cryptographic
> author signing (no GPG or Sigstore signatures are produced in v1.0.0). Verify
> that the checksum file came from a trusted release, workflow run, or build.

## 2. Install, Upgrade, and Remove with `venv`

Using a dedicated virtual environment keeps LINSBA isolated from system Python
and supports fully offline wheel installation.

### Install

```bash
python3 -m venv "$HOME/.local/share/linsba/venv"
"$HOME/.local/share/linsba/venv/bin/python" -m pip install \
  --no-index --no-deps ./linsba-1.0.0-py3-none-any.whl
```

### Verify (from outside any checkout)

```bash
cd "$(mktemp -d)" || exit 1
"$HOME/.local/share/linsba/venv/bin/linsba" --version
"$HOME/.local/share/linsba/venv/bin/python" -I -m linsba --version
"$HOME/.local/share/linsba/venv/bin/linsba" example-policy -o ./server-policy.json
"$HOME/.local/share/linsba/venv/bin/linsba" audit --policy ./server-policy.json --summary
```

Note that `linsba audit` exits `0` (all `PASS`/`WARN`), `1` (at least one
`FAIL`), or `2` (`UNKNOWN`/`ERROR`). Remove `./server-policy.json` when done
or move it to your own directory and customize it for the host.

### Upgrade

Return to the folder containing the new artifacts and replace X.Y.Z with the new version.

After verifying the new release artifacts with `sha256sum -c SHA256SUMS.txt`:

```bash
"$HOME/.local/share/linsba/venv/bin/python" -m pip install \
  --no-index --no-deps --upgrade ./linsba-X.Y.Z-py3-none-any.whl
"$HOME/.local/share/linsba/venv/bin/linsba" --version
```

### Remove

```bash
"$HOME/.local/share/linsba/venv/bin/python" -m pip uninstall linsba
```

Uninstalling leaves the virtual environment, saved reports and policy files in place.

## 3. Install, Upgrade, and Remove with `pipx`

If `pipx` is already installed on the host (for example via your distribution
package manager), it can manage an isolated environment and place the `linsba`
command on your `PATH`.

### Install

```bash
pipx install --pip-args="--no-index --no-deps" ./linsba-1.0.0-py3-none-any.whl
```

### Verify (from outside any checkout)

```bash
cd "$(mktemp -d)" || exit 1
linsba --version
linsba example-policy
linsba example-policy -o ./server-policy.json
```

### Upgrade

Return to the folder containing the new artifacts and replace X.Y.Z with the new version.

Because there is no public package index, do not use `pipx upgrade`. Verify the
new wheel with `sha256sum -c SHA256SUMS.txt` and replace the isolated
environment with `--force`:

```bash
pipx install --force --pip-args="--no-index --no-deps" ./linsba-X.Y.Z-py3-none-any.whl
linsba --version
```

### Remove

```bash
pipx uninstall linsba
```

## 4. Bundled Example Policy

`linsba example-policy` prints the bundled version 1 policy JSON to stdout, or
writes it exclusively to a new file with `-o FILE`:

```bash
linsba example-policy
linsba example-policy -o /path/to/new-policy.json
```

Existing destination files are never overwritten; the command exits with code
`2` if the output path already exists. In a source checkout,
`examples/server-policy.json` remains directly usable and is the single
canonical source packaged into both the sdist and the wheel.

## 5. Offline Source Distribution (`.tar.gz`) Note

Prefer the `.whl` artifact for offline hosts. Installing from
`linsba-1.0.0.tar.gz` offline requires `setuptools>=77.0.3` and `wheel` to
already be installed in the target environment, plus `--no-build-isolation`:

```bash
python3 -m pip install --no-index --no-deps --no-build-isolation ./linsba-1.0.0.tar.gz
```

## 6. Operational Notes & Limitations

- On Linux, `-o FILE` uses `os.link()` for exclusive creation and requires a
  filesystem that supports hard links.
- No OS packages (`.deb`/`.rpm`), signed attestations, or public PyPI releases
  are provided in v1.0.0.
- For validation steps and host compatibility limitations, see
  [VM_1_0.md](VM_1_0.md), [VALIDATION.md](VALIDATION.md), and
  [VM_RESULTS.md](VM_RESULTS.md).
