# Installing Zirh

Zirh is published on PyPI as `zirh-scanner` and runs the command `zirh`.
It needs Python 3.9 or newer and has one dependency (PyYAML).

Replace `<version>` below with the release tag you want (for example `v1.0.0`).

## pip

```bash
python3 -m pip install zirh-scanner
zirh --version
zirh scan .
```

To install a specific release:

```bash
python3 -m pip install "zirh-scanner==1.0.0"
```

## pipx (isolated install, recommended for a CLI tool)

```bash
pipx install zirh-scanner
zirh scan .
```

Upgrade later with `pipx upgrade zirh-scanner`.

## Docker

The repository ships a `Dockerfile` (base `python:3.12-slim-bookworm`, runs as the
non-root user `10001`, working directory `/src`). Build the image locally:

```bash
git clone https://github.com/atg06/zirh
cd zirh
docker build -t zirh .
```

Scan the directory you are in by mounting it at `/src`:

```bash
docker run --rm -v "$PWD:/src" zirh scan .
docker run --rm -v "$PWD:/src" zirh scan . -f sarif -o /src/zirh.sarif
```

Only the mounted directory is visible to the container.

## Windows

With PowerShell and the Python launcher (`py`) installed from python.org:

```powershell
py -m pip install zirh-scanner
py -m zirh --version
py -m zirh scan .
```

If `zirh` is not on `PATH`, use `py -m zirh` as shown above. To use pipx:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
pipx install zirh-scanner
```

Open a new PowerShell window after `ensurepath` so `PATH` is updated.

With Docker Desktop:

```powershell
docker run --rm -v "${PWD}:/src" zirh scan .
```

## GitHub Action

Add a step to a workflow. The action runs from this repository; pin it to a release
tag or a full commit SHA.

```yaml
permissions:
  contents: read
jobs:
  zirh:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: atg06/zirh@<version>
        with:
          path: .
          fail-on: medium
```

To upload findings to GitHub code scanning, add `security-events: write` to the job
permissions and set the action's `upload-sarif` input to `true`. See `action.yml` for
all inputs (`path`, `fail-on`, `severity`, `sarif-file`, `upload-sarif`, `extra-args`,
`trust-repo`, `version`).

## pre-commit

Add the hook to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/atg06/zirh
    rev: <version>
    hooks:
      - id: zirh
```

The hook runs `zirh scan --fail-on high` on staged text files. Install it with
`pre-commit install`.

## Verifying the install

```bash
zirh templates validate
zirh scan . --fail-on none
```

`zirh templates validate` checks the bundled rule templates. `--fail-on none` prints
findings without failing the command.
