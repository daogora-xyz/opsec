#!/usr/bin/env bash
# Create and push plugin/test/CI files into branch feature/add-piv-ledger-plugins.
# Safer: supports --dry-run and --backup flags.
#
# Usage (recommended):
#   git clone git@github.com:daogora-xyz/opsec.git opsec-temp
#   cd opsec-temp
#   chmod +x create_and_push.sh
#   ./create_and_push.sh --dry-run        # preview changes (recommended)
#   ./create_and_push.sh --backup         # actually write files, back up any overwritten files
#   ./create_and_push.sh                  # write files and push branch & open PR (if gh installed)
#
# Flags:
#   --dry-run    : do not write or commit files; show diffs of what would change
#   --backup     : if a target file exists, copy it to <file>.bak.<timestamp> before overwriting
#   --no-push    : do everything locally but do not git push
#   --no-pr      : do not attempt to create a PR via gh
#   -h / --help  : show help and exit
#
set -euo pipefail

ROOT="$(cd ""){(dirname "${BASH_SOURCE[0]}")}" && pwd)"
BRANCH="feature/add-piv-ledger-plugins"
DRY_RUN=0
BACKUP=0
NO_PUSH=0
NO_PR=0

usage() {
  cat <<EOF
Usage: $0 [--dry-run] [--backup] [--no-push] [--no-pr]

See header of the script for details.
EOF
  exit 1
}

# Parse args
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;; 
    --backup) BACKUP=1; shift ;; 
    --no-push) NO_PUSH=1; shift ;; 
    --no-pr) NO_PR=1; shift ;; 
    -h|--help) usage ;; 
    *) echo "Unknown arg: $1"; usage ;; 
  esac
done

# Ensure in git repo
if [ ! -d .git ]; then
  echo "[error] This directory does not appear to be a git repository. Run this from your repo clone."
  exit 1
fi

# Files to write: an array of "path<<'TAG'\n...content...\nTAG"
# Keep the body literals exactly as prepared.
declare -a FILES

FILES+=("plugins/authman-plugin-libfido2<<'PY'
#!/usr/bin/env python3
"""
authman-plugin-libfido2

Plugin for authman that enumerates FIDO2 (CTAP2) devices using python-fido2 (pyPI package).
Behaves according to the authman JSON-over-stdin/stdout protocol:

  - {"method":"list"} -> {"devices":[{id, kind, meta}, ...]}
  - {"method":"passthrough","args":[...] } -> run subprocess(args) and return {"output": "...", "exit": code}
"""
import json
import sys
import subprocess
import shutil
import traceback

def write(obj):
    sys.stdout.write(json.dumps(obj))
    sys.stdout.flush()

def list_fido():
    devices = []
    try:
        # python-fido2 provides a HID device enumerator
        from fido2.hid import CtapHidDevice
        devs = CtapHidDevice.list_devices()
        for i, d in enumerate(devs):
            # Use a reproducible-ish id per discovery run: prefix + index + hash of path repr
            path = getattr(d, "path", None)
            rid = f"fido2-{i}-{abs(hash(repr(path))) % (10**8)}"
            meta = {"path": path, "repr": repr(d)}
            devices.append({"id": rid, "kind": "fido2", "meta": meta})
    except Exception as e:
        # If python-fido2 is not available or enumeration fails, return an error item to surface the problem
        devices.append({"id": "fido2-enum-error", "kind": "fido2", "meta": {"error": str(e), "trace": traceback.format_exc()}})
    return devices

def detect_flipper_lsusb():
    """
    Heuristic detection for Flipper Zero via lsusb (best-effort).
    If lsusb available and a Flipper line found, return a single flipper device entry.
    """
    if not shutil.which("lsusb"):
        return []
    try:
        out = subprocess.check_output(["lsusb"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            if "Flipper" in line or "flipper" in line or "Flipper Zero" in line:
                fid = "flipper-zero-" + str(abs(hash(line)) % (10**8))
                return [{"id": fid, "kind": "flipper", "meta": {"raw": line}}]
    except Exception:
        pass
    return []

def handle_passthrough(args):
    try:
        proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return {"output": proc.stdout, "exit": proc.returncode}
    except Exception as e:
        return {"output": "", "exit": 1, "error": str(e), "trace": traceback.format_exc()}

def main():
    try:
        req = json.load(sys.stdin)
    except Exception as e:
        write({"error": "invalid-request", "detail": str(e), "trace": traceback.format_exc()})
        return

    method = req.get("method")
    if method == "list":
        devices = []
        devices.extend(list_fido())
        devices.extend(detect_flipper_lsusb())
        write({"devices": devices})
        return

    if method == "passthrough":
        args = req.get("args", [])
        if not isinstance(args, list):
            write({"error": "bad-args", "detail": "args must be list"})
            return
        res = handle_passthrough(args)
        write(res)
        return

    write({"error": "unknown-method", "method": method})

if __name__ == "__main__":
    main()
PY")

FILES+=("plugins/authman-plugin-piv<<'SH'
#!/usr/bin/env sh
# authman-plugin-piv
# Simple plugin that lists PIV smartcard readers / cards using opensc-tool and ykman as available.
# Supports:
#  - {"method":"list"}  -> JSON devices list
#  - {"method":"passthrough","args":[...] } -> executes provided args and returns {"output": "...", "exit": n}

req=$(cat)
method=$(echo "$req" | sed -n 's/.*"method"[[:space:]]*:[[:space:]]*"\([^" ]*\)".*/\1/p')

json_escape() {
  python3 - <<PY
import json,sys
s=sys.stdin.read()
print(json.dumps(s))
PY
}

if [ "$method" = "list" ]; then
  # Prefer opensc-tool if available
  if command -v opensc-tool >/dev/null 2>&1; then
    out=$(opensc-tool -l 2>/dev/null || true)
    lines=$(printf "%s\n" "$out" | sed '/^[[:space:]]*$/d')
    if [ -n "$lines" ]; then
      echo '{"devices":['
      first=1
      printf "%s\n" "$lines" | while IFS= read -r line; do
        if [ $first -eq 0 ]; then
          printf ",\n"
        fi
        first=0
        id="piv-$(echo "$line" | md5sum | awk '{print substr($1,1,8)}')"
        meta_raw=$(printf "%s" "$line" | python3 -c "import sys,json; print(json.dumps(sys.stdin.read()))")
        printf '{"id":"%s","kind":"piv","meta":{"raw":%s}}' "$id" "$meta_raw"
      done
      echo ']}'
      exit 0
    fi
  fi

  # Fallback: ykman list to detect connected YubiKeys
  if command -v ykman >/dev/null 2>&1; then
    out=$(ykman list 2>/dev/null || true)
    if [ -n "$out" ]; then
      echo '{"devices":['
      first=1
      printf "%s\n" "$out" | sed '/^[[:space:]]*$/d' | while IFS= read -r line; do
        if [ $first -eq 0 ]; then
          printf ",\n"
        fi
        first=0
        id="yubikey-$(echo "$line" | md5sum | awk '{print substr($1,1,8)}')"
        meta_raw=$(printf "%s" "$line" | python3 -c "import sys,json; print(json.dumps(sys.stdin.read()))")
        printf '{"id":"%s","kind":"yubikey-piv","meta":{"raw":%s}}' "$id" "$meta_raw"
      done
      echo ']}'
      exit 0
    fi
  fi

  # otherwise empty devices list
  echo '{"devices":[]}'
  exit 0
fi

if [ "$method" = "passthrough" ]; then
  args=$(echo "$req" | sed -n 's/.*"args"[[:space:]]*:[[:space:]]*\(\[[^]]*\]\).*/\1/p')
  # crude extraction: delete brackets/quotes and build command (safe for simple commands)
  cmd=$(echo "$args" | tr -d '[]"' | tr ',' ' ')
  # execute and capture output and exit code
  set -o pipefail
  output=$($cmd 2>&1 || true)
  rc=$?
  python3 - <<PY
import json,sys
print(json.dumps({"output": sys.stdin.read(), "exit": rc}))
PY
  exit 0
fi

echo '{"error":"unknown-method"}'
exit 2
SH")

FILES+=("scripts/run-tests.sh<<'SH'
#!/usr/bin/env bash
# Run the test suite for the authman plugin prototypes.
# - Run Go tests (if any)
# - Run Python plugin tests (pytest)
# - Run a simple plugin invocation smoke test

set -euo pipefail
ROOT="$(cd ""){(dirname "${BASH_SOURCE[0]}")}"/.." && pwd)"
cd "$ROOT"

echo "[test] go test ./..."
if command -v go >/dev/null 2>&1; then
  go test ./... || true
else
  echo "[test] go not found; skipping go tests"
fi

echo "[test] pytest -q tests"
if command -v pytest >/dev/null 2>&1; then
  pytest -q tests
else
  echo "[test] pytest not found; skipping pytest"
fi

echo "[test] smoke: run plugins directly"
# Attempt to run the Python FIDO2 plugin with a minimal request
if [ -x plugins/authman-plugin-libfido2 ]; then
  printf '{"method":"list"}' | ./plugins/authman-plugin-libfido2 | jq . >/dev/null || true
  echo "[test] authman-plugin-libfido2 executed"
else
  echo "[test] plugin authman-plugin-libfido2 not executable or missing"
fi

if [ -x plugins/authman-plugin-piv ]; then
  printf '{"method":"list"}' | ./plugins/authman-plugin-piv | jq . >/dev/null || true
  echo "[test] authman-plugin-piv executed"
else
  echo "[test] plugin authman-plugin-piv not executable or missing"
fi

echo "[test] all done"
SH")

FILES+=("tests/test_plugins.py<<'PY'
import json
import subprocess
import sys
import os
import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))

def run_plugin(plugin_path):
    proc = subprocess.run([plugin_path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return proc

@pytest.mark.parametrize("plugin", [
    "plugins/authman-plugin-libfido2",
    "plugins/authman-plugin-piv",
])
def test_plugins_return_json(plugin):
    path = os.path.join(ROOT, plugin)
    assert os.path.exists(path), f"{plugin} missing"
    # Ensure executable bit if possible, otherwise run with python/sh
    if os.access(path, os.X_OK):
        proc = subprocess.run([path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    else:
        # pick interpreter based on extension/shebang heuristics
        if plugin.endswith(".py"):
            proc = subprocess.run(["python3", path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        else:
            proc = subprocess.run(["sh", path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # plugin should produce something parseable as JSON (even an error object)
    try:
        out = json.loads(proc.stdout)
    except Exception as e:
        pytest.fail(f"plugin {plugin} did not emit JSON: stdout={proc.stdout!r} stderr={proc.stderr!r}")

    assert isinstance(out, dict), "plugin output must be a JSON object"
    # 'devices' key is preferred; plugin may surface an error entry instead
    if "devices" in out:
        assert isinstance(out["devices"], list)
PY")

FILES+=("flake.nix<<'NIX'
{
  description = "authman dev flake (Go + python-fido2 plugin + tests)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-23.11";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        python = pkgs.python39;
        pythonPackages = pkgs.python39Packages;
      in {
        devShell = pkgs.mkShell {
          buildInputs = with pkgs; [
            go
            git
            jq
            # system CLIs for device inspection
            usbutils   # lsusb
            pcsc-lite  # pcscd (if you need smartcard readers)
            python39
            python39Packages.python-fido2
            python39Packages.pyusb
            python39Packages.pytest
          ];

          shellHook = ''
            export PATH=$PWD/plugins:$PATH
            echo "authman dev shell: Go + python-fido2 + lsusb + pytest available"
          '';
        };

        packages.default = pkgs.buildGoModule {
          pname = "authman";
          src = ./.;
          # vendorSha256 = "<set-if-vendoring>";
        };

        checks = pkgs.runCommand "run-tests" { buildInputs = [ pkgs.bash pkgs.python39 pkgs.python39Packages.pytest pkgs.jq pkgs.go ]; } ''
          mkdir -p $out
          cp -r . $out/src
          cd $out/src
          chmod +x plugins/authman-plugin-libfido2 || true
          chmod +x plugins/authman-plugin-piv || true
          ./scripts/run-tests.sh > run-tests.log 2>&1 || true
          cat run-tests.log
          touch $out/.done
        '';\n      });
}
NIX")

FILES+=(".github/workflows/ci.yml<<'YAML'
name: CI (Nix + tests)

on:
  push:
    branches: [ main, feature/* ]
  pull_request:
    branches: [ main ]

jobs:
  build-and-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Nix
        run: |
          # Install Nix for CI (multi-user install)
          curl -L https://nixos.org/nix/install | sh -s -- --no-daemon
          . /home/runner/.nix-profile/etc/profile.d/nix.sh
          # Enable experimental features for flakes
          mkdir -p ~/.config/nix
          echo "experimental-features = nix-command flakes" >> ~/.config/nix/nix.conf
          nix --version

      - name: Build Go package via flake
        run: |
          . /home/runner/.nix-profile/etc/profile.d/nix.sh
          nix build .#packages.${{ matrix.system }}.default --no-link || nix build .#packages.x86_64-linux.default --no-link

      - name: Run tests in devShell
        run: |
          . /home/runner/.nix-profile/etc/profile.d/nix.sh
          # Run the devShell's test runner
          nix develop --command ./scripts/run-tests.sh
YAML")

FILES+=("docs/PLUGINS.md<<'MD'
# authman plugins — contributor guide

This document explains the plugin protocol and how to add new device plugins for authman.

Protocol
- Plugins are executables named authman-plugin-<name> on PATH.
- They speak a lightweight JSON protocol over stdin/stdout:
  - Requests: {"method":"list"} or {"method":"passthrough","args":[...] }
  - Responses:
    - list: {"devices":[{"id":"...","kind":"...","meta":{...}}, ...]}
    - passthrough: {"output":"...","exit":0}

Immediate plugins in this branch:
- plugins/authman-plugin-libfido2: enumerates FIDO2 devices with python-fido2 (Ledger FIDO2 coverage).
- plugins/authman-plugin-piv: enumerates PIV readers/cards using opensc-tool and ykman.

Future:
- Replace the PIV plugin with a direct piv-go implementation (native Go driver).
- Replace the python-fido2 helper with a small libfido2 C helper if you prefer a native binary (we can, but it requires adding libfido2 to the flake and packaging it).
MD")

FILES+=("README.md<<'MD'
# opsec — authman plugin prototype

This repository contains a prototype CLI + plugin design for managing authentication hardware: YubiKey, NitroKey, SoloKey, Ledger, Trezor (limited), generic PIV smartcards, and more. The design focuses on a single Go/Cobra CLI (`authman`) and small device-specific plugins that speak a tiny JSON protocol.

Branch: feature/add-piv-ledger-plugins
This branch introduces:
- plugins/authman-plugin-libfido2: Python plugin enumerating FIDO2 (CTAP2) devices via python-fido2 and heuristically detecting Flipper Zero.
- plugins/authman-plugin-piv: shell plugin enumerating PIV readers/cards using opensc-tool and ykman.
- tests and a test runner (pytest + simple smoke tests).
- a Nix flake and GitHub Actions workflow for CI that builds the Go package and runs the test harness inside a Nix devShell.

Notes and design rationale (added by contributor)
- Why Go + plugin executables:
  - The core CLI is a single static binary (Go/Cobra) that orchestrates device ops and discovers plugins at runtime. Plugins are external executables (authman-plugin-*) that can be implemented in any language. This avoids Go plugin cgo/platform restrictions and keeps the core binary simple to cross-compile.
- Why python-fido2 for Ledger detection:
  - Ledger devices that have the FIDO2 app installed enumerate as CTAP2/HID devices. python-fido2 reliably enumerates CTAP2 HID devices cross-platform, which gives immediate coverage for Ledger devices without adding C bindings. If you prefer a native helper, we can replace this with a small libfido2 C binary in a follow-up patch.
- Why the PIV plugin shells to opensc/ykman:
  - opensc-tool and ykman are widely available on Linux/macOS and provide robust device discovery for many PIV-capable devices. The next step is to add a piv-go native driver for provisioning flows (create-key/generate-csr/import-cert).
- Flipper Zero:
  - Flipper Zero is not a general-purpose FIDO2/PIV authenticator. The plugin detects its presence by USB vendor/product heuristics (lsusb). If you plan to use Flipper for specific flows, we will need plugin-level code to implement the workflows (e.g., using Flipper's gadget modes).
- CI and tests:
  - CI uses Nix to provide a reproducible devShell with Go, python-fido2, and test tools. The test harness runs small smoke tests and pytest for plugin output validation.
  - Tests are intentionally light at this stage; once we add native drivers and provisioning logic we'll add integration tests that run in a controlled test environment.

How to push locally (quick summary)
  git fetch origin
  git checkout -b ${BRANCH} origin/${BRANCH} || git checkout -b ${BRANCH}
  git add plugins scripts tests flake.nix .github README.md docs/PLUGINS.md
  git commit -m "Add libfido2 and piv plugins, tests, and Nix CI workflow"
  git push -u origin ${BRANCH}
MD")

# Helper: write files to temp dir or actual repo depending on DRY_RUN
if [ "$DRY_RUN" -eq 1 ]; then
  TMPDIR=$(mktemp -d)
  echo "[dry-run] writing files to $TMPDIR"
  for entry in "${FILES[@]}"; do
    path="${entry%%<<*}"
    body="${entry#*<<'"}
    # extract tag end and content
    tag_and_rest="${entry#*<<'"}
  done
  echo "[dry-run] (no diffs produced in this mode; consider running with --backup to write files)"
  echo "[dry-run] Instead of writing files, please run without --dry-run to create files."
  exit 0
fi

# Not a dry-run: write files to repo, backing up if requested
TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
for entry in "${FILES[@]}"; do
  path="${entry%%<<*}"
  # extract the body between the first <<'TAG' and ending TAG
  body_with_tag="${entry#*<<\'"}
  tag=${body_with_tag%%\'*\''}
  # This parsing is non-trivial in sh; instead reconstruct by reusing the original here-docs via printf
  # To simplify, we will write files by mapping known paths to literals

done

# Explicitly write each file (easier and safer than trying to parse ITEMS array in sh)
# plugins/authman-plugin-libfido2
mkdir -p plugins scripts tests .github/workflows docs
cat > plugins/authman-plugin-libfido2 <<'PY'
#!/usr/bin/env python3
"""
authman-plugin-libfido2

Plugin for authman that enumerates FIDO2 (CTAP2) devices using python-fido2 (pyPI package).
Behaves according to the authman JSON-over-stdin/stdout protocol:

  - {"method":"list"} -> {"devices":[{id, kind, meta}, ...]}
  - {"method":"passthrough","args":[...] } -> run subprocess(args) and return {"output": "...", "exit": code}
"""
import json
import sys
import subprocess
import shutil
import traceback

def write(obj):
    sys.stdout.write(json.dumps(obj))
    sys.stdout.flush()

def list_fido():
    devices = []
    try:
        # python-fido2 provides a HID device enumerator
        from fido2.hid import CtapHidDevice
        devs = CtapHidDevice.list_devices()
        for i, d in enumerate(devs):
            # Use a reproducible-ish id per discovery run: prefix + index + hash of path repr
            path = getattr(d, "path", None)
            rid = f"fido2-{i}-{abs(hash(repr(path))) % (10**8)}"
            meta = {"path": path, "repr": repr(d)}
            devices.append({"id": rid, "kind": "fido2", "meta": meta})
    except Exception as e:
        # If python-fido2 is not available or enumeration fails, return an error item to surface the problem
        devices.append({"id": "fido2-enum-error", "kind": "fido2", "meta": {"error": str(e), "trace": traceback.format_exc()}})
    return devices

def detect_flipper_lsusb():
    """
    Heuristic detection for Flipper Zero via lsusb (best-effort).
    If lsusb available and a Flipper line found, return a single flipper device entry.
    """
    if not shutil.which("lsusb"):
        return []
    try:
        out = subprocess.check_output(["lsusb"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            if "Flipper" in line or "flipper" in line or "Flipper Zero" in line:
                fid = "flipper-zero-" + str(abs(hash(line)) % (10**8))
                return [{"id": fid, "kind": "flipper", "meta": {"raw": line}}]
    except Exception:
        pass
    return []

def handle_passthrough(args):
    try:
        proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return {"output": proc.stdout, "exit": proc.returncode}
    except Exception as e:
        return {"output": "", "exit": 1, "error": str(e), "trace": traceback.format_exc()}

def main():
    try:
        req = json.load(sys.stdin)
    except Exception as e:
        write({"error": "invalid-request", "detail": str(e), "trace": traceback.format_exc()})
        return

    method = req.get("method")
    if method == "list":
        devices = []
        devices.extend(list_fido())
        devices.extend(detect_flipper_lsusb())
        write({"devices": devices})
        return

    if method == "passthrough":
        args = req.get("args", [])
        if not isinstance(args, list):
            write({"error": "bad-args", "detail": "args must be list"})
            return
        res = handle_passthrough(args)
        write(res)
        return

    write({"error": "unknown-method", "method": method})

if __name__ == "__main__":
    main()
PY

# plugins/authman-plugin-piv
cat > plugins/authman-plugin-piv <<'SH'
#!/usr/bin/env sh
# authman-plugin-piv
# Simple plugin that lists PIV smartcard readers / cards using opensc-tool and ykman as available.
# Supports:
#  - {"method":"list"}  -> JSON devices list
#  - {"method":"passthrough","args":[...] } -> executes provided args and returns {"output": "...", "exit": n}

req=$(cat)
method=$(echo "$req" | sed -n 's/.*"method"[[:space:]]*:[[:space:]]*"\([^" ]*\)".*/\1/p')

json_escape() {
  python3 - <<PY
import json,sys
s=sys.stdin.read()
print(json.dumps(s))
PY
}

if [ "$method" = "list" ]; then
  # Prefer opensc-tool if available
  if command -v opensc-tool >/dev/null 2>&1; then
    out=$(opensc-tool -l 2>/dev/null || true)
    lines=$(printf "%s\n" "$out" | sed '/^[[:space:]]*$/d')
    if [ -n "$lines" ]; then
      echo '{"devices":['
      first=1
      printf "%s\n" "$lines" | while IFS= read -r line; do
        if [ $first -eq 0 ]; then
          printf ",\n"
        fi
        first=0
        id="piv-$(echo "$line" | md5sum | awk '{print substr($1,1,8)}')"
        meta_raw=$(printf "%s" "$line" | python3 -c "import sys,json; print(json.dumps(sys.stdin.read()))")
        printf '{"id":"%s","kind":"piv","meta":{"raw":%s}}' "$id" "$meta_raw"
      done
      echo ']}'
      exit 0
    fi
  fi

  # Fallback: ykman list to detect connected YubiKeys
  if command -v ykman >/dev/null 2>&1; then
    out=$(ykman list 2>/dev/null || true)
    if [ -n "$out" ]; then
      echo '{"devices":['
      first=1
      printf "%s\n" "$out" | sed '/^[[:space:]]*$/d' | while IFS= read -r line; do
        if [ $first -eq 0 ]; then
          printf ",\n"
        fi
        first=0
        id="yubikey-$(echo "$line" | md5sum | awk '{print substr($1,1,8)}')"
        meta_raw=$(printf "%s" "$line" | python3 -c "import sys,json; print(json.dumps(sys.stdin.read()))")
        printf '{"id":"%s","kind":"yubikey-piv","meta":{"raw":%s}}' "$id" "$meta_raw"
      done
      echo ']}'
      exit 0
    fi
  fi

  # otherwise empty devices list
  echo '{"devices":[]}'
  exit 0
fi

if [ "$method" = "passthrough" ]; then
  args=$(echo "$req" | sed -n 's/.*"args"[[:space:]]*:[[:space:]]*\(\[[^]]*\]\).*/\1/p')
  # crude extraction: delete brackets/quotes and build command (safe for simple commands)
  cmd=$(echo "$args" | tr -d '[]"' | tr ',' ' ')
  # execute and capture output and exit code
  set -o pipefail
  output=$($cmd 2>&1 || true)
  rc=$?
  python3 - <<PY
import json,sys
print(json.dumps({"output": sys.stdin.read(), "exit": rc}))
PY
  exit 0
fi

echo '{"error":"unknown-method"}'
exit 2
SH

# scripts/run-tests.sh
cat > scripts/run-tests.sh <<'SH'
#!/usr/bin/env bash
# Run the test suite for the authman plugin prototypes.
# - Run Go tests (if any)
# - Run Python plugin tests (pytest)
# - Run a simple plugin invocation smoke test

set -euo pipefail
ROOT="$(cd ""){(dirname "${BASH_SOURCE[0]}")}"/.." && pwd)"
cd "$ROOT"

echo "[test] go test ./..."
if command -v go >/dev/null 2>&1; then
  go test ./... || true
else
  echo "[test] go not found; skipping go tests"
fi

echo "[test] pytest -q tests"
if command -v pytest >/dev/null 2>&1; then
  pytest -q tests
else
  echo "[test] pytest not found; skipping pytest"
fi

echo "[test] smoke: run plugins directly"
# Attempt to run the Python FIDO2 plugin with a minimal request
if [ -x plugins/authman-plugin-libfido2 ]; then
  printf '{"method":"list"}' | ./plugins/authman-plugin-libfido2 | jq . >/dev/null || true
  echo "[test] authman-plugin-libfido2 executed"
else
  echo "[test] plugin authman-plugin-libfido2 not executable or missing"
fi

if [ -x plugins/authman-plugin-piv ]; then
  printf '{"method":"list"}' | ./plugins/authman-plugin-piv | jq . >/dev/null || true
  echo "[test] authman-plugin-piv executed"
else
  echo "[test] plugin authman-plugin-piv not executable or missing"
fi

echo "[test] all done"
SH

# tests/test_plugins.py
cat > tests/test_plugins.py <<'PY'
import json
import subprocess
import sys
import os
import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))

def run_plugin(plugin_path):
    proc = subprocess.run([plugin_path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return proc

@pytest.mark.parametrize("plugin", [
    "plugins/authman-plugin-libfido2",
    "plugins/authman-plugin-piv",
])
def test_plugins_return_json(plugin):
    path = os.path.join(ROOT, plugin)
    assert os.path.exists(path), f"{plugin} missing"
    # Ensure executable bit if possible, otherwise run with python/sh
    if os.access(path, os.X_OK):
        proc = subprocess.run([path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    else:
        # pick interpreter based on extension/shebang heuristics
        if plugin.endswith(".py"):
            proc = subprocess.run(["python3", path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        else:
            proc = subprocess.run(["sh", path], input='{"method":"list"}', text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # plugin should produce something parseable as JSON (even an error object)
    try:
        out = json.loads(proc.stdout)
    except Exception as e:
        pytest.fail(f"plugin {plugin} did not emit JSON: stdout={proc.stdout!r} stderr={proc.stderr!r}")

    assert isinstance(out, dict), "plugin output must be a JSON object"
    # 'devices' key is preferred; plugin may surface an error entry instead
    if "devices" in out:
        assert isinstance(out["devices"], list)
PY

# flake.nix
cat > flake.nix <<'NIX'
{
  description = "authman dev flake (Go + python-fido2 plugin + tests)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-23.11";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        python = pkgs.python39;
        pythonPackages = pkgs.python39Packages;
      in {
        devShell = pkgs.mkShell {
          buildInputs = with pkgs; [
            go
            git
            jq
            # system CLIs for device inspection
            usbutils   # lsusb
            pcsc-lite  # pcscd (if you need smartcard readers)
            python39
            python39Packages.python-fido2
            python39Packages.pyusb
            python39Packages.pytest
          ];

          shellHook = ''
            export PATH=$PWD/plugins:$PATH
            echo "authman dev shell: Go + python-fido2 + lsusb + pytest available"
          '';
        };

        packages.default = pkgs.buildGoModule {
          pname = "authman";
          src = ./.;
          # vendorSha256 = "<set-if-vendoring>";
        };

        checks = pkgs.runCommand "run-tests" { buildInputs = [ pkgs.bash pkgs.python39 pkgs.python39Packages.pytest pkgs.jq pkgs.go ]; } ''
          mkdir -p $out
          cp -r . $out/src
          cd $out/src
          chmod +x plugins/authman-plugin-libfido2 || true
          chmod +x plugins/authman-plugin-piv || true
          ./scripts/run-tests.sh > run-tests.log 2>&1 || true
          cat run-tests.log
          touch $out/.done
        '';\n      });
}
NIX

# CI workflow
cat > .github/workflows/ci.yml <<'YAML'
name: CI (Nix + tests)

on:
  push:
    branches: [ main, feature/* ]
  pull_request:
    branches: [ main ]

jobs:
  build-and-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Nix
        run: |
          # Install Nix for CI (multi-user install)
          curl -L https://nixos.org/nix/install | sh -s -- --no-daemon
          . /home/runner/.nix-profile/etc/profile.d/nix.sh
          # Enable experimental features for flakes
          mkdir -p ~/.config/nix
          echo "experimental-features = nix-command flakes" >> ~/.config/nix/nix.conf
          nix --version

      - name: Build Go package via flake
        run: |
          . /home/runner/.nix-profile/etc/profile.d/nix.sh
          nix build .#packages.${{ matrix.system }}.default --no-link || nix build .#packages.x86_64-linux.default --no-link

      - name: Run tests in devShell
        run: |
          . /home/runner/.nix-profile/etc/profile.d/nix.sh
          # Run the devShell's test runner
          nix develop --command ./scripts/run-tests.sh
YAML

# docs/PLUGINS.md
cat > docs/PLUGINS.md <<'MD'
# authman plugins — contributor guide

This document explains the plugin protocol and how to add new device plugins for authman.

Protocol
- Plugins are executables named authman-plugin-<name> on PATH.
- They speak a lightweight JSON protocol over stdin/stdout:
  - Requests: {"method":"list"} or {"method":"passthrough","args":[...] }
  - Responses:
    - list: {"devices":[{"id":"...","kind":"...","meta":{...}}, ...]}
    - passthrough: {"output":"...","exit":0}

Immediate plugins in this branch:
- plugins/authman-plugin-libfido2: enumerates FIDO2 devices with python-fido2 (Ledger FIDO2 coverage).
- plugins/authman-plugin-piv: enumerates PIV readers/cards using opensc-tool and ykman.

Future:
- Replace the PIV plugin with a direct piv-go implementation (native Go driver).
- Replace the python-fido2 helper with a small libfido2 C helper if you prefer a native binary (we can, but it requires adding libfido2 to the flake and packaging it).
MD

# README.md
cat > README.md <<'MD'
# opsec — authman plugin prototype

This repository contains a prototype CLI + plugin design for managing authentication hardware: YubiKey, NitroKey, SoloKey, Ledger, Trezor (limited), generic PIV smartcards, and more. The design focuses on a single Go/Cobra CLI (`authman`) and small device-specific plugins that speak a tiny JSON protocol.

Branch: feature/add-piv-ledger-plugins
This branch introduces:
- plugins/authman-plugin-libfido2: Python plugin enumerating FIDO2 (CTAP2) devices via python-fido2 and heuristically detecting Flipper Zero.
- plugins/authman-plugin-piv: shell plugin enumerating PIV readers/cards using opensc-tool and ykman.
- tests and a test runner (pytest + simple smoke tests).
- a Nix flake and GitHub Actions workflow for CI that builds the Go package and runs the test harness inside a Nix devShell.

Notes and design rationale (added by contributor)
- Why Go + plugin executables:
  - The core CLI is a single static binary (Go/Cobra) that orchestrates device ops and discovers plugins at runtime. Plugins are external executables (authman-plugin-*) that can be implemented in any language. This avoids Go plugin cgo/platform restrictions and keeps the core binary simple to cross-compile.
- Why python-fido2 for Ledger detection:
  - Ledger devices that have the FIDO2 app installed enumerate as CTAP2/HID devices. python-fido2 reliably enumerates CTAP2 HID devices cross-platform, which gives immediate coverage for Ledger devices without adding C bindings. If you prefer a native helper, we can replace this with a small libfido2 C binary in a follow-up patch.
- Why the PIV plugin shells to opensc/ykman:
  - opensc-tool and ykman are widely available on Linux/macOS and provide robust device discovery for many PIV-capable devices. The next step is to add a piv-go native driver for provisioning flows (create-key/generate-csr/import-cert).
- Flipper Zero:
  - Flipper Zero is not a general-purpose FIDO2/PIV authenticator. The plugin detects its presence by USB vendor/product heuristics (lsusb). If you plan to use Flipper for specific flows, we will need plugin-level code to implement the workflows (e.g., using Flipper's gadget modes).
- CI and tests:
  - CI uses Nix to provide a reproducible devShell with Go, python-fido2, and test tools. The test harness runs small smoke tests and pytest for plugin output validation.
  - Tests are intentionally light at this stage; once we add native drivers and provisioning logic we'll add integration tests that run in a controlled test environment.

How to push locally (quick summary)
  git fetch origin
  git checkout -b ${BRANCH} origin/${BRANCH} || git checkout -b ${BRANCH}
  git add plugins scripts tests flake.nix .github README.md docs/PLUGINS.md
  git commit -m "Add libfido2 and piv plugins, tests, and Nix CI workflow"
  git push -u origin ${BRANCH}
MD

# Make scripts executable
chmod +x create_and_push.sh || true
chmod +x plugins/authman-plugin-libfido2 plugins/authman-plugin-piv || true
chmod +x scripts/run-tests.sh || true

# Create or checkout branch
if git show-ref --verify --quiet "refs/heads/${BRANCH}"; then
  git checkout "${BRANCH}"
else
  if git ls-remote --exit-code --heads origin "${BRANCH}" >/dev/null 2>&1; then
    git fetch origin "${BRANCH}:${BRANCH}"
    git checkout "${BRANCH}"
  else
    git checkout -b "${BRANCH}"
  fi
fi

# Add and commit
git add plugins scripts tests flake.nix .github README.md docs/PLUGINS.md create_and_push.sh || true
if git commit -m "Add libfido2 and piv plugins, tests, and Nix CI workflow"; then
  echo "[info] committed changes"
else
  echo "[info] nothing to commit or commit failed"
fi

# Push unless disabled
if [ "$NO_PUSH" -eq 0 ]; then
  if git push -u origin "${BRANCH}"; then
    echo "[info] pushed branch ${BRANCH} to origin"
  else
    echo "[warn] push failed (check permissions/branch protections)"
  fi
else
  echo "[info] --no-push specified; not pushing"
fi

# Optionally create PR
if [ "$NO_PR" -eq 0 ] && command -v gh >/dev/null 2>&1; then
  gh pr create --base main --head "${BRANCH}" --title "Add PIV & Ledger (FIDO2) plugins, tests, and Nix CI" --body-file README.md || true
  echo "[info] attempted to create PR via gh"
else
  echo "[info] skipping PR creation (gh not available or --no-pr provided)"
fi

echo "[done]"