#!/usr/bin/env bash
set -Eeuo pipefail

REPO_URL="https://github.com/NayemCipherX/cyber-security-project.git"
INSTALL_DIR="${STARSHIELD_DIR:-$HOME/STAR-SHIELD-AI}"
MODEL_REPO="${HF_MODEL_REPO:-naimul915/cybershield-ai-model}"
MODEL_FILE="${HF_MODEL_FILENAME:-cybershield_rf_public.joblib}"

say() { printf '\n[STAR SHIELD AI] %s\n' "$*"; }
fail() { printf '\n[ERROR] %s\n' "$*" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || fail "Python 3 is required. Install python3 and python3-venv first."
command -v git >/dev/null 2>&1 || fail "Git is required. Install git first."

if [ ! -d "$INSTALL_DIR/.git" ]; then
  if [ -e "$INSTALL_DIR" ]; then
    fail "$INSTALL_DIR already exists but is not a Git checkout. Choose another path with STARSHIELD_DIR=/path or move that folder safely."
  fi
  say "Downloading STAR SHIELD AI source..."
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
else
  say "Updating existing STAR SHIELD AI checkout..."
  git -C "$INSTALL_DIR" pull --ff-only
fi

cd "$INSTALL_DIR"

if ! python3 -m venv .venv; then
  fail "Could not create a Python virtual environment. On Kali/Ubuntu run: sudo apt update && sudo apt install -y python3-venv python3-dev build-essential"
fi

say "Creating isolated Python environment..."
.venv/bin/python -m pip install --upgrade pip

say "Installing API, sensor, and CLI dependencies..."
.venv/bin/python -m pip install -r backend/requirements.txt
.venv/bin/python -m pip install -r sensor/requirements.txt

say "Downloading the published offline AI model..."
mkdir -p backend/models
if [ ! -s "backend/models/$MODEL_FILE" ]; then
  .venv/bin/python - "$MODEL_REPO" "$MODEL_FILE" <<'PY'
import sys
from pathlib import Path
from shutil import copy2
from huggingface_hub import hf_hub_download

repo_id, filename = sys.argv[1], sys.argv[2]
source = hf_hub_download(repo_id=repo_id, filename=filename)
target = Path("backend/models") / filename
copy2(source, target)
print(f"Model installed: {target} ({target.stat().st_size:,} bytes)")
PY
else
  say "Existing model found; leaving it unchanged."
fi

mkdir -p "$HOME/.local/bin"
WRAPPER="$HOME/.local/bin/starshield"
if [ ! -e "$WRAPPER" ]; then
  cat > "$WRAPPER" <<EOF
#!/usr/bin/env bash
exec "$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/cli/starshield.py" "\$@"
EOF
  chmod +x "$WRAPPER"
  say "Installed command: $WRAPPER"
else
  say "$WRAPPER already exists; leaving it unchanged to avoid overwriting another command."
fi

# Make the user-local command directory available in future login shells.
PROFILE="$HOME/.profile"
if [ -f "$PROFILE" ] && ! grep -Fq '$HOME/.local/bin' "$PROFILE"; then
  printf '\n# STAR SHIELD AI CLI\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$PROFILE"
fi

say "Checking the local model file..."
.venv/bin/python - "$MODEL_FILE" <<'PY'
import sys
from pathlib import Path
import joblib

path = Path("backend/models") / sys.argv[1]
model = joblib.load(path)
features = list(getattr(model, "feature_names_in_", []))
classes = list(getattr(model, "classes_", []))
if len(features) != 39:
    raise SystemExit(f"Expected 39 features, found {len(features)}. Model/schema mismatch.")
print(f"Model OK: {len(features)} features, {len(classes)} classes")
PY

say "Installation complete."
printf '\nProject folder: %s\n' "$INSTALL_DIR"
printf 'CLI:            %s\n' "$INSTALL_DIR/.venv/bin/python $INSTALL_DIR/cli/starshield.py doctor"
printf 'Offline sensor: sudo %s/.venv/bin/python %s/sensor/capture.py --interface <INTERFACE> --window 10 --mode local\n' "$INSTALL_DIR" "$INSTALL_DIR"
printf 'Local dashboard: %s/.venv/bin/python %s/cli/starshield.py local-dashboard\n' "$INSTALL_DIR" "$INSTALL_DIR"
printf '\nIf "starshield" is not found in this terminal, run: export PATH="$HOME/.local/bin:$PATH"\n'
