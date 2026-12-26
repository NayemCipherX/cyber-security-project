# Install STAR SHIELD AI on Kali Linux / Ubuntu

## One-command install

Run this in a terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/NayemCipherX/cyber-security-project/main/install.sh | bash
```

The installer:
- clones the public GitHub repository into `~/STAR-SHIELD-AI`;
- creates an isolated Python virtual environment;
- installs backend and sensor dependencies;
- downloads the published 39-feature Random Forest model from Hugging Face;
- validates the downloaded model schema;
- adds the `starshield` CLI command when that command name is available.

If you already have a folder at that location, the installer will stop rather than overwrite it. To choose another location:

```bash
curl -fsSL https://raw.githubusercontent.com/NayemCipherX/cyber-security-project/main/install.sh | STARSHIELD_DIR="$HOME/my-starshield" bash
```

## First checks

```bash
starshield doctor
starshield stats
starshield local-events
```

If the `starshield` command is not on PATH, use:

```bash
~/STAR-SHIELD-AI/.venv/bin/python ~/STAR-SHIELD-AI/cli/starshield.py doctor
```

## Start offline monitoring

Find your interface:

```bash
ip -br link
```

Then run (replace `eth0` with your authorized interface):

```bash
cd ~/STAR-SHIELD-AI
sudo .venv/bin/python sensor/capture.py --interface eth0 --window 10 --mode local
```

The local mode runs inference on the machine and stores prediction metadata in `data/starshield_local.db`. It does not upload packet features to the API.

## Open the local dashboard

In a second terminal:

```bash
cd ~/STAR-SHIELD-AI
.venv/bin/python cli/starshield.py local-dashboard
```

Open http://127.0.0.1:8765 while the command is running.

## Important

- Use only networks you own or are explicitly authorized to monitor.
- The model is experimental; predictions need analyst verification.
- The installer downloads and loads a trusted project model artifact. Only use the official repository and model source.
- The hosted demo API is shared and unauthenticated. Do not send production/customer data to it.
- Prevention features are simulation-only; the software does not automatically change firewall rules.
