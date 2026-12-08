# Self-Hosted OCI Always Free Ubuntu Ampere Provisioner (v2)

Hardened, self-owned repository locked strictly to **Oracle Cloud Always Free Ampere (`VM.Standard.A1.Flex`)** running **Canonical Ubuntu** (`24.04` or `22.04` ARM64).

## Locked Specification & Fallback Logic
1. **Architecture / Shape:** Locked to `VM.Standard.A1.Flex` (Ampere ARM64 only — AMD/Intel shapes cannot be launched).
2. **Operating System:** Locked to **Canonical Ubuntu** (`24.04` default, or `22.04` ARM64 `aarch64` only). Default SSH user is `ubuntu`.
3. **Primary Size:** Tries **2 OCPU + 12 GB RAM** first.
4. **Automatic Fallback:** If 2 OCPU / 12 GB is out of capacity or hits a limit, immediately tries **1 OCPU + 6 GB RAM** on the same attempt.
5. **Multi-AD Scan:** Rotates through all Availability Domains in your home region on every cycle.

## Setup Instructions

1. **Create a brand-new repository** on your GitHub account and upload all files from this archive.
2. **Create an OCI VCN with Internet Connectivity** in Oracle Cloud Console (`Networking -> Virtual Cloud Networks -> Start VCN Wizard`).
3. **Generate an OCI API Key** (`Profile -> User Settings -> API Keys -> Add API Key`) and download the `.pem` private key.
4. **Generate an SSH Key Pair** locally:
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/oci_ubuntu_ampere
   ```
5. **Add Repository Secrets** (`Settings -> Secrets and variables -> Actions -> Secrets`):
   - `OCI_USER_OCID`
   - `OCI_TENANCY_OCID`
   - `OCI_FINGERPRINT`
   - `OCI_PRIVATE_KEY` (full contents of your `.pem` file)
   - `SSH_PUBLIC_KEY` (contents of `oci_ubuntu_ampere.pub`)
   - *Email alerts (optional):* `SMTP_USER`, `SMTP_PASS` (Gmail App Password), `EMAIL_TO`
   - *Telegram alerts (optional):* `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`
6. **Optional Variables** (`Settings -> Secrets and variables -> Actions -> Variables`):
   - `OCI_REGION` (default: `ap-mumbai-1`)
   - `OS_VERSION` (`24.04` default, or `22.04`)
   - `BOOT_VOLUME_GB` (default: `100`, allowed range `50`–`200`)
7. **Run the Workflow:** Open **Actions -> OCI Always Free Ubuntu Ampere Provisioner -> Run workflow**. Once launched, you will receive the public IP and SSH command privately, and the workflow will disable itself.
