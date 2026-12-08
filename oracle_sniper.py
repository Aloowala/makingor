"""
Self-Hosted OCI Always Free Ampere A1 + Ubuntu Provisioner (Hardened v2)

Locked exclusively to:
- Shape: VM.Standard.A1.Flex (Ampere ARM64 only)
- OS: Canonical Ubuntu (Ubuntu 24.04 / 22.04 ARM64 only)
- Sizes: Tries 2 OCPU / 12 GB RAM first; falls back to 1 OCPU / 6 GB RAM

Security & Privacy Protections:
1. Strict log redaction (OCIDs, IPv4/IPv6, emails, fingerprints, keys, URLs, bot tokens)
   plus GitHub Actions runtime secret masking (::add-mask::).
2. Hard-locked shape, OS, and Always Free resource caps so paid shapes/images cannot
   be requested accidentally.
3. Enforced TLS certificate verification (ssl.create_default_context()) for SMTP/Telegram.
4. Strict SSH public key and PEM private key validation.
"""

import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

import oci

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"

# --------------------------------------------------------------------------- #
# Hard-Locked Always Free Ampere + Ubuntu Policy
# --------------------------------------------------------------------------- #

LOCKED_SHAPE = "VM.Standard.A1.Flex"
LOCKED_OS_NAME = "Canonical Ubuntu"
ALLOWED_UBUNTU_VERSIONS = ("24.04", "22.04")
ALLOWED_SHAPE_CONFIGS = [(2.0, 12.0), (1.0, 6.0)]  # Primary: 2 OCPU/12GB, Fallback: 1 OCPU/6GB

# --------------------------------------------------------------------------- #
# 1. Strict Log Redaction & GitHub Masking
# --------------------------------------------------------------------------- #

_SENSITIVE_RUNTIME_VALUES = set()

_REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "[REDACTED_OCID]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IPV4]"),
    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"), "[REDACTED_IPV6]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b[A-Za-z0-9]{4}:[A-Z]{2}-[A-Z]+-\d-(AD-\d)\b"), r"****:\1"),
    (re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.I), "[REDACTED_FINGERPRINT]"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"https?://\S+"), "[REDACTED_URL]"),
    (re.compile(r"bot\d+:[A-Za-z0-9_-]+"), "[REDACTED_BOT_TOKEN]"),
]


def register_secret(value):
    """Track dynamic runtime values so they are masked in GitHub and stripped from logs."""
    if not value:
        return
    val = str(value).strip()
    if len(val) >= 4:
        _SENSITIVE_RUNTIME_VALUES.add(val)
        if IN_GITHUB:
            print(f"::add-mask::{val}", flush=True)


def redact(text):
    out = str(text)
    for secret in sorted(_SENSITIVE_RUNTIME_VALUES, key=len, reverse=True):
        if secret in out:
            out = out.replace(secret, "[REDACTED]")
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}] {redact(msg)}", flush=True)


def fail(msg):
    log(f"ERROR: {msg}")
    sys.exit(1)


def describe_error(err):
    """Return a sanitized summary of an OCI ServiceError without leaking OCIDs or URLs."""
    return redact(f"HTTP {err.status} {err.code}: {err.message}")


# --------------------------------------------------------------------------- #
# 2. Environment & Validation
# --------------------------------------------------------------------------- #


def env(name, default=None, required=False, is_secret=False):
    value = os.environ.get(name, "").strip()
    if not value:
        if required:
            fail(f"Missing required environment variable: {name}")
        return default
    if is_secret:
        register_secret(value)
    return value


def validate_inputs(private_key, ssh_public_key):
    if "BEGIN" not in private_key or "PRIVATE KEY" not in private_key:
        fail("OCI_PRIVATE_KEY does not appear to be a valid PEM private key.")
    if "PRIVATE KEY" in ssh_public_key:
        fail("SSH_PUBLIC_KEY contains a private key! Use your .pub file only.")
    if not ssh_public_key.startswith(("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-")):
        fail("SSH_PUBLIC_KEY must start with 'ssh-rsa ', 'ssh-ed25519 ', or 'ecdsa-sha2-'.")


TENANCY = env("OCI_TENANCY_OCID", required=True, is_secret=True)
OCI_PRIVATE_KEY = env("OCI_PRIVATE_KEY", required=True, is_secret=True)
SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True, is_secret=True)
validate_inputs(OCI_PRIVATE_KEY, SSH_PUBLIC_KEY)

OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True, is_secret=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True, is_secret=True),
    "key_content": OCI_PRIVATE_KEY,
    "region": env("OCI_REGION", "ap-mumbai-1"),
}
key_passphrase = env("OCI_KEY_PASSPHRASE", is_secret=True)
if key_passphrase:
    OCI_CONFIG["pass_phrase"] = key_passphrase

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY, is_secret=True)
SUBNET_OCID = env("OCI_SUBNET_OCID", is_secret=True)
IMAGE_OCID = env("OCI_IMAGE_OCID", is_secret=True)
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN", is_secret=True)

OS_VERSION = env("OS_VERSION", "24.04")
if OS_VERSION not in ALLOWED_UBUNTU_VERSIONS:
    fail(f"OS_VERSION must be one of {ALLOWED_UBUNTU_VERSIONS} (Canonical Ubuntu only).")

BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))
if not (50 <= BOOT_VOLUME_GB <= 200):
    fail("BOOT_VOLUME_GB must be between 50 and 200 to stay within OCI Always Free storage limits.")

DISPLAY_NAME = env("DISPLAY_NAME", "ubuntu-ampere-free")

RETRY_INTERVAL = max(15, int(env("RETRY_INTERVAL_SECONDS", "60")))
RUN_MINUTES = min(30.0, max(1.0, float(env("RUN_MINUTES", "25"))))

# Notification settings (SMTP and/or Telegram)
SMTP_HOST = env("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))
SMTP_USER = env("SMTP_USER", is_secret=True)
SMTP_PASS = env("SMTP_PASS", is_secret=True)
EMAIL_TO = env("EMAIL_TO", SMTP_USER, is_secret=True)

TELEGRAM_BOT_TOKEN = env("TELEGRAM_BOT_TOKEN", is_secret=True)
TELEGRAM_CHAT_ID = env("TELEGRAM_CHAT_ID", is_secret=True)

NO_RETRY = oci.retry.NoneRetryStrategy()

# --------------------------------------------------------------------------- #
# 3. Notifications & GitHub Output
# --------------------------------------------------------------------------- #


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def send_telegram(text):
    if not (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID):
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = json.dumps({"chat_id": TELEGRAM_CHAT_ID, "text": text}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, context=context, timeout=20) as resp:
            if 200 <= resp.status < 300:
                log("Telegram alert delivered.")
                return True
    except Exception as exc:
        log(f"Telegram alert failed: {type(exc).__name__}")
    return False


def send_email(subject, body):
    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = EMAIL_TO
    msg.set_content(body)
    context = ssl.create_default_context()
    try:
        if SMTP_PORT == 465:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=context, timeout=30) as s:
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as s:
                s.ehlo()
                s.starttls(context=context)
                s.ehlo()
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        log("Email alert delivered.")
        return True
    except Exception as exc:
        log(f"Email alert failed: {type(exc).__name__}")
        return False


def notify(subject, body):
    sent_email = send_email(subject, body)
    sent_tg = send_telegram(f"{subject}\n\n{body}")
    if not (sent_email or sent_tg):
        log("No notification channel delivered a message (check SMTP or Telegram secrets).")


# --------------------------------------------------------------------------- #
# 4. OCI Discovery & Provisioning (Ampere A1 + Ubuntu Only)
# --------------------------------------------------------------------------- #


def is_capacity_error(err):
    combined = f"{err.code} {err.message}".lower()
    return "capacity" in combined or "out of host capacity" in combined


def find_existing_instance(compute):
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT, display_name=DISPLAY_NAME
    ).data
    for inst in instances:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            register_secret(inst.id)
            return inst
    return None


def pick_availability_domains(identity):
    if AVAILABILITY_DOMAIN:
        return [AVAILABILITY_DOMAIN]
    ads = identity.list_availability_domains(compartment_id=TENANCY).data
    if not ads:
        fail("No availability domains found - verify region and API credentials.")
    ad_names = []
    for ad in ads:
        register_secret(ad.name)
        ad_names.append(ad.name)
    return ad_names


def has_internet_route(network, route_table_id):
    try:
        rules = network.get_route_table(route_table_id).data.route_rules or []
    except oci.exceptions.ServiceError:
        return False
    return any(
        r.network_entity_id
        and r.network_entity_id.startswith("ocid1.internetgateway")
        and r.destination == "0.0.0.0/0"
        for r in rules
    )


def pick_subnet(network):
    if SUBNET_OCID:
        return SUBNET_OCID
    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets, compartment_id=COMPARTMENT, lifecycle_state="AVAILABLE"
    ).data
    public = [s for s in subnets if not s.prohibit_public_ip_on_vnic]
    usable = [s for s in public if has_internet_route(network, s.route_table_id)]
    if not usable:
        fail(
            "No internet-connected public subnet found. Create a VCN via OCI Console -> "
            "Networking -> Virtual Cloud Networks -> Start VCN Wizard -> Create VCN with Internet Connectivity."
        )
    register_secret(usable[0].id)
    log(f"Found {len(usable)} internet-connected public subnet(s).")
    return usable[0].id


def pick_ubuntu_arm_image(compute):
    """Select only an official Canonical Ubuntu ARM64 image compatible with VM.Standard.A1.Flex."""
    if IMAGE_OCID:
        img = compute.get_image(IMAGE_OCID).data
        if "ubuntu" not in (img.operating_system or "").lower():
            fail("Provided OCI_IMAGE_OCID is not a Canonical Ubuntu image.")
        if "aarch64" not in (img.display_name or "").lower() and "arm" not in (img.display_name or "").lower():
            fail("Provided OCI_IMAGE_OCID does not appear to be an Ampere ARM64 image.")
        log(f"Verified custom Ubuntu ARM image: {img.display_name}")
        return img.id

    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=LOCKED_OS_NAME,
        operating_system_version=OS_VERSION,
        shape=LOCKED_SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data

    # Enforce ARM64 (aarch64) Ubuntu images and exclude GPU/minimal variants if standard exists
    arm_ubuntu = [
        i for i in images
        if "ubuntu" in (i.operating_system or "").lower()
        and ("aarch64" in (i.display_name or "").lower() or "arm" in (i.display_name or "").lower())
        and "gpu" not in (i.display_name or "").lower()
    ]
    preferred = [i for i in arm_ubuntu if "minimal" not in (i.display_name or "").lower()]
    chosen = (preferred or arm_ubuntu or [None])[0]
    if chosen is None:
        fail(f"No Canonical Ubuntu {OS_VERSION} Ampere ARM64 image found for {LOCKED_SHAPE}.")
    log(f"Selected Ubuntu Ampere image: {chosen.display_name}")
    return chosen.id


def public_ip_of(compute, network, instance_id):
    atts = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT, instance_id=instance_id
    ).data
    for att in atts:
        if att.lifecycle_state == "ATTACHED":
            vnic = network.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                register_secret(vnic.public_ip)
                return vnic.public_ip
    return None


def wait_until_running(compute, instance_id, timeout=600):
    end = time.time() + timeout
    state = None
    while time.time() < end:
        state = compute.get_instance(instance_id).data.lifecycle_state
        if state in ("RUNNING", "TERMINATED", "TERMINATING"):
            return state
        time.sleep(10)
    return state


# --------------------------------------------------------------------------- #
# 5. Main Execution Loop
# --------------------------------------------------------------------------- #


def run():
    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    if find_existing_instance(compute):
        log("Active Ampere Ubuntu instance already exists. Marking workflow complete.")
        set_github_output("done", "true")
        return

    ads = pick_availability_domains(identity)
    subnet_id = pick_subnet(network)
    image_id = pick_ubuntu_arm_image(compute)

    log(
        f"Region: {OCI_CONFIG['region']} | ADs: {len(ads)} | "
        f"Locked Shape: {LOCKED_SHAPE} (Ampere) | OS: {LOCKED_OS_NAME} {OS_VERSION} | "
        f"Priority: 2 OCPU / 12 GB RAM -> Fallback: 1 OCPU / 6 GB RAM"
    )

    deadline = time.time() + RUN_MINUTES * 60
    attempt = 0

    while True:
        attempt += 1
        wait = RETRY_INTERVAL
        limit_hits = 0
        total_combos = len(ads) * len(ALLOWED_SHAPE_CONFIGS)

        for ad_idx, ad in enumerate(ads, start=1):
            for ocpus, mem in ALLOWED_SHAPE_CONFIGS:
                size_label = f"{ocpus:g} OCPU / {mem:g} GB RAM"
                details = oci.core.models.LaunchInstanceDetails(
                    compartment_id=COMPARTMENT,
                    availability_domain=ad,
                    display_name=DISPLAY_NAME,
                    shape=LOCKED_SHAPE,
                    shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                        ocpus=ocpus, memory_in_gbs=mem
                    ),
                    source_details=oci.core.models.InstanceSourceViaImageDetails(
                        image_id=image_id, boot_volume_size_in_gbs=BOOT_VOLUME_GB
                    ),
                    create_vnic_details=oci.core.models.CreateVnicDetails(
                        subnet_id=subnet_id, assign_public_ip=True
                    ),
                    metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
                )

                try:
                    inst = compute.launch_instance(details, retry_strategy=NO_RETRY).data
                except oci.exceptions.ServiceError as err:
                    if is_capacity_error(err):
                        log(f"Attempt #{attempt} (AD-{ad_idx}, {size_label}): Out of host capacity.")
                        time.sleep(2)
                        continue
                    if err.status == 429:
                        log(f"Attempt #{attempt}: Rate limited (HTTP 429). Backing off.")
                        wait = RETRY_INTERVAL * 3
                        break
                    if err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                        log(f"Attempt #{attempt} (AD-{ad_idx}, {size_label}): Service limit exceeded.")
                        limit_hits += 1
                        if limit_hits >= total_combos:
                            notify(
                                "OCI Ampere Provisioner Stopped: Service Limit Exceeded",
                                "Both 2 OCPU / 12 GB and 1 OCPU / 6 GB returned LimitExceeded across all ADs. "
                                "Check if your Always Free Ampere quota is already used in OCI Console.",
                            )
                            set_github_output("done", "true")
                            return
                        continue
                    raise

                register_secret(inst.id)
                log(f"Launch accepted on AD-{ad_idx} ({size_label}). Waiting for RUNNING state...")
                state = wait_until_running(compute, inst.id)

                if state in ("TERMINATED", "TERMINATING"):
                    log(f"Instance entered {state} state. Resuming retries.")
                    continue

                ip = public_ip_of(compute, network, inst.id)
                ip_text = ip or "(pending - check OCI Console)"
                log(f"SUCCESS: Ubuntu Ampere instance is {state}. Private details sent via notification.")

                notify(
                    f"OCI Ubuntu Ampere Instance Ready ({size_label})",
                    f"Your Oracle Cloud Always Free Ampere instance is ready.\n\n"
                    f"Name:      {DISPLAY_NAME}\n"
                    f"Shape:     {LOCKED_SHAPE} (Ampere ARM64)\n"
                    f"Size:      {size_label}\n"
                    f"OS:        {LOCKED_OS_NAME} {OS_VERSION}\n"
                    f"Region:    {OCI_CONFIG['region']}\n"
                    f"State:     {state}\n"
                    f"Public IP: {ip_text}\n"
                    f"OCID:      {inst.id}\n\n"
                    f"SSH Command (Ubuntu user is 'ubuntu'):\n"
                    f"ssh -i <path-to-your-private-key> ubuntu@{ip_text}\n\n"
                    f"Note: Deploy an active workload soon so Oracle does not reclaim it as idle.\n"
                    f"The GitHub Actions workflow will now automatically disable itself.",
                )
                set_github_output("done", "true")
                return

        if time.time() + wait > deadline:
            log(f"Completed {attempt} attempt(s) with no capacity. Waiting for next scheduled run.")
            return
        time.sleep(wait)


def main():
    try:
        run()
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (verify OCI credentials, fingerprint, region, and IAM permissions)"
        fail(describe_error(err) + hint)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        fail(f"Invalid OCI configuration fields: {', '.join(fields) or 'check secrets'}")
    except Exception as err:
        fail(f"{type(err).__name__}: {redact(err)}")


if __name__ == "__main__":
    main()
