```python
"""
OCI Always Free Ampere A1 Provisioner

Features:
- Shape locked to VM.Standard.A1.Flex
- Ubuntu 24.04 / 22.04
- Primary: 2 OCPU / 12 GB
- Fallback: 1 OCPU / 6 GB
- Checks every configured availability domain
- Retries capacity and quota errors
- Sends email after successful provisioning
- Redacts sensitive information from GitHub logs
- Stops GitHub workflow ONLY when an instance is found or created
"""

import os
import re
import sys
import time
import smtplib
import ssl
from email.message import EmailMessage

import oci


# ---------------------------------------------------------------------------
# Security and logging
# ---------------------------------------------------------------------------

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"

SENSITIVE_VALUES = set()

REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "[REDACTED_OCID]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[REDACTED_EMAIL]"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[REDACTED_KEY]"),
    (re.compile(r"https?://\S+"), "[REDACTED_URL]"),
    (re.compile(r"bot\d+:[A-Za-z0-9_-]+"), "[REDACTED_TOKEN]"),
]


def register_secret(value):
    if not value:
        return

    value = str(value).strip()

    if len(value) >= 4:
        SENSITIVE_VALUES.add(value)

        if IN_GITHUB:
            print(f"::add-mask::{value}", flush=True)


def redact(value):
    result = str(value)

    for secret in sorted(SENSITIVE_VALUES, key=len, reverse=True):
        result = result.replace(secret, "[REDACTED]")

    for pattern, replacement in REDACT_PATTERNS:
        result = pattern.sub(replacement, result)

    return result


def log(message):
    timestamp = time.strftime(
        "%Y-%m-%d %H:%M:%S UTC",
        time.gmtime()
    )

    print(f"[{timestamp}] {redact(message)}", flush=True)


def fail(message):
    log(f"ERROR: {message}")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Environment configuration
# ---------------------------------------------------------------------------

def env(name, default=None, required=False, secret=False):

    value = os.environ.get(name, "").strip()

    if not value:

        if required:
            fail(f"Missing required environment variable: {name}")

        return default

    if secret:
        register_secret(value)

    return value


TENANCY = env(
    "OCI_TENANCY_OCID",
    required=True,
    secret=True
)

USER_OCID = env(
    "OCI_USER_OCID",
    required=True,
    secret=True
)

FINGERPRINT = env(
    "OCI_FINGERPRINT",
    required=True,
    secret=True
)

PRIVATE_KEY = env(
    "OCI_PRIVATE_KEY",
    required=True,
    secret=True
)

SSH_PUBLIC_KEY = env(
    "SSH_PUBLIC_KEY",
    required=True,
    secret=True
)


if "PRIVATE KEY" in SSH_PUBLIC_KEY:
    fail("SSH_PUBLIC_KEY must contain a public key, not a private key.")

if not SSH_PUBLIC_KEY.startswith(
    ("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-")
):
    fail("Invalid SSH public key format.")


OCI_CONFIG = {
    "user": USER_OCID,
    "tenancy": TENANCY,
    "fingerprint": FINGERPRINT,
    "key_content": PRIVATE_KEY,
    "region": env("OCI_REGION", "ap-mumbai-1"),
}


KEY_PASSPHRASE = env(
    "OCI_KEY_PASSPHRASE",
    secret=True
)

if KEY_PASSPHRASE:
    OCI_CONFIG["pass_phrase"] = KEY_PASSPHRASE


COMPARTMENT = env(
    "OCI_COMPARTMENT_OCID",
    TENANCY,
    secret=True
)

SUBNET_OCID = env("OCI_SUBNET_OCID", secret=True)

IMAGE_OCID = env("OCI_IMAGE_OCID", secret=True)

AVAILABILITY_DOMAIN = env(
    "OCI_AVAILABILITY_DOMAIN",
    secret=True
)


# ---------------------------------------------------------------------------
# Hard-locked Always Free configuration
# ---------------------------------------------------------------------------

SHAPE = "VM.Standard.A1.Flex"

SHAPE_CONFIGS = [
    (2.0, 12.0),
    (1.0, 6.0),
]

OS_NAME = "Canonical Ubuntu"

OS_VERSION = env("OS_VERSION", "24.04")

if OS_VERSION not in ("24.04", "22.04"):
    fail("Only Ubuntu 24.04 and 22.04 are allowed.")


BOOT_VOLUME_GB = int(
    env("BOOT_VOLUME_GB", "100")
)

if not 50 <= BOOT_VOLUME_GB <= 200:
    fail("Boot volume must be between 50 and 200 GB.")


DISPLAY_NAME = env(
    "DISPLAY_NAME",
    "free-arm-server"
)


RUN_MINUTES = min(
    12.0,
    max(1.0, float(env("RUN_MINUTES", "8")))
)


RETRY_INTERVAL = max(
    15,
    int(env("RETRY_INTERVAL_SECONDS", "60"))
)


NO_RETRY = oci.retry.NoneRetryStrategy()


# ---------------------------------------------------------------------------
# Email configuration
# ---------------------------------------------------------------------------

SMTP_HOST = env(
    "SMTP_HOST",
    "smtp.gmail.com"
)

SMTP_PORT = int(
    env("SMTP_PORT", "465")
)

SMTP_USER = env(
    "SMTP_USER",
    secret=True
)

SMTP_PASS = env(
    "SMTP_PASS",
    secret=True
)

EMAIL_TO = env(
    "EMAIL_TO",
    SMTP_USER,
    secret=True
)


def send_email(subject, body):

    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email notification is not configured.")
        return False

    message = EmailMessage()

    message["Subject"] = subject
    message["From"] = SMTP_USER
    message["To"] = EMAIL_TO

    message.set_content(body)

    context = ssl.create_default_context()

    try:

        if SMTP_PORT == 465:

            with smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                context=context,
                timeout=30
            ) as server:

                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(message)

        else:

            with smtplib.SMTP(
                SMTP_HOST,
                SMTP_PORT,
                timeout=30
            ) as server:

                server.ehlo()
                server.starttls(context=context)
                server.ehlo()

                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(message)

        log("Success notification email sent.")

        return True

    except Exception as exc:

        log(
            f"Email notification failed: {type(exc).__name__}"
        )

        return False


# ---------------------------------------------------------------------------
# GitHub workflow output
# ---------------------------------------------------------------------------

def set_github_output(name, value):

    output_file = os.environ.get("GITHUB_OUTPUT")

    if output_file:

        with open(
            output_file,
            "a",
            encoding="utf-8"
        ) as file:

            file.write(f"{name}={value}\n")


def mark_success():

    # This is the ONLY function that marks the workflow complete.
    set_github_output("done", "true")


# ---------------------------------------------------------------------------
# OCI error helpers
# ---------------------------------------------------------------------------

def is_capacity_error(error):

    message = (
        f"{error.code} {error.message}"
    ).lower()

    return (
        "capacity" in message
        or "out of host capacity" in message
    )


def is_limit_error(error):

    message = (
        f"{error.code} {error.message}"
    ).lower()

    return (
        error.code == "LimitExceeded"
        or "limit exceeded" in message
        or "service limit" in message
    )


# ---------------------------------------------------------------------------
# Existing instance detection
# ---------------------------------------------------------------------------

def find_existing_instance(compute):

    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances,
        compartment_id=COMPARTMENT,
        display_name=DISPLAY_NAME
    ).data

    for instance in instances:

        if instance.lifecycle_state not in (
            "TERMINATED",
            "TERMINATING"
        ):

            register_secret(instance.id)

            return instance

    return None


# ---------------------------------------------------------------------------
# Availability domains
# ---------------------------------------------------------------------------

def pick_availability_domains(identity):

    if AVAILABILITY_DOMAIN:
        return [AVAILABILITY_DOMAIN]

    domains = identity.list_availability_domains(
        compartment_id=TENANCY
    ).data

    if not domains:
        fail("No availability domains found.")

    result = []

    for domain in domains:

        register_secret(domain.name)

        result.append(domain.name)

    log(
        f"Found {len(result)} availability domains."
    )

    return result


# ---------------------------------------------------------------------------
# Network helpers
# ---------------------------------------------------------------------------

def has_internet_route(network, route_table_id):

    try:

        rules = network.get_route_table(
            route_table_id
        ).data.route_rules or []

    except oci.exceptions.ServiceError:

        return False

    return any(
        rule.network_entity_id
        and rule.network_entity_id.startswith(
            "ocid1.internetgateway"
        )
        and rule.destination == "0.0.0.0/0"
        for rule in rules
    )


def pick_subnet(network):

    if SUBNET_OCID:
        return SUBNET_OCID

    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets,
        compartment_id=COMPARTMENT,
        lifecycle_state="AVAILABLE"
    ).data

    public_subnets = [
        subnet for subnet in subnets
        if not subnet.prohibit_public_ip_on_vnic
    ]

    usable = [
        subnet for subnet in public_subnets
        if has_internet_route(
            network,
            subnet.route_table_id
        )
    ]

    if not usable:

        fail(
            "No internet-connected public subnet found. "
            "Configure a VCN with an Internet Gateway in OCI."
        )

    register_secret(usable[0].id)

    log(
        f"Found {len(usable)} usable public subnet(s)."
    )

    return usable[0].id


# ---------------------------------------------------------------------------
# Ubuntu ARM64 image selection
# ---------------------------------------------------------------------------

def pick_image(compute):

    if IMAGE_OCID:

        image = compute.get_image(
            IMAGE_OCID
        ).data

        if "ubuntu" not in (
            image.operating_system or ""
        ).lower():

            fail("The selected image is not Ubuntu.")

        if (
            "aarch64" not in (
                image.display_name or ""
            ).lower()
            and "arm" not in (
                image.display_name or ""
            ).lower()
        ):

            fail(
                "The selected image does not appear to be ARM64."
            )

        return image.id

    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC"
    ).data

    arm_images = [
        image for image in images
        if (
            "aarch64" in (
                image.display_name or ""
            ).lower()
            or "arm" in (
                image.display_name or ""
            ).lower()
        )
        and "gpu" not in (
            image.display_name or ""
        ).lower()
    ]

    preferred = [
        image for image in arm_images
        if "minimal" not in (
            image.display_name or ""
        ).lower()
    ]

    chosen = (
        preferred
        or arm_images
        or [None]
    )[0]

    if chosen is None:
        fail("No suitable Ubuntu ARM64 image found.")

    log("Ubuntu ARM64 image selected.")

    return chosen.id


# ---------------------------------------------------------------------------
# Public IP detection
# ---------------------------------------------------------------------------

def public_ip_of(compute, network, instance_id):

    attachments = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT,
        instance_id=instance_id
    ).data

    for attachment in attachments:

        if attachment.lifecycle_state == "ATTACHED":

            vnic = network.get_vnic(
                attachment.vnic_id
            ).data

            if vnic.public_ip:

                register_secret(vnic.public_ip)

                return vnic.public_ip

    return None


# ---------------------------------------------------------------------------
# Wait for instance state
# ---------------------------------------------------------------------------

def wait_until_running(
    compute,
    instance_id,
    timeout=600
):

    deadline = time.time() + timeout

    while time.time() < deadline:

        instance = compute.get_instance(
            instance_id
        ).data

        state = instance.lifecycle_state

        if state in (
            "RUNNING",
            "TERMINATED",
            "TERMINATING"
        ):

            return state

        time.sleep(10)

    return compute.get_instance(
        instance_id
    ).data.lifecycle_state


# ---------------------------------------------------------------------------
# Launch instance
# ---------------------------------------------------------------------------

def launch_instance(
    compute,
    ad,
    subnet_id,
    image_id,
    ocpus,
    memory
):

    details = oci.core.models.LaunchInstanceDetails(

        compartment_id=COMPARTMENT,

        availability_domain=ad,

        display_name=DISPLAY_NAME,

        shape=SHAPE,

        shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
            ocpus=ocpus,
            memory_in_gbs=memory
        ),

        source_details=oci.core.models.InstanceSourceViaImageDetails(
            image_id=image_id,
            boot_volume_size_in_gbs=BOOT_VOLUME_GB
        ),

        create_vnic_details=oci.core.models.CreateVnicDetails(
            subnet_id=subnet_id,
            assign_public_ip=True
        ),

        metadata={
            "ssh_authorized_keys": SSH_PUBLIC_KEY
        }
    )

    return compute.launch_instance(
        details,
        retry_strategy=NO_RETRY
    ).data


# ---------------------------------------------------------------------------
# Main provisioning process
# ---------------------------------------------------------------------------

def run():

    identity = oci.identity.IdentityClient(
        OCI_CONFIG
    )

    compute = oci.core.ComputeClient(
        OCI_CONFIG
    )

    network = oci.core.VirtualNetworkClient(
        OCI_CONFIG
    )

    # Check whether the requested server already exists.

    existing = find_existing_instance(compute)

    if existing:

        log(
            "Existing requested instance found. "
            f"Current state: {existing.lifecycle_state}"
        )

        mark_success()

        return

    # Discover availability domains.

    domains = pick_availability_domains(
        identity
    )

    # Find network and Ubuntu image.

    subnet_id = pick_subnet(network)

    image_id = pick_image(compute)

    log(
        f"Region: {OCI_CONFIG['region']} | "
        f"Shape: {SHAPE} | "
        f"Availability domains: {len(domains)}"
    )

    deadline = time.time() + RUN_MINUTES * 60

    attempt = 0

    total_combinations = (
        len(domains) * len(SHAPE_CONFIGS)
    )

    while time.time() < deadline:

        attempt += 1

        limit_hits = 0

        rate_limited = False

        for ad_index, ad in enumerate(
            domains,
            start=1
        ):

            for ocpus, memory in SHAPE_CONFIGS:

                if time.time() >= deadline:
                    break

                size = (
                    f"{ocpus:g} OCPU / "
                    f"{memory:g} GB"
                )

                log(
                    f"Attempt {attempt}: "
                    f"Checking AD {ad_index}, {size}"
                )

                try:

                    instance = launch_instance(
                        compute,
                        ad,
                        subnet_id,
                        image_id,
                        ocpus,
                        memory
                    )

                except oci.exceptions.ServiceError as error:

                    # Capacity unavailable: retry later.

                    if is_capacity_error(error):

                        log(
                            f"AD {ad_index}, {size}: "
                            "Oracle capacity unavailable. "
                            "Will retry."
                        )

                        continue

                    # API rate limit: back off.

                    if error.status == 429:

                        log(
                            "OCI rate limit reached. "
                            "Will retry after backoff."
                        )

                        rate_limited = True

                        break

                    # Quota/service limit: NEVER mark success.

                    if is_limit_error(error):

                        limit_hits += 1

                        log(
                            f"AD {ad_index}, {size}: "
                            "Service limit exceeded. "
                            "Will retry in a future run."
                        )

                        continue

                    # Other errors are genuine configuration/API
                    # failures. Log and fail visibly.

                    raise

                # OCI accepted the launch request.

                register_secret(instance.id)

                log(
                    f"Launch request accepted in AD {ad_index}. "
                    f"Configuration: {size}"
                )

                # Wait for the instance lifecycle state.

                state = wait_until_running(
                    compute,
                    instance.id,
                    timeout=600
                )

                if state in (
                    "TERMINATED",
                    "TERMINATING"
                ):

                    log(
                        "The new instance terminated. "
                        "It was not counted as success. "
                        "Continuing retries."
                    )

                    continue

                # The instance exists and has not terminated.

                ip = public_ip_of(
                    compute,
                    network,
                    instance.id
                )

                ip_text = (
                    ip
                    or "Pending - check OCI Console"
                )

                log(
                    "Requested instance successfully obtained. "
                    f"Current state: {state}"
                )

                email_body = (
                    "Your Oracle Cloud Ampere instance "
                    "has been created.\n\n"
                    f"Name: {DISPLAY_NAME}\n"
                    f"Shape: {SHAPE}\n"
                    f"Configuration: {size}\n"
                    f"Region: {OCI_CONFIG['region']}\n"
                    f"State: {state}\n"
                    f"Public IP: {ip_text}\n"
                    f"OCID: {instance.id}\n\n"
                    "SSH command:\n"
                    f"ssh -i <your-private-key> ubuntu@{ip_text}\n\n"
                    "The GitHub workflow will now disable itself."
                )

                send_email(
                    "OCI Always Free Ampere Instance Created",
                    email_body
                )

                # ONLY actual instance acquisition reaches here.

                mark_success()

                return

            if rate_limited:
                break

        # All configurations returned quota errors.
        # This is NOT success. Continue retrying.

        if limit_hits == total_combinations:

            log(
                "All configurations returned service limit errors. "
                "The workflow will continue retrying."
            )

        # End this GitHub run before the next scheduled run.

        if time.time() + RETRY_INTERVAL >= deadline:
            break

        wait_seconds = (
            RETRY_INTERVAL * 3
            if rate_limited
            else RETRY_INTERVAL
        )

        log(
            f"Waiting {wait_seconds} seconds "
            "before the next retry."
        )

        time.sleep(wait_seconds)

    log(
        f"No instance obtained after {attempt} attempt(s). "
        "This run is ending. The next scheduled workflow "
        "will retry automatically."
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():

    try:

        run()

    except oci.exceptions.ServiceError as error:

        hint = ""

        if error.status in (401, 404):

            hint = (
                " Check OCI credentials, fingerprint, region, "
                "compartment and IAM policies."
            )

        fail(
            f"OCI request failed: "
            f"HTTP {error.status}, code {error.code}."
            f"{hint}"
        )

    except oci.exceptions.InvalidConfig:

        fail(
            "Invalid OCI configuration. "
            "Check your OCI GitHub Secrets."
        )

    except Exception as error:

        fail(
            f"{type(error).__name__}: {redact(error)}"
        )


if __name__ == "__main__":
    main()
```
