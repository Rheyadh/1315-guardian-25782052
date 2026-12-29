import yaml
import csv
import re
import time
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from netmiko import ConnectHandler

CSV_FILE = "monitoring_log_052.csv"
REPORT_FILE = "incident_report_052.csv"
MARKDOWN_REPORT_FILE = "incident_report_052.md"
PLAYBOOK = "/deploy_golden.yaml"
INVENTORY_FILE = "/inventory.yaml"
ANSIBLE_TIMEOUT = 120

# BACA FILE YAML
def read_yaml(file):
    with open(file) as f:
        return yaml.safe_load(f)


# WAKTU SEKARANG
def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# SIAPKAN FILE REPORT
def init_report():
    try:
        with open(REPORT_FILE, "x", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp",
                "device",
                "event",
                "attempts",
                "recovery_seconds",
                "details"
            ])
    except FileExistsError:
        pass


# TULIS REPORT INSIDEN
def write_report(device, event, attempts=0,
                recovery_seconds="", details=""):
    with open(REPORT_FILE, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            now(),
            device,
            event,
            attempts,
            recovery_seconds,
            details,
        ])


# MEMBUAT LAPORAN MARKDOWN OTOMATIS
def write_markdown_report(device, attempts, recovery_seconds):
    with open(MARKDOWN_REPORT_FILE, "a") as f:
        f.write(f"\n## Incident - {device}\n")
        f.write(f"- Timestamp: {now()}\n")
        f.write(f"- Attempts: {attempts}\n")
        f.write(f"- Recovery time: {recovery_seconds}s\n")
        f.write("- Final status: VERIFIED_RECOVERED\n\n")


# CEK HOSTNAME
def check_hostname(conn, name, policy):
    expected = f"{name}-{policy['npm_xyz']}"
    actual = conn.find_prompt().strip().rstrip("#>").strip()

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return ("GS-01", "hostname", expected, actual, status)



# CEK SYSLOG
def check_syslog(conn, name, policy):
    expected = policy["syslog_server"]

    output = conn.send_command(
        "show running-config | include logging host"
    )

    match = re.search(r"logging host\s+(\S+)", output)
    actual = match.group(1) if match else "missing"

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return ("GS-02", "syslog", expected, actual, status)



#CEK LOOPBACK ROUTER
def check_loopback(conn, name, policy):
    lp = policy["router_policy"]["loopback"]

    interface = lp["name"]
    expected_ip = lp["ip"]
    expected_mask = lp["mask"]
    expected_desc = lp["description"]

    config = conn.send_command(
        f"show running-config interface {interface}"
    )

    brief = conn.send_command(
        f"show ip interface brief | include {interface}"
    )

    ip_match = re.search(
        r"ip address\s+(\S+)\s+(\S+)", config
    )
    desc_match = re.search(
        r"description\s+(.+)", config
    )

    if not config.strip() or interface not in config:
        actual = "missing"
        status = "DRIFT"

    elif re.search(r"^\s*shutdown\s*$", config, re.M):
        actual = "shutdown"
        status = "DRIFT"

    elif not ip_match:
        actual = "missing IP address"
        status = "DRIFT"

    elif ip_match.group(1) != expected_ip:
        actual = f"renamed IP to {ip_match.group(1)}"
        status = "DRIFT"

    elif ip_match.group(2) != expected_mask:
        actual = f"wrong mask: {ip_match.group(2)}"
        status = "DRIFT"

    elif not desc_match or desc_match.group(1).strip() != expected_desc:
        actual = "missing or incorrect description"
        status = "DRIFT"

    elif "up" not in brief.split()[-2:]:
        actual = "interface not up"
        status = "DRIFT"

    else:
        actual = f"{expected_ip}, up/up"
        status = "COMPLIANT"


    expected = (
        f"{interface} up, {expected_ip}"
        f"{expected_mask}, {expected_desc}"
    )

    return ("GS-03", "Loopback", expected, actual,status)



# CEK VLAN SWITCH
def check_vlan(conn, name, policy):
    vlan = policy["switch_policy"]["critical_vlan"]

    vlan_id = vlan["id"]
    vlan_name = vlan["name"]

    output = conn.send_command("show vlan brief")

    match = re.search(
        rf"^\s*{vlan_id}\s+(\S+)",
        output,
        re.M
    )

    actual = match.group(1) if match else "missing"

    status = (
        "COMPLIANT"
        if actual == vlan_name
        else "DRIFT"
    )

    return (
        "GS-04",
        "VLAN",
        f"{vlan_id} {vlan_name}",
        actual,
        status
    )


# POLLING SATU DEVICE
def poll_device(device, policy, cycle):
    results = []
    name = device["name"]

    try:
        with ConnectHandler(**device["netmiko"]) as conn:
            if device["role"] == "router":
                conn.enable()

            results.append(check_hostname(conn, name, policy))
            results.append(check_syslog(conn, name, policy))

            if device["role"] == "router":
                results.append(check_loopback(conn, name, policy))
            elif name == "S1":
                results.append(check_vlan(conn, name, policy))

    except Exception as e:
        results.append((
            "SSH", "connection",
            "SSH connected", str(e), "UNREACHABLE"
        ))

    rows = []

    for code, item, expected, actual, status in results:
        label = "OK" if status == "COMPLIANT" else status

        print(f"[{label}] {name} {code} {item}")

        rows.append([
            now(),
            cycle,
            name,
            code,
            item,
            expected,
            actual,
            status,
            "NONE"
        ])

    return {
        "device": name,
        "results": results,
        "rows": rows
    }



# POLLING SEMUA DEVICE BERSAMAAN
def poll_all(devices, policy, cycle):
    start = time.time()

    with ThreadPoolExecutor(max_workers=7) as pool:
        results = list(
            pool.map(
                lambda d: poll_device(d, policy, cycle),
                devices
            )
        )

    elapsed = time.time() - start

    print(f"\nPolled {len(devices)} devices in {elapsed:.2f}s")

    return results, elapsed


# JALANKAN ANSIBLE HANYA UNTUK DEVICE DRIFT
def run_ansible(hosts):
    hosts = sorted(set(hosts))

    if not hosts:
        return 1, "No hosts supplied", ""

    limit = ",".join(hosts)

    command = [
        "ansible-playbook",
        "-i", INVENTORY_FILE,
        PLAYBOOK,
        "--limit", limit
    ]

    print(f"\n[AUTO-HEAL] Target devices: {limit}")
    print("[AUTO-HEAL] Running Ansible...")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=ANSIBLE_TIMEOUT
        )

        output = result.stdout + "\n" + result.stderr

        print("\n======== FULL ANSIBLE OUTPUT ========")
        print(output)
        print("====================================")

        recap_match = re.search(
            r"PLAY RECAP\s*\n([\s\S]*)",
            output
        )

        recap = (
            recap_match.group(1).strip()
            if recap_match
            else "PLAY RECAP not found"
        )

        print("\n======== ANSIBLE PLAY RECAP ========")
        print(recap)
        print("==============================")

        if result.returncode == 0:
            print("[AUTO-HEAL] Ansible completed successfully.")
        else:
            print(
                f"[AUTO-HEAL] Ansible Failed."
                f"(exit code {result.returncode})."
            )

        return result.returncode, output, recap

    except subprocess.TimeoutExpired:
        message = "Ansible Timeout"
        print(f"[AUTO-HEAL] {message}")
        return 124, message, message

    except Exception as e:
        message = str(e)
        print(f"[AUTO-HEAL] Execution error: {message}")
        return 1, message, message


# SIMPAN LOG MONITORING
def save_monitoring(results):
    with open(CSV_FILE, "a", newline="") as f:
        writer = csv.writer(f)

        for result in results:
            writer.writerows(result["rows"])


# PROSES INCIDENT, HEAL, VERIFY, REPORT
def process_incidents(results, incidents, max_attempts):
    eligible = []
    escalated = []

    for result in results:
        name = result["device"]
        checks = result["results"]

        statuses = [item[4] for item in checks]

        # DEVICE TIDAK TERJANGKAU
        if "UNREACHABLE" in statuses:
            print(
                f"[UNREACHABLE] {name} -"
                "Auto-Heal skipped."
            )

            if name in incidents:
                incidents[name]["last_status"] = "UNREACHABLE"

            continue

        drift_items = [
            item for item in checks
            if item[4] == "DRIFT"
        ]

        # DEVICE SUDAH BERSIH
        if not drift_items:
            if name in incidents:
                incident = incidents.pop(name)

                recovery_seconds = round(
                    time.time() - incident["opened_time"],
                    2
                )

                print(
                    f"[RECOVERED] {name} -"
                    f"recovery time: {recovery_seconds}s"
                )

                write_report(
                    name,
                    "VERIFIED_RECOVERED",
                    incident["attempts"],
                    recovery_seconds,
                    "Device is COMPLIANT again"
                )

                write_markdown_report(
                    name,
                    incident["attempts"],
                    recovery_seconds
                )

            continue

        # BUAT INCIDENT BARU
        if name not in incidents:
            incidents[name] = {
                "opened_time": time.time(),
                "opened_at": now(),
                "attempts": 0,
                "last_status": "DRIFT"
            }

            print(f"[INCIDENT OPEN] {name}")

            write_report(
                name,
                "INCIDENT OPEN",
                0,
                "",
                "Configuration drift detected"
            )

        incident = incidents[name]
        incident["last_status"] = "DRIFT"

        drift_codes = [
            item[0] for item in drift_items
        ]

        print(
            f"[DRIFT] {name} -"
            f"Detected: {','.join(drift_codes)}"
        )

        # BATAS PERCOBAAN
        if incident["attempts"] >= max_attempts:
            if not incident.get("escalated", False):
                print(
                    f"[ESCALATE] {name} -"
                    f"Maximum attempts reached."
                )

                write_report(
                    name,
                    "ESCALATE",
                    incident["attempts"],
                    "",
                    "Maximum healing attempts reached"
                )

                incident["escalated"] = True

            escalated.append(name)
            continue

        eligible.append(name)


    # JALANKAN ANSIBLE UNTUK DEVICE YANG LAYAK
    if eligible:
        for name in eligible:
            incidents[name]["attempts"] += 1

            attempt = incidents[name]["attempts"]

            print(
                f"[AUTO-HEAL] {name} "
                f"attempt {attempt}/{max_attempts}"
            )

            write_report(
                name,
                "AUTO-HEAL",
                attempt,
                "",
                "Ansible remediation started"
            )

        returncode, output, recap = run_ansible(eligible)

        for name in eligible:
            if returncode == 0:
                details = "Ansible completed; waiting for verification"
            else:
                details = (
                    f"Ansible returned exit code {returncode}"
                )

            write_report(
                name,
                "HEAL RESULT",
                incidents[name]["attempts"],
                "",
                details
            )

    return 


# MEMBACA INVENTORY
def load_devices(inventory):
    devices = []
    common = inventory["all"]["vars"]

    for group_name, group in inventory["all"]["children"].items():
        role = "router" if group_name == "routers" else "switch"

        for name, values in group["hosts"].items():
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": values["ansible_host"],
                    "username": common["ansible_user"],
                    "password": common["ansible_password"],
                    "secret": common["ansible_become_password"],
                    "port": 22,
                    "conn_timeout": 10
                }
            })

    return devices



# PROGRAM UTAMA
def main():
    policy = read_yaml("desired_state.yaml")
    inventory = read_yaml(INVENTORY_FILE)

    devices = [
        device for device in load_devices(inventory)
        if device["name"] in ("R1", "S1", "S4")
    ]

    interval = policy["guardian"]["poll_interval"]
    max_attempts = policy["guardian"]["max_heal_attempts"]

    try:
        with open(CSV_FILE, "x", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action"
            ])
    except FileExistsError:
        pass

    init_report()

    print(
        f"\n[GUARDIAN - {policy['npm_xyz']}] "
        f"monitoring {len(devices)} devices every {interval}s"
    )

    print(
        f"[GUARDIAN] Auto-Heal enabled."
        f"Maximum Attempts: {max_attempts}"
    )

    # MENYIMPAN INCIDENT AKTIF SELAMA PROGRAM BERJALAN
    incidents = {}

    cycle = 0

    try:
        while True:
            cycle += 1
            
            print(f"\n=== CYCLE {cycle} ===")

            results, elapsed = poll_all(devices, policy, cycle)

            # SIMPAN HASIL POLLING KE CSV
            save_monitoring(results)

            process_incidents(
                results,
                incidents,
                max_attempts
            )

            time.sleep(max(0, interval - elapsed))

    except KeyboardInterrupt:
        print("\nGuardian stopped.")

        print(
            f"Active incidents at shutdown: "
            f"{len(incidents)}"
        )



if __name__ == "__main__":
    main()
