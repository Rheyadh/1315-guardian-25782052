import yaml
import csv
import re
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from netmiko import ConnectHandler

CSV_FILE = "monitoring_log_052.csv"


# BACA FILE YAML
def read_yaml(file):
    with open(file) as f:
        return yaml.safe_load(f)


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
                results. append(check_loopback(conn, name, policy))
            else:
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
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            cycle,
            name,
            code,
            item,
            expected,
            actual,
            status,
            "NONE"
        ])

    return rows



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

    with open(CSV_FILE, "a", newline="") as f:
        writer = csv.writer(f)

        for device_rows in results:
            writer.writerows(device_rows)

    elapsed = time.time() - start

    print(f"\nPolled {len(devices)} devices in {elapsed:.2f}s")

    return elapsed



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
    inventory = read_yaml("inventory.yaml")

    devices = load_devices(inventory)
    interval = policy["guardian"]["poll_interval"]

    try:
        with open(CSV_FILE, "x", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action"
            ])
    except FileExistsError:
        pass

    print(
        f"\n[GUARDIAN - {policy['npm_xyz']}] "
        f"monitoring {len(devices)} devices every {interval}s"
    )

    cycle = 0

    try:
        while True:
            cycle += 1
            
            print(f"\n=== CYCLE {cycle} ===")

            elapsed = poll_all(devices, policy, cycle)

            time.sleep(max(0, interval - elapsed))

    except KeyboardInterrupt:
        print("\nGuardian stopped.")



if __name__ == "__main__":
    main()
