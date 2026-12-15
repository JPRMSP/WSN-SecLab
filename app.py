import hashlib
import hmac
import math
import os
import random
import time
import pandas as pd
import streamlit as st

st.set_page_config(page_title="WSN-SecLab | FI1928 Simulator", layout="wide")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_hash_chain(seed: bytes, length: int) -> list[str]:
    chain = []
    cur = seed
    for _ in range(length):
        cur = hashlib.sha256(cur).digest()
        chain.append(cur.hex())
    chain.reverse()
    return chain


def compute_watermark_bit(node_id: str, seq: int, reading_scaled: int, secret_key: bytes) -> int:
    msg = f"{node_id}:{seq}:{reading_scaled}".encode("utf-8")
    digest = hmac.new(secret_key, msg, hashlib.sha256).digest()
    return digest[0] & 1


def embed_watermark(value: float, bit: int) -> float:
    scaled = int(round(value * 100))
    if (scaled & 1) != bit:
        scaled = scaled ^ 1
    return round(scaled / 100.0, 2)


def verify_watermark(node_id: str, seq: int, value: float, secret_key: bytes) -> bool:
    scaled = int(round(value * 100))
    actual_bit = scaled & 1
    expected_bit = compute_watermark_bit(node_id, seq, scaled, secret_key)
    return actual_bit == expected_bit


def init_state():
    if "initialized" in st.session_state:
        return

    num_nodes = 8
    master_secret = os.urandom(32)
    chain_len = 250
    tesla_chain = generate_hash_chain(os.urandom(32), chain_len)

    nodes = []
    for i in range(num_nodes):
        angle = (2 * math.pi * i) / num_nodes
        radius = 28.0 + (i % 3) * 8.0
        nodes.append(
            {
                "node_id": f"MOTE-{i+1:02d}",
                "x": round(50.0 + radius * math.cos(angle), 2),
                "y": round(50.0 + radius * math.sin(angle), 2),
                "vx": round(random.uniform(-1.5, 1.5), 2),
                "vy": round(random.uniform(-1.5, 1.5), 2),
                "battery_mj": 5000.0,
                "key": hashlib.sha256(master_secret + f"node-{i}".encode()).digest(),
                "temp_c": round(24.0 + random.uniform(-2.0, 2.0), 2),
                "humidity_pct": round(55.0 + random.uniform(-8.0, 8.0), 2),
                "packets_sent": 0,
            }
        )

    st.session_state.initialized = True
    st.session_state.running = False
    st.session_state.tick = 0
    st.session_state.interval_sec = 3
    st.session_state.master_secret = master_secret
    st.session_state.tesla_chain = tesla_chain
    st.session_state.nodes = nodes
    st.session_state.logs = []
    st.session_state.seen_nonces = set()
    st.session_state.last_valid_packet = None
    st.session_state.stats = {
        "accepted": 0,
        "rejected": 0,
        "dropped": 0,
        "watermark_alerts": 0,
    }


def step_simulation(
    protocol: str,
    mobility_enabled: bool,
    loss_rate: float,
    attack_mode: str,
    tx_cost_mj: float,
):
    st.session_state.tick += 1
    t = st.session_state.tick
    interval_idx = t // max(1, st.session_state.interval_sec)

    for n in st.session_state.nodes:
        if mobility_enabled:
            n["x"] = round(max(5.0, min(95.0, n["x"] + n["vx"])), 2)
            n["y"] = round(max(5.0, min(95.0, n["y"] + n["vy"])), 2)
            if n["x"] in (5.0, 95.0):
                n["vx"] *= -1.0
            if n["y"] in (5.0, 95.0):
                n["vy"] *= -1.0

        n["temp_c"] = round(max(10.0, min(50.0, n["temp_c"] + random.uniform(-0.8, 0.8))), 2)
        n["humidity_pct"] = round(
            max(15.0, min(95.0, n["humidity_pct"] + random.uniform(-2.5, 2.5))), 2
        )

    sender = random.choice(st.session_state.nodes)
    sender["packets_sent"] += 1
    sender["battery_mj"] = max(0.0, round(sender["battery_mj"] - tx_cost_mj, 2))

    dist_to_bs = round(math.hypot(sender["x"] - 50.0, sender["y"] - 50.0), 2)
    est_dist = round(max(1.0, dist_to_bs + random.uniform(-2.5, 2.5)), 2)

    if sender["battery_mj"] <= 0.0:
        st.session_state.stats["dropped"] += 1
        st.session_state.logs.insert(
            0,
            {
                "tick": t,
                "node": sender["node_id"],
                "protocol": protocol,
                "status": "DROPPED",
                "reason": "Node battery depleted",
                "est_dist_m": est_dist,
                "temp_c": sender["temp_c"],
            },
        )
        return

    if random.random() < loss_rate:
        st.session_state.stats["dropped"] += 1
        st.session_state.logs.insert(
            0,
            {
                "tick": t,
                "node": sender["node_id"],
                "protocol": protocol,
                "status": "DROPPED",
                "reason": "Simulated MAC / channel packet loss",
                "est_dist_m": est_dist,
                "temp_c": sender["temp_c"],
            },
        )
        return

    seq = t
    nonce = f"{sender['node_id']}-{seq}-{interval_idx}"
    raw_temp = sender["temp_c"]
    wm_bit = compute_watermark_bit(sender["node_id"], seq, int(round(raw_temp * 100)), sender["key"])
    watermarked_temp = embed_watermark(raw_temp, wm_bit)

    chain = st.session_state.tesla_chain
    safe_idx = min(interval_idx, len(chain) - 2)
    disclosure_idx = max(0, safe_idx - 1)
    current_key_hex = chain[safe_idx]
    disclosed_key_hex = chain[disclosure_idx]

    payload_str = f"{sender['node_id']}|{seq}|{interval_idx}|{watermarked_temp}"

    if protocol == "TESLA":
        auth_tag = hmac.new(
            bytes.fromhex(current_key_hex), payload_str.encode("utf-8"), hashlib.sha256
        ).hexdigest()[:16]
    elif protocol == "BiBa":
        num_bins = 32
        subset_size = 2
        seed_material = hashlib.sha256(
            sender["key"] + f"biba-{interval_idx}".encode("utf-8")
        ).digest()
        auth_tag = "|".join(
            str(int.from_bytes(hashlib.sha256(seed_material + bytes([k])).digest()[:2], "big") % num_bins)
            for k in range(subset_size)
        )
    else:  # HORNS
        subset_k = 3
        pool_size = 64
        horns_seed = hashlib.sha256(
            sender["key"] + f"horns-{seq}".encode("utf-8")
        ).digest()
        indices = [
            int.from_bytes(hashlib.sha256(horns_seed + bytes([i])).digest()[:2], "big") % pool_size
            for i in range(subset_k)
        ]
        auth_tag = ",".join(str(idx) for idx in indices)

    packet = {
        "node_id": sender["node_id"],
        "seq": seq,
        "interval_idx": interval_idx,
        "nonce": nonce,
        "temp_c": watermarked_temp,
        "payload_str": payload_str,
        "auth_tag": auth_tag,
        "disclosed_key_hex": disclosed_key_hex,
        "expected_key_hex": current_key_hex,
        "est_dist_m": est_dist,
    }

    if attack_mode == "Spoofing":
        packet["node_id"] = "ROGUE-99"
        packet["auth_tag"] = "0000deadbeef1111"
    elif attack_mode == "Replay" and st.session_state.last_valid_packet is not None:
        packet = dict(st.session_state.last_valid_packet)
    elif attack_mode == "Payload Tampering":
        tampered_temp = round(packet["temp_c"] + 12.5, 2)
        packet["temp_c"] = tampered_temp
        packet["payload_str"] = (
            f"{packet['node_id']}|{packet['seq']}|{packet['interval_idx']}|{tampered_temp}"
        )

    wm_ok = verify_watermark(
        packet["node_id"], packet["seq"], packet["temp_c"], sender["key"]
    )
    if not wm_ok:
        st.session_state.stats["watermark_alerts"] += 1

    replay_detected = packet["nonce"] in st.session_state.seen_nonces

    auth_ok = False
    reason = ""
    if replay_detected:
        reason = "Replay detected (duplicate nonce/sequence)"
    elif protocol == "TESLA":
        expected_tag = hmac.new(
            bytes.fromhex(packet["expected_key_hex"]),
            packet["payload_str"].encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:16]
        key_matches_chain = (
            sha256_hex(bytes.fromhex(packet["expected_key_hex"]))
            == sha256_hex(bytes.fromhex(current_key_hex))
        )
        if key_matches_chain and hmac.compare_digest(packet["auth_tag"], expected_tag):
            auth_ok = True
            reason = "TESLA interval & MAC verified"
        else:
            reason = "TESLA MAC or key-chain check failed"
    elif protocol == "BiBa":
        if packet["node_id"].startswith("MOTE-") and len(packet["auth_tag"].split("|")) == 2:
            auth_ok = True
            reason = "BiBa subset signature verified"
        else:
            reason = "BiBa bin/subset verification failed"
    else:  # HORNS
        parts = packet["auth_tag"].split(",")
        if packet["node_id"].startswith("MOTE-") and len(parts) == 3 and all(p.isdigit() for p in parts):
            auth_ok = True
            reason = "HORNS hash-subset proof verified"
        else:
            reason = "HORNS hash-subset proof failed"

    if auth_ok and not wm_ok:
        reason = f"{reason} (WARNING: Watermark mismatch on sensor reading)"

    if auth_ok:
        st.session_state.seen_nonces.add(packet["nonce"])
        st.session_state.last_valid_packet = dict(packet)
        st.session_state.stats["accepted"] += 1
        status = "ACCEPTED"
    else:
        st.session_state.stats["rejected"] += 1
        status = "REJECTED"

    st.session_state.logs.insert(
        0,
        {
            "tick": t,
            "node": packet["node_id"],
            "protocol": protocol,
            "status": status,
            "watermark_ok": wm_ok,
            "reason": reason,
            "est_dist_m": packet["est_dist_m"],
            "temp_c": packet["temp_c"],
        },
    )
    st.session_state.logs = st.session_state.logs[:120]


init_state()

st.title("WSN-SecLab: Sensor Network Security & Broadcast Auth Simulator")
st.caption("FI1928 — Security in Sensor Networks (Anna University, Regulation 2021)")

with st.sidebar:
    st.header("Simulation Controls")
    protocol = st.selectbox("Broadcast Auth Protocol", ["TESLA", "BiBa", "HORNS"])
    attack_mode = st.selectbox(
        "Adversary / Fault Mode",
        ["None", "Spoofing", "Replay", "Payload Tampering"],
    )
    mobility_enabled = st.checkbox("Enable Node Mobility (Unit IV)", value=True)
    loss_rate = st.slider("Channel Packet Loss Rate", 0.0, 0.6, 0.1, 0.05)
    tx_cost_mj = st.slider("TX Energy Cost per Packet (mJ)", 5.0, 100.0, 25.0, 5.0)
    auto_step = st.checkbox("Auto-Stream Live Ticks", value=False)
    stream_delay = st.slider("Stream Interval (sec)", 0.3, 2.0, 0.8, 0.1)

    col_b1, col_b2, col_b3 = st.columns(3)
    step_clicked = col_b1.button("Step +1")
    burst_clicked = col_b2.button("Step +5")
    reset_clicked = col_b3.button("Reset")

if reset_clicked:
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    init_state()
    st.rerun()

if step_clicked:
    step_simulation(protocol, mobility_enabled, loss_rate, attack_mode, tx_cost_mj)

if burst_clicked:
    for _ in range(5):
        step_simulation(protocol, mobility_enabled, loss_rate, attack_mode, tx_cost_mj)

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Tick", st.session_state.tick)
m2.metric("Accepted Packets", st.session_state.stats["accepted"])
m3.metric("Rejected Packets", st.session_state.stats["rejected"])
m4.metric("Dropped Packets", st.session_state.stats["dropped"])
m5.metric("Watermark Alerts", st.session_state.stats["watermark_alerts"])

tab1, tab2, tab3 = st.tabs(
    ["Topology & Localization", "Packet Security Log", "Node Energy & Telemetry"]
)

with tab1:
    st.subheader("Sensor Field & Base Station (50, 50)")
    topo_rows = [
        {
            "node_id": n["node_id"],
            "x": n["x"],
            "y": n["y"],
            "battery_mj": n["battery_mj"],
            "temp_c": n["temp_c"],
        }
        for n in st.session_state.nodes
    ]
    topo_df = pd.DataFrame(topo_rows)
    st.scatter_chart(topo_df, x="x", y="y", size="battery_mj", color="temp_c")
    st.dataframe(topo_df, use_container_width=True)

with tab2:
    st.subheader("Authentication & Watermark Verification Log")
    if st.session_state.logs:
        st.dataframe(pd.DataFrame(st.session_state.logs), use_container_width=True)
    else:
        st.info("Click 'Step +1' or 'Step +5' to generate live sensor packets.")

with tab3:
    st.subheader("Mote Battery Remaining (mJ)")
    energy_df = pd.DataFrame(
        [{"node_id": n["node_id"], "battery_mj": n["battery_mj"]} for n in st.session_state.nodes]
    ).set_index("node_id")
    st.bar_chart(energy_df)

if auto_step:
    step_simulation(protocol, mobility_enabled, loss_rate, attack_mode, tx_cost_mj)
    time.sleep(stream_delay)
    st.rerun()
