#!/usr/bin/env python3
"""
app.py

Multi-mode simulation for anonymous peer discovery techniques:
  - tor_mode:    Tor-like circuits + rendezvous/introduction points
  - xvine_mode:  Social-graph-constrained routing (X-Vine style)
  - nc_dht_mode: NC-DHT-inspired obfuscation + cover traffic + simulated PIR

This is a research prototype for experimentation and comparison only.
"""

import argparse
import asyncio
import csv
import hashlib
import json
import os
import random
import time
from typing import Dict, List, Optional, Tuple

# crypto
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# small social graph utility
import networkx as nx

backend = default_backend()

RESULT_CSV_FIELDS = [
    'mode',
    'trial',
    'N',
    'f',
    'comp_frac',
    'path_length',
    'decoys',
    'store_time_ms',
    'lookup_time_ms',
    'lookup_success',
    'total_messages_observed',
    'storage_bytes_total',
    'P_c_estimate',
    'anonymity_set_size',
    'nc_leakage_estimate',
]


def _next_trial_number(csv_path: str, mode_label: str) -> int:
    csv_path = os.path.abspath(csv_path)
    if not os.path.exists(csv_path):
        return 1

    trials: List[int] = []
    try:
        with open(csv_path, 'r', newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                if row.get('mode') != mode_label:
                    continue
                raw = row.get('trial')
                if raw is None:
                    continue
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    trials.append(int(raw))
                except ValueError:
                    continue
    except (OSError, csv.Error):
        return 1

    return max(trials) + 1 if trials else 1


def _append_metrics_row(csv_path: str, row: Dict[str, Optional[float]]):
    csv_path = os.path.abspath(csv_path)
    file_exists = os.path.exists(csv_path)
    with open(csv_path, 'a', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=RESULT_CSV_FIELDS)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)


def _total_storage_bytes(dht: 'DHT') -> int:
    total = 0
    for node in dht.nodes:
        for blob in node.store.values():
            if blob is not None:
                total += len(blob)
    return total


def _total_messages_observed(nodes: List['Node']) -> int:
    return sum(len(getattr(n, 'logs', [])) for n in nodes)


def _record_lookup_metrics(
    csv_path: Optional[str],
    mode_label: str,
    N: int,
    compromised_count: int,
    comp_frac: float,
    path_length: int,
    decoys: int,
    store_time_ms: Optional[float],
    lookup_time_ms: Optional[float],
    lookup_success: Optional[int],
    nodes: List['Node'],
    dht: 'DHT',
    nc_leakage: Optional[float] = None,
):
    if not csv_path:
        return

    trial = _next_trial_number(csv_path, mode_label)
    storage_bytes = _total_storage_bytes(dht)
    total_messages = _total_messages_observed(nodes)
    Pc = (compromised_count / N) ** path_length if N > 0 else 1.0
    anonymity_set = N - compromised_count

    row = {
        'mode': mode_label,
        'trial': trial,
        'N': N,
        'f': compromised_count,
        'comp_frac': comp_frac,
        'path_length': path_length,
        'decoys': decoys,
        'store_time_ms': store_time_ms,
        'lookup_time_ms': lookup_time_ms,
        'lookup_success': lookup_success,
        'total_messages_observed': total_messages,
        'storage_bytes_total': storage_bytes,
        'P_c_estimate': Pc,
        'anonymity_set_size': anonymity_set,
        'nc_leakage_estimate': nc_leakage,
    }

    _append_metrics_row(csv_path, row)

# --------------------
# Small crypto utils
# --------------------
def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def gen_rsa_keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=backend)
    pub = priv.public_key()
    return priv, pub

def rsa_encrypt(pub, data: bytes) -> bytes:
    return pub.encrypt(data,
                       padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                    algorithm=hashes.SHA256(), label=None))

def rsa_decrypt(priv, data: bytes) -> bytes:
    return priv.decrypt(data,
                        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                     algorithm=hashes.SHA256(), label=None))

def derive_aes_key(seed: bytes, info: bytes=b'proto') -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info, backend=backend)
    return hkdf.derive(seed)

def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    iv = sha256(key)[:16]
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    enc = cipher.encryptor().update(padded) + cipher.encryptor().finalize()
    return enc

def aes_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    iv = sha256(key)[:16]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    dec = cipher.decryptor().update(ciphertext) + cipher.decryptor().finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(dec) + unpadder.finalize()

# --------------------
# Node & DHT basics
# --------------------
class Node:
    def __init__(self, nid: int):
        self.id = nid
        self.priv, self.pub = gen_rsa_keypair()
        self.pub_bytes = self.pub.public_bytes(encoding=serialization.Encoding.PEM,
                                               format=serialization.PublicFormat.SubjectPublicKeyInfo)
        self.store: Dict[str, bytes] = {}
        self.is_compromised = False
        self.logs = []  # simple observation logs
        # social neighbors (for xvine_mode)
        self.social_neighbors: List[int] = []

    def store_token(self, key_hex: str, token_bytes: bytes):
        self.store[key_hex] = token_bytes

    def get_token(self, key_hex: str) -> Optional[bytes]:
        return self.store.get(key_hex)

    def log(self, item: dict):
        if self.is_compromised:
            self.logs.append(item)

class DHT:
    def __init__(self, nodes: List[Node]):
        self.nodes = nodes
        self.N = len(nodes)

    def key_node(self, key: bytes) -> Node:
        idx = int.from_bytes(sha256(key), 'big') % self.N
        return self.nodes[idx]

    def put(self, key: bytes, token_bytes: bytes):
        node = self.key_node(key)
        node.store_token(key.hex(), token_bytes)
        return node

    def get(self, key: bytes) -> Optional[bytes]:
        node = self.key_node(key)
        return node.get_token(key.hex())

# --------------------
# Utilities
# --------------------
def compute_Pc(N: int, f: int, l: int) -> float:
    return (f / N) ** l if N>0 else 1.0

# --------------------
# Mode: tor_mode
# --------------------
# Simulate introduction points + rendezvous mechanics using circuits.
# Overview:
#  - Service (server) builds two circuits: to an introduction point (IP) and listens on an ephemeral service descriptor stored in DHT.
#  - Client builds a circuit to a rendezvous point (RP), fetches descriptor (or gets IP list), and sends rendezvous cookie.
# For simulation we model circuits as fixed paths (lists of node indices).
async def tor_mode_sim(nodes: List[Node], dht: DHT, compromised_frac: float=0.1, log_csv: Optional[str]=None):
    print("[tor_mode] Starting Tor-like simulation")

    N = len(nodes)
    f = max(1, int(N * compromised_frac))
    compromised = random.sample(nodes, f)
    for c in compromised:
        c.is_compromised = True
    print(f"[tor_mode] compromised nodes: {[c.id for c in compromised]}")

    # pick service and client (non-compromised if possible)
    service = random.choice([n for n in nodes if not n.is_compromised])
    client = random.choice([n for n in nodes if not n.is_compromised and n.id != service.id])

    # service chooses an introduction point (IP) and rendezvous point (RP)
    ip = random.choice([n for n in nodes if n.id != service.id])
    rp = random.choice([n for n in nodes if n.id not in (service.id, ip.id)])
    print(f"[tor_mode] service={service.id} ip={ip.id} rp={rp.id} client={client.id}")

    # service publishes service descriptor to DHT containing IP and a public descriptor encrypted under service pub
    desc = json.dumps({
        'intro_point': ip.id,
        'service_pub': service.pub_bytes.hex(),
        'descriptor_ts': time.time()
    }).encode()
    # encrypt descriptor to hide cleartext (simulate)
    enc_desc = aes_encrypt(derive_aes_key(service.pub_bytes[:32]), desc)
    dht_key = sha256(enc_desc)
    store_node = dht.put(dht_key, enc_desc)
    print(f"[tor_mode] service descriptor stored at node {store_node.id} (DHT key={dht_key.hex()[:8]})")

    # client fetches descriptor (via DHT lookup; we simulate the lookup cost but not the underlying obfuscation)
    l = 3
    t0 = time.time()
    fetched = dht.get(dht_key)
    lookup_time_ms = (time.time() - t0) * 1000.0
    print(f"[tor_mode] DHT descriptor lookup time = {lookup_time_ms:.3f} ms")

    if not fetched:
        print("[tor_mode] client: descriptor not found")
        _record_lookup_metrics(
            csv_path=log_csv,
            mode_label='tor',
            N=N,
            compromised_count=len(compromised),
            comp_frac=len(compromised) / N if N else 0.0,
            path_length=l,
            decoys=0,
            store_time_ms=None,
            lookup_time_ms=lookup_time_ms,
            lookup_success=0,
            nodes=nodes,
            dht=dht,
        )
        return {'lookup_time_ms': lookup_time_ms, 'lookup_success': 0}

    # client "decrypts" using service's pub (in reality client cannot decrypt; in Tor client reads descriptor which contains intro details in plaintext via directories; we simulate client discovering IP)
    # For prototype: decode descriptor by deriving same key (this is simulation convenience)
    try:
        dec = aes_decrypt(derive_aes_key(service.pub_bytes[:32]), fetched)
        info = json.loads(dec.decode())
        ip_id = info['intro_point']
    except Exception:
        ip_id = ip.id  # fallback
    print(f"[tor_mode] client discovered intro point {ip_id}")

    # Client builds circuit to RP (simulate path length l)
    client_path = random.sample([n for n in nodes if n.id not in (client.id,)], l)
    # Service builds circuit to IP
    service_path = random.sample([n for n in nodes if n.id not in (service.id,)], l)
    # Client sends rendezvous request to IP (via client's circuit) which forwards to service (via service's circuit).
    # We simulate whether any compromised node sees both ends: check intersection of compromised nodes along paths.
    client_hops = [n.id for n in client_path]
    service_hops = [n.id for n in service_path]
    intersect = set(client_hops) & set(service_hops)
    compromised_intersect = [nid for nid in intersect if nodes[nid].is_compromised]
    Pc_est = compute_Pc(N, f, l)
    print(f"[tor_mode] client_hops={client_hops}, service_hops={service_hops}")
    print(f"[tor_mode] intersect nodes={list(intersect)}, compromised among them={compromised_intersect}")
    print(f"[tor_mode] estimated P_c approx (f/N)^l = {Pc_est:.6e}")

    # Log what compromised nodes saw
    for n in compromised:
        n.log({'event': 'observed_circuit', 'node_id': n.id, 'client': client.id, 'service': service.id})

    lookup_success = 1
    _record_lookup_metrics(
        csv_path=log_csv,
        mode_label='tor',
        N=N,
        compromised_count=len(compromised),
        comp_frac=len(compromised) / N if N else 0.0,
        path_length=l,
        decoys=0,
        store_time_ms=None,
        lookup_time_ms=lookup_time_ms,
        lookup_success=lookup_success,
        nodes=nodes,
        dht=dht,
    )

    print("[tor_mode] Rendezvous handshake simulated (client & service should now communicate via RP)")
    return {'lookup_time_ms': lookup_time_ms, 'lookup_success': lookup_success}

# --------------------
# Mode: xvine_mode
# --------------------
# X-Vine idea: routing constrained to social links to reduce exposure to random malicious relays.
# We'll create a social graph (networkx) and require that all relay hops be chosen along social paths.
async def xvine_mode_sim(nodes: List[Node], dht: DHT, compromised_frac: float=0.1, log_csv: Optional[str]=None):
    print("[xvine_mode] Starting X-Vine style simulation (social-graph constrained routing)")

    N = len(nodes)
    # build random social graph (preferential attachment for some realism)
    G = nx.barabasi_albert_graph(N, 2, seed=42)
    # attach social neighbors to nodes
    for n in nodes:
        n.social_neighbors = list(G.neighbors(n.id))

    f = max(1, int(N * compromised_frac))
    compromised = random.sample(nodes, f)
    for c in compromised:
        c.is_compromised = True
    print(f"[xvine_mode] compromised nodes: {[c.id for c in compromised]}")

    # pick client and service
    service = random.choice([n for n in nodes if not n.is_compromised])
    client = random.choice([n for n in nodes if not n.is_compromised and n.id != service.id])
    print(f"[xvine_mode] client={client.id}, service={service.id}")

    # For publish: service publishes token; but storage mapping unchanged. For lookup: route must follow social paths between client and DHT store node.
    token = f"svc-{service.id}-{random.randint(1,100000)}".encode()
    token_key = sha256(token)
    dht.put(token_key, token)
    store_node = dht.key_node(token_key)
    print(f"[xvine_mode] token stored at node {store_node.id}")

    # find a social path from client to store_node using G (if no path, use fallback)
    t0 = time.time()
    try:
        soc_path = nx.shortest_path(G, source=client.id, target=store_node.id)
        lookup_success = 1
    except nx.NetworkXNoPath:
        soc_path = [client.id, store_node.id]  # fallback
        lookup_success = 0
    lookup_time_ms = (time.time() - t0) * 1000.0
    print(f"[xvine_mode] social path lookup time = {lookup_time_ms:.3f} ms")
    print(f"[xvine_mode] social path (ids) between client and store: {soc_path}")

    # choose relays only from social path (simulate relay list excluding endpoints)
    relays_ids = [nid for nid in soc_path if nid not in (client.id, store_node.id)]
    relays = [nodes[nid] for nid in relays_ids]
    compromised_seen = [r.id for r in relays if r.is_compromised]
    print(f"[xvine_mode] relays chosen: {relays_ids}; compromised among them: {compromised_seen}")

    # measure anonymity: if majority of relays compromised, risk increases
    risk = len(compromised_seen) / max(1, len(relays)) if relays else 0.0
    print(f"[xvine_mode] relay compromise fraction along social path = {risk:.3f}")

    # X-Vine reduces exposure to random relays but is vulnerable if social neighbors are sybils
    print("[xvine_mode] Simulation end. Note: this model assumes adversary cannot easily infiltrate social graph.")
    path_length = max(1, len(soc_path) - 1)
    _record_lookup_metrics(
        csv_path=log_csv,
        mode_label='xvine',
        N=N,
        compromised_count=len(compromised),
        comp_frac=len(compromised) / N if N else 0.0,
        path_length=path_length,
        decoys=0,
        store_time_ms=None,
        lookup_time_ms=lookup_time_ms,
        lookup_success=lookup_success,
        nodes=nodes,
        dht=dht,
    )
    return {'lookup_time_ms': lookup_time_ms, 'lookup_success': lookup_success}

# --------------------
# Mode: nc_dht_mode
# --------------------
# NC-DHT-like: encrypt queries, add cover traffic, and simulate PIR via fetching multiple keys and discarding decoys.
# We'll implement:
#  - Encrypted token storage where tokens are encrypted with service pub.
#  - Client performs obfuscated fetch: requests a small bucket of keys (decoys + real) from storage node.
#  - Storage node returns encrypted bucket; client decrypts locally and finds the token. This simulates PIR-like behavior.
async def nc_dht_mode_sim(nodes: List[Node], dht: DHT, compromised_frac: float=0.1, decoy_count: int=3, log_csv: Optional[str]=None):
    print("[nc_dht_mode] Starting NC-DHT-like simulation (obfuscated fetch + cover traffic)")

    N = len(nodes)
    f = max(1, int(N * compromised_frac))
    compromised = random.sample(nodes, f)
    for c in compromised:
        c.is_compromised = True
    print(f"[nc_dht_mode] compromised nodes: {[c.id for c in compromised]}")

    # pick service and client
    service = random.choice([n for n in nodes if not n.is_compromised])
    client = random.choice([n for n in nodes if not n.is_compromised and n.id != service.id])
    print(f"[nc_dht_mode] client={client.id}, service={service.id}")

    # Service creates an encrypted token (inner payload encrypted under its private key? In practice encrypted under service key / searchable scheme)
    payload = json.dumps({'contact': f'endpoint-{service.id}', 'ts': time.time()}).encode()
    enc_payload = rsa_encrypt(service.pub, payload)  # only service can decrypt; client cannot
    token = enc_payload
    token_key = sha256(token)
    store_node = dht.put(token_key, token)
    print(f"[nc_dht_mode] token stored at node {store_node.id}")

    # Client wants the token but must fetch a bucket of keys (simulate PIR): prepare list of keys including decoys
    decoy_keys = []
    for _ in range(decoy_count):
        decoy = sha256(f"decoy-{random.random()}".encode())
        # make sure some decoys are stored somewhere
        dht.put(decoy, b"decoy-data")
        decoy_keys.append(decoy)
    bucket = [token_key] + decoy_keys
    random.shuffle(bucket)
    print(f"[nc_dht_mode] client will request bucket of {len(bucket)} keys from storage node {store_node.id}")

    # Client issues a single request to storage node asking for bucket (simulating PIR fetch).
    # Compromised nodes see request but cannot know which key is real because bucket includes decoys.
    store_node.log({'event': 'bucket_request', 'client': client.id, 'bucket_len': len(bucket)})

    # Storage node returns encrypted blobs for all keys in bucket (simulated)
    t0 = time.time()
    response_bucket = []
    for k in bucket:
        blob = dht.get(k)
        response_bucket.append((k.hex(), blob if blob is not None else b''))
    lookup_time_ms = (time.time() - t0) * 1000.0
    print(f"[nc_dht_mode] bucket retrieval time = {lookup_time_ms:.3f} ms")

    # Client scans and tries to decrypt each blob using service pub (in real NC-DHT client wouldn't have service priv; here for simulation we show client finds nothing)
    found = False
    for khex, blob in response_bucket:
        if not blob:
            continue
        # try to decrypt with service pub? That will not succeed -- simulate that only the owner can read
        # In NC-DHT the token may be encrypted under a shared secret or use searchable encryption; here we just mark presence.
        if khex == token_key.hex():
            found = True
    print(f"[nc_dht_mode] client retrieved bucket; real token present: {found}")

    # Add cover traffic: simulate periodic random bucket fetches by other nodes
    cover_fetches = 5
    cover_seen = 0
    for _ in range(cover_fetches):
        other = random.choice([n for n in nodes if n.id != client.id])
        # random bucket fetch
        other_bucket = [sha256(f"cover-{random.random()}".encode()) for _ in range(decoy_count)]
        # logging by compromised nodes
        for c in compromised:
            c.log({'event': 'cover_fetch', 'node': other.id})
        cover_seen += 1
    print(f"[nc_dht_mode] simulated {cover_fetches} cover fetches to increase anonymity (decoys)")

    # Estimate information leakage: probability that adversary observing storage node can distinguish real request
    # Simplified metric: 1/(bucket_size)
    leak_prob = 1.0 / (len(bucket))
    print(f"[nc_dht_mode] simplified leakage estimate (1/bucket_size) = {leak_prob:.3f}")
    lookup_success = 1 if found else 0
    _record_lookup_metrics(
        csv_path=log_csv,
        mode_label='nc_dht',
        N=N,
        compromised_count=len(compromised),
        comp_frac=len(compromised) / N if N else 0.0,
        path_length=1,
        decoys=decoy_count,
        store_time_ms=None,
        lookup_time_ms=lookup_time_ms,
        lookup_success=lookup_success,
        nodes=nodes,
        dht=dht,
        nc_leakage=leak_prob,
    )
    return {'lookup_time_ms': lookup_time_ms, 'lookup_success': lookup_success}

# --------------------
# Main runner
# --------------------
def create_nodes(n: int) -> List[Node]:
    nodes = [Node(i) for i in range(n)]
    return nodes

async def main(mode: str, n_nodes: int = 50, csv_path: Optional[str] = None):
    random.seed(12345)
    nodes = create_nodes(n_nodes)
    dht = DHT(nodes)

    csv_target = os.path.abspath(csv_path) if csv_path else None

    if mode == 'tor_mode':
        await tor_mode_sim(nodes, dht, compromised_frac=0.12, log_csv=csv_target)
    elif mode == 'xvine_mode':
        await xvine_mode_sim(nodes, dht, compromised_frac=0.12, log_csv=csv_target)
    elif mode == 'nc_dht_mode':
        await nc_dht_mode_sim(nodes, dht, compromised_frac=0.12, decoy_count=3, log_csv=csv_target)
    else:
        print("Unknown mode. choose: tor_mode | xvine_mode | nc_dht_mode")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Simulate anonymous peer discovery modes")
    parser.add_argument('--mode', type=str, required=True, help='tor_mode | xvine_mode | nc_dht_mode')
    parser.add_argument('--n', type=int, default=50, help='number of nodes')
    parser.add_argument('--csv', type=str, default='perf_results.csv', help='CSV file to append metrics to')
    args = parser.parse_args()
    asyncio.run(main(args.mode, args.n, args.csv))

