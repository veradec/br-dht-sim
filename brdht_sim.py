#!/usr/bin/env python3
"""
brdht_sim.py

A simple prototype/simulation of Blind Rendezvous DHT concepts:
- Rendezvous token generation and blinded storage in a DHT keyspace.
- Onion-style layered encryption for publish and lookup.
- Oblivious multi-hop forwarding (simulated).
- Basic adversary that controls f nodes and inspects messages.

This is a demonstration prototype for research and experimentation.
"""

import asyncio
import random
import hashlib
import json
import time
from typing import Dict, List, Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hmac
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

# --------------------
# Utility crypto funcs
# --------------------

backend = default_backend()

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def gen_rsa_keypair() -> Tuple:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=backend)
    pub = key.public_key()
    return key, pub

def rsa_encrypt(pub, data: bytes) -> bytes:
    return pub.encrypt(data,
                       padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=None))

def rsa_decrypt(priv, data: bytes) -> bytes:
    return priv.decrypt(data,
                        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=None))

def derive_aes_key(seed: bytes, info: bytes = b'brdht') -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info, backend=backend)
    return hkdf.derive(seed)

def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    iv = sha256(key)[:16]  # deterministic IV for prototype; in production use random IV per message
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
# Core simulation types
# --------------------

class Token:
    """Rendezvous token structure."""
    def __init__(self, service_id: str, owner_pub_bytes: bytes, nonce: bytes, expiry_ts: float, enc_payload: bytes, signature: bytes = b''):
        self.service_id = service_id
        self.owner_pub = owner_pub_bytes
        self.nonce = nonce
        self.expiry = expiry_ts
        self.enc_payload = enc_payload  # encrypted inner payload
        self.signature = signature

    def serialize(self) -> bytes:
        obj = {
            'service_id': self.service_id,
            'owner_pub': self.owner_pub.hex(),
            'nonce': self.nonce.hex(),
            'expiry': self.expiry,
            'enc_payload': self.enc_payload.hex(),
            'signature': self.signature.hex()
        }
        return json.dumps(obj).encode()

    @staticmethod
    def deserialize(b: bytes) -> 'Token':
        obj = json.loads(b.decode())
        return Token(
            service_id=obj['service_id'],
            owner_pub_bytes=bytes.fromhex(obj['owner_pub']),
            nonce=bytes.fromhex(obj['nonce']),
            expiry_ts=obj['expiry'],
            enc_payload=bytes.fromhex(obj['enc_payload']),
            signature=bytes.fromhex(obj['signature'])
        )

# --------------------
# DHT overlay (toy)
# --------------------

class Node:
    def __init__(self, node_id: int):
        self.id = node_id
        self.priv, self.pub = gen_rsa_keypair()
        self.pub_bytes = self.pub.public_bytes(encoding=serialization.Encoding.PEM,
                                               format=serialization.PublicFormat.SubjectPublicKeyInfo)
        self.store: Dict[str, bytes] = {}  # key -> token bytes
        self.neighbors: List['Node'] = []
        self.is_compromised: bool = False  # adversary control
        # message inspection log for compromised nodes
        self.inspect_log: List[dict] = []

    def store_token(self, key: str, token_bytes: bytes):
        self.store[key] = token_bytes

    def get_token(self, key: str) -> Optional[bytes]:
        return self.store.get(key, None)

    def log_inspect(self, info: dict):
        if self.is_compromised:
            self.inspect_log.append(info)

# Simple DHT: store key at node with id = key_hash % N
class DHT:
    def __init__(self, nodes: List[Node]):
        self.nodes = nodes
        self.N = len(nodes)

    def key_to_node(self, key: bytes) -> Node:
        h = int.from_bytes(sha256(key), 'big')
        idx = h % self.N
        return self.nodes[idx]

    def put(self, key: bytes, token_bytes: bytes):
        node = self.key_to_node(key)
        node.store_token(key.hex(), token_bytes)

    def get(self, key: bytes) -> Optional[bytes]:
        node = self.key_to_node(key)
        return node.get_token(key.hex())

# --------------------
# Onion routing helpers
# --------------------

def build_onion(message: bytes, path: List[Node]) -> bytes:
    """
    Build a layered onion where each layer is:
      rsa_encrypt(next_pub, aes_key || aes_encrypt(aes_key, payload))
    For prototype we:
      - generate per-hop AES key derived from path+index
      - encrypt payload with that AES key and then RSA-encrypt the AES key for the next hop's public key
    The receiver of layer decrypts RSA-> obtains aes key -> decrypts payload to get inner layer.
    """
    payload = message
    # build layers from last hop to first
    for hop in reversed(path):
        # derive per-hop symmetric key from hop pub + random salt (here use sha on payload for determinism)
        salt = sha256(payload)[:16]
        aes_key = derive_aes_key(salt + hop.pub_bytes)
        enc_payload = aes_encrypt(aes_key, payload)
        # now encrypt AES key with hop's RSA public key
        wrapped_key = rsa_encrypt(hop.pub, aes_key)
        layer = json.dumps({
            'wrapped_key': wrapped_key.hex(),
            'enc_payload': enc_payload.hex()
        }).encode()
        payload = layer
    return payload

def peel_onion(layer_bytes: bytes, priv_key) -> Optional[bytes]:
    """
    The hop receives a layer_bytes and tries to RSA-decrypt the wrapped_key to get AES key.
    If decryption fails (not intended for this hop) return None.
    """
    try:
        obj = json.loads(layer_bytes.decode())
        wrapped_key = bytes.fromhex(obj['wrapped_key'])
        enc_payload = bytes.fromhex(obj['enc_payload'])
        aes_key = rsa_decrypt(priv_key, wrapped_key)
        inner = aes_decrypt(aes_key, enc_payload)
        return inner
    except Exception:
        return None

# --------------------
# BR-DHT operations (publish/lookup)
# --------------------

async def oblivious_store(dht: DHT, publisher: Node, token: Token, path_length: int = 4):
    """
    Simulate publishing the token into the DHT via an oblivious multi-hop path:
    - compute token key = H'(T)  (here use sha256 of serialized token)
    - choose a path of random relays (excluding publisher)
    - build onion and forward through path; final step stores token at DHT location (simulated)
    """
    token_bytes = token.serialize()
    token_key = sha256(token_bytes)
    # choose random relays
    relays = random.sample([n for n in dht.nodes if n.id != publisher.id], min(path_length, len(dht.nodes)-1))
    path = relays + [publisher]  # final layer could be publisher (design choice). For prototype, include publisher.
    onion = build_onion(b'STORE:' + token_bytes, path)
    # forward onion hop-by-hop
    payload = onion
    for hop in relays:
        # compromised nodes log onion meta
        hop.log_inspect({'type': 'STORE_ONION', 'node_id': hop.id, 'seen': True})
        inner = peel_onion(payload, hop.priv)
        if inner is None:
            # not intended for this hop (shouldn't happen in our deterministic onion build)
            payload = payload
        else:
            # forward inner to next hop as-is
            payload = inner
    # Final action: compute DHT storage and store there
    # (In a real system, final hop would issue DHT STORE; here we directly store)
    dht.put(token_key, token_bytes)
    # logging at the node that stores the token
    store_node = dht.key_to_node(token_key)
    store_node.log_inspect({'type': 'TOKEN_STORED', 'key': token_key.hex(), 'stored_by': store_node.id})

    return token_key

async def oblivious_lookup(dht: DHT, requester: Node, token_key: bytes, path_length: int = 4) -> Optional[Token]:
    """
    Simulate an oblivious lookup:
    - requester picks relays and builds onion to query DHT node
    - message travels through relays to the DHT node that holds token
    - response is returned through reverse onion
    """
    target_node = dht.key_to_node(token_key)
    # choose random relays excluding requester and target_node
    choices = [n for n in dht.nodes if n.id not in (requester.id, target_node.id)]
    relays = random.sample(choices, min(path_length, len(choices)))
    # build onion directing to target_node (we include the target's pub in last layer)
    path = relays + [target_node]
    onion = build_onion(b'LOOKUP:' + token_key, path)
    payload = onion
    # forward onion
    for hop in relays:
        hop.log_inspect({'type': 'LOOKUP_ONION', 'node_id': hop.id, 'seen': True})
        inner = peel_onion(payload, hop.priv)
        if inner is None:
            payload = payload
        else:
            payload = inner
    # reach target
    token_bytes = target_node.get_token(token_key.hex())
    # target prepares reply onion: encrypt payload for reverse path (reverse relays)
    if token_bytes is None:
        return None
    reply_payload = b'REPLY:' + token_bytes
    reverse_path = list(reversed(relays)) + [requester]
    reply_onion = build_onion(reply_payload, reverse_path)
    # simulate reply traversal
    payload = reply_onion
    for hop in reverse_path:
        hop.log_inspect({'type': 'REPLY_ONION', 'node_id': hop.id, 'seen': hop.is_compromised})
        inner = peel_onion(payload, hop.priv)
        if inner is None:
            payload = payload
        else:
            payload = inner
    # requester peels final
    if payload.startswith(b'REPLY:'):
        token_bytes = payload[len(b'REPLY:'):]
        return Token.deserialize(token_bytes)
    else:
        return None

# --------------------
# Adversary utilities
# --------------------

def compromise_random_nodes(nodes: List[Node], f: int) -> List[Node]:
    chosen = random.sample(nodes, min(f, len(nodes)))
    for n in chosen:
        n.is_compromised = True
    return chosen

def compromise_fraction(nodes: List[Node], frac: float) -> List[Node]:
    f = max(1, int(len(nodes)*frac))
    return compromise_random_nodes(nodes, f)

# --------------------
# Scenario / run
# --------------------

def create_network(n_nodes: int) -> Tuple[List[Node], DHT]:
    nodes = [Node(i) for i in range(n_nodes)]
    # naive neighbor assignment (for realism we won't use it heavily)
    for n in nodes:
        # neighbors = 4 random nodes
        n.neighbors = random.sample([x for x in nodes if x.id != n.id], min(4, n_nodes-1))
    dht = DHT(nodes)
    return nodes, dht

def generate_token(service_id: str, owner: Node, lifetime_sec: int = 300) -> Token:
    nonce = random.randbytes(16) if hasattr(random, 'randbytes') else random.getrandbits(128).to_bytes(16, 'big')
    expiry = time.time() + lifetime_sec
    # inner payload: temp contact info (for prototype, symmetric key encrypted with owner's pub)
    contact_info = json.dumps({'contact': f'endpoint-for-{service_id}', 'ts': time.time()}).encode()
    # encrypt contact_info under owner's pub RSA so only owner can decrypt (simulate owner-controlled data)
    enc_payload = rsa_encrypt(owner.pub, contact_info)
    token = Token(service_id=service_id, owner_pub_bytes=owner.pub_bytes, nonce=nonce, expiry_ts=expiry, enc_payload=enc_payload, signature=b'')
    return token

def compute_compromise_probability(N: int, f: int, l: int) -> float:
    return (f / N) ** l

async def run():
    random.seed(42)
    N = 50
    nodes, dht = create_network(N)
    # compromise f nodes
    f = 5
    compromised = compromise_random_nodes(nodes, f)
    print(f"Compromised nodes: {[n.id for n in compromised]}")

    # pick publisher and requester
    publisher = random.choice([n for n in nodes if not n.is_compromised])
    requester = random.choice([n for n in nodes if (not n.is_compromised and n.id != publisher.id)])
    print(f"Publisher: {publisher.id}, Requester: {requester.id}")

    # generate token and obliviously store
    token = generate_token('example-service', publisher)
    token_key = await oblivious_store(dht, publisher, token, path_length=4)
    print(f"Token stored at key (hex): {token_key.hex()[:16]}... stored node id: {dht.key_to_node(token_key).id}")

    # perform oblivious lookup
    recovered_token = await oblivious_lookup(dht, requester, token_key, path_length=4)
    if recovered_token:
        print("Requester successfully retrieved token.")
        # requester cannot decrypt inner payload (it was encrypted under publisher's pub)
    else:
        print("Lookup failed.")

    Pc = compute_compromise_probability(N, f, l=4)
    print(f"Probability of end-to-end compromise P_c = (f/N)^l = {Pc:.6e}")

    # Inspect logs on compromised nodes
    print("\nInspection logs from compromised nodes (sample):")
    for c in compromised[:5]:
        print(f"Node {c.id} saw {len(c.inspect_log)} events; sample: {c.inspect_log[:3]}")

if __name__ == '__main__':
    asyncio.run(run())

