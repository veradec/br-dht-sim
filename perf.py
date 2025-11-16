#!/usr/bin/env python3
"""
perf.py

Performance & anonymity experiment harness for:
 - brdht_sim.py  (BR-DHT prototype)
 - app.py        (tor_mode_sim, xvine_mode_sim, nc_dht_mode_sim)

Produces CSV output and an aggregate summary printed to stdout.

Metrics gathered (per trial):
 - mode, trial_id, N, f, comp_frac, path_length, decoys
 - store_time_ms, lookup_time_ms, lookup_success (0/1)
 - total_messages_observed (sum of logs across compromised nodes)
 - storage_bytes_total
 - P_c_estimate
 - anonymity_set_size (N - f)
 - nc_leakage_estimate (if applicable; 1/bucket_size)
"""

import argparse
import asyncio
import csv
import math
import os
import statistics
import sys
import time
from typing import Dict, List, Tuple

# Import user modules (assumes they are in the same directory)
import importlib

try:
    br = importlib.import_module('brdht_sim')
except Exception as e:
    print("Error importing brdht_sim.py:", e)
    raise

try:
    app = importlib.import_module('app')
except Exception as e:
    print("Error importing app.py:", e)
    raise


# -------------------------
# Helpers to compute metrics
# -------------------------

def sum_inspect_logs_br(nodes: List) -> int:
    # brdht_sim.Node has inspect_log attribute
    s = 0
    for n in nodes:
        s += len(getattr(n, 'inspect_log', []))
    return s

def sum_logs_app(nodes: List) -> int:
    # app.Node has logs attribute
    s = 0
    for n in nodes:
        s += len(getattr(n, 'logs', []))
    return s

def total_storage_bytes_br(dht: br.DHT) -> int:
    total = 0
    for n in dht.nodes:
        for v in n.store.values():
            if v:
                total += len(v)
    return total

def total_storage_bytes_app(dht: app.DHT) -> int:
    total = 0
    for n in dht.nodes:
        for v in n.store.values():
            if v:
                # values in app may be bytes or other; handle both
                total += len(v) if isinstance(v, (bytes, bytearray)) else len(str(v).encode())
    return total

# -------------------------
# BR-DHT trial runner
# -------------------------

async def run_br_trial(trial_id: int, N: int, comp_frac: float, path_length: int):
    nodes, dht = br.create_network(N)
    f_nodes = max(1, int(N * comp_frac))
    compromised = br.compromise_random_nodes(nodes, f_nodes)

    # pick publisher and requester (non-compromised preferred)
    publisher = None
    requester = None
    for n in nodes:
        if not n.is_compromised:
            if publisher is None:
                publisher = n
            elif requester is None and n.id != publisher.id:
                requester = n
        if publisher and requester:
            break
    if publisher is None or requester is None:
        # fallback random picks
        publisher = nodes[0]
        requester = nodes[1]

    # generate token
    token = br.generate_token('perf-service', publisher, lifetime_sec=600)

    # store (publish) via oblivious_store
    t0 = time.time()
    token_key = await br.oblivious_store(dht, publisher, token, path_length=path_length)
    store_time_ms = (time.time() - t0) * 1000.0

    # lookup
    t0 = time.time()
    recovered = await br.oblivious_lookup(dht, requester, token_key, path_length=path_length)
    lookup_time_ms = (time.time() - t0) * 1000.0
    lookup_success = 1 if recovered is not None else 0

    # messages observed (approx)
    total_messages = sum_inspect_logs_br(nodes)

    # storage bytes
    storage_bytes = total_storage_bytes_br(dht)

    Pc = br.compute_compromise_probability(N, f_nodes, path_length)

    anonymity_set = N - f_nodes

    return {
        'mode': 'brdht',
        'trial': trial_id,
        'N': N,
        'f': f_nodes,
        'comp_frac': comp_frac,
        'path_length': path_length,
        'decoys': 0,
        'store_time_ms': store_time_ms,
        'lookup_time_ms': lookup_time_ms,
        'lookup_success': lookup_success,
        'total_messages_observed': total_messages,
        'storage_bytes_total': storage_bytes,
        'P_c_estimate': Pc,
        'anonymity_set_size': anonymity_set,
        'nc_leakage_estimate': None
    }


# -------------------------
# TOR trial runner (uses app.tor_mode_sim)
# -------------------------
# app.tor_mode_sim builds and logs internally; we call it and then derive metrics.

async def run_tor_trial(trial_id: int, N:int, comp_frac:float, path_length:int):
    nodes = app.create_nodes(N)
    dht = app.DHT(nodes)
    # Clear any logs / stores
    for n in nodes:
        n.store = {}
        n.logs = []

    # run the tor-mode sim (it logs internally and sets node.logs for compromised)
    sim_results = await app.tor_mode_sim(nodes, dht, compromised_frac=comp_frac)

    # estimate metrics:
    # app.tor_mode_sim doesn't return store/lookup times; we can approximate with synthetic runs:
    # - storage_bytes_total: sum of stored values
    storage_bytes = total_storage_bytes_app(dht)
    total_messages = sum_logs_app(nodes)

    f_nodes = max(1, int(N * comp_frac))
    Pc = (f_nodes / N) ** path_length if N>0 else 1.0
    anonymity_set = N - f_nodes

    # We cannot directly measure store/lookup times from tor_mode_sim; set to None
    return {
        'mode': 'tor',
        'trial': trial_id,
        'N': N,
        'f': f_nodes,
        'comp_frac': comp_frac,
        'path_length': path_length,
        'decoys': 0,
        'store_time_ms': None,
        'lookup_time_ms': sim_results.get('lookup_time_ms'),
        'lookup_success': sim_results.get('lookup_success'),
        'total_messages_observed': total_messages,
        'storage_bytes_total': storage_bytes,
        'P_c_estimate': Pc,
        'anonymity_set_size': anonymity_set,
        'nc_leakage_estimate': None
    }


# -------------------------
# XVINE trial runner (uses app.xvine_mode_sim)
# -------------------------

async def run_xvine_trial(trial_id: int, N:int, comp_frac:float, path_length:int):
    nodes = app.create_nodes(N)
    dht = app.DHT(nodes)
    for n in nodes:
        n.store = {}
        n.logs = []

    sim_results = await app.xvine_mode_sim(nodes, dht, compromised_frac=comp_frac)

    storage_bytes = total_storage_bytes_app(dht)
    total_messages = sum_logs_app(nodes)

    f_nodes = max(1, int(N * comp_frac))
    Pc = (f_nodes / N) ** path_length if N>0 else 1.0
    anonymity_set = N - f_nodes

    return {
        'mode': 'xvine',
        'trial': trial_id,
        'N': N,
        'f': f_nodes,
        'comp_frac': comp_frac,
        'path_length': path_length,
        'decoys': 0,
        'store_time_ms': None,
        'lookup_time_ms': sim_results.get('lookup_time_ms'),
        'lookup_success': sim_results.get('lookup_success'),
        'total_messages_observed': total_messages,
        'storage_bytes_total': storage_bytes,
        'P_c_estimate': Pc,
        'anonymity_set_size': anonymity_set,
        'nc_leakage_estimate': None
    }


# -------------------------
# NC-DHT trial runner (uses app.nc_dht_mode_sim)
# -------------------------

async def run_nc_trial(trial_id: int, N:int, comp_frac:float, path_length:int, decoys:int):
    nodes = app.create_nodes(N)
    dht = app.DHT(nodes)
    for n in nodes:
        n.store = {}
        n.logs = []

    sim_results = await app.nc_dht_mode_sim(nodes, dht, compromised_frac=comp_frac, decoy_count=decoys)

    storage_bytes = total_storage_bytes_app(dht)
    total_messages = sum_logs_app(nodes)

    f_nodes = max(1, int(N * comp_frac))
    Pc = (f_nodes / N) ** path_length if N>0 else 1.0
    anonymity_set = N - f_nodes
    leakage = 1.0 / (decoys + 1) if decoys + 1 > 0 else None

    return {
        'mode': 'nc_dht',
        'trial': trial_id,
        'N': N,
        'f': f_nodes,
        'comp_frac': comp_frac,
        'path_length': path_length,
        'decoys': decoys,
        'store_time_ms': None,
        'lookup_time_ms': sim_results.get('lookup_time_ms'),
        'lookup_success': sim_results.get('lookup_success'),
        'total_messages_observed': total_messages,
        'storage_bytes_total': storage_bytes,
        'P_c_estimate': Pc,
        'anonymity_set_size': anonymity_set,
        'nc_leakage_estimate': leakage
    }


# -------------------------
# Analysis function
# -------------------------
def analyze_results(csv_file: str):
    """Analyzes the CSV file to report on lookup latency."""
    if not os.path.exists(csv_file):
        print(f"Error: Analysis file not found at {csv_file}")
        return

    results = {}
    with open(csv_file, 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            mode = row.get('mode')
            if not mode:
                continue
            if mode not in results:
                results[mode] = []
            
            try:
                lookup_time = row.get('lookup_time_ms')
                if lookup_time and lookup_time.strip():
                    results[mode].append(float(lookup_time))
            except (ValueError, TypeError):
                continue

    print("\n=== Lookup Latency Analysis ===")
    for mode, latencies in results.items():
        if latencies:
            avg_latency = statistics.mean(latencies)
            print(f"  Mode: {mode}")
            print(f"    Average lookup time (ms): {avg_latency:.4f}")
        else:
            print(f"  Mode: {mode}")
            print(f"    No lookup time data available.")


# -------------------------
# Experiment orchestrator
# -------------------------

async def run_experiments(modes: List[str], trials: int, N: int, comp_frac: float, path_length: int, decoys: int, out_csv: str):
    fieldnames = [
        'mode','trial','N','f','comp_frac','path_length','decoys',
        'store_time_ms','lookup_time_ms','lookup_success',
        'total_messages_observed','storage_bytes_total','P_c_estimate','anonymity_set_size','nc_leakage_estimate'
    ]

    # open CSV
    with open(out_csv, 'w', newline='') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()

        results = {m: [] for m in modes}

        for t in range(1, trials+1):
            for m in modes:
                if m == 'brdht':
                    res = await run_br_trial(t, N, comp_frac, path_length)
                elif m == 'tor':
                    res = await run_tor_trial(t, N, comp_frac, path_length)
                elif m == 'xvine':
                    res = await run_xvine_trial(t, N, comp_frac, path_length)
                elif m == 'nc_dht':
                    res = await run_nc_trial(t, N, comp_frac, path_length, decoys)
                else:
                    raise ValueError(f"Unknown mode: {m}")

                writer.writerow(res)
                csvfile.flush()
                results[m].append(res)

            # simple progress
            if t % max(1, trials//10) == 0:
                print(f"[progress] completed trial {t}/{trials}")

    # aggregate and print summary
    print("\n=== Aggregate Summary ===")
    for m in modes:
        group = results[m]
        if not group:
            continue

        def mean_or_none(key):
            vals = [g[key] for g in group if g[key] is not None]
            return statistics.mean(vals) if vals else None

        print(f"\nMode: {m}")
        print(f"  Trials: {len(group)}")
        print(f"  N (fixed): {N}")
        print(f"  Compromised (f): {group[0]['f']} (frac={comp_frac})")
        print(f"  Path length used: {path_length}")
        print(f"  Decoys (nc_dht): {decoys if m=='nc_dht' else 'N/A'}")
        print(f"  Avg store time (ms): {mean_or_none('store_time_ms')}")
        print(f"  Avg lookup time (ms): {mean_or_none('lookup_time_ms')}")
        # lookup success only applicable for brdht
        if m == 'brdht':
            succ = [g['lookup_success'] for g in group if g['lookup_success'] is not None]
            print(f"  Lookup success rate: {sum(succ)/len(succ):.3f} ({sum(succ)}/{len(succ)})")
        print(f"  Avg total_messages_observed: {mean_or_none('total_messages_observed')}")
        print(f"  Avg storage_bytes_total: {mean_or_none('storage_bytes_total')}")
        print(f"  Avg P_c_estimate: {mean_or_none('P_c_estimate')}")
        print(f"  Avg anonymity_set_size: {mean_or_none('anonymity_set_size')}")
        if m == 'nc_dht':
            print(f"  Avg nc leakage estimate (1/bucket_size): {mean_or_none('nc_leakage_estimate')}")

    print(f"\nDetailed per-trial results written to: {out_csv}")


# -------------------------
# CLI
# -------------------------

def parse_modes(s: str) -> List[str]:
    toks = [x.strip().lower() for x in s.split(',') if x.strip()]
    allowed = {'brdht','tor','xvine','nc_dht','nc'}
    # allow nc alias
    mapped = []
    for tk in toks:
        if tk == 'nc':
            mapped.append('nc_dht')
        elif tk in allowed:
            mapped.append('nc_dht' if tk=='nc_dht' else tk)
        else:
            mapped.append(tk)
    return mapped

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--trials', type=int, default=20, help='number of independent trials per mode')
    p.add_argument('--modes', type=str, default='brdht,tor,xvine,nc_dht', help='comma-separated modes: brdht,tor,xvine,nc_dht')
    p.add_argument('--n', type=int, default=50, help='number of nodes (N)')
    p.add_argument('--comp_frac', type=float, default=0.1, help='fraction of nodes compromised (0..1)')
    p.add_argument('--path_length', type=int, default=4, help='path length / circuit length parameter l')
    p.add_argument('--decoys', type=int, default=3, help='decoy bucket size for NC-DHT (number of decoys)')
    p.add_argument('--out', type=str, default='perf_results.csv', help='CSV output file')
    p.add_argument('--analyze', action='store_true', help='Analyze the output file instead of running experiments')
    args = p.parse_args()

    if args.analyze:
        analyze_results(args.out)
    else:
        modes = parse_modes(args.modes)
        print(f"Running modes: {modes}")
        asyncio.run(run_experiments(modes, args.trials, args.n, args.comp_frac, args.path_length, args.decoys, args.out))

if __name__ == '__main__':
    main()