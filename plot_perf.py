#!/usr/bin/env python3
"""
plot_perf.py

Reads a perf_results.csv produced by the simulations and generates comparison plots.

Outputs:
  - plots/lookup_time_boxplot.png
  - plots/lookup_time_avg_bar.png
  - plots/lookup_success_rate.png
  - plots/storage_bytes_bar.png
  - plots/lookup_vs_storage_scatter.png

CLI:
  python plot_perf.py --csv perf_results.csv --outdir plots --show
"""

import argparse
import csv
import math
import os
from collections import defaultdict
from statistics import mean, pstdev
from typing import Dict, List, Optional, Tuple, Any


def _safe_float(v: Any) -> Optional[float]:
    if v is None:
        return None
    if isinstance(v, (float, int)):
        return float(v)
    s = str(v).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def load_results(csv_path: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with open(csv_path, 'r', newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            # normalize types where useful
            row['mode'] = (row.get('mode') or '').strip()
            row['trial'] = int(row['trial']) if (row.get('trial') and row['trial'].strip().isdigit()) else None
            for key in (
                'N','f','comp_frac','path_length','decoys',
                'store_time_ms','lookup_time_ms','total_messages_observed',
                'storage_bytes_total','P_c_estimate','anonymity_set_size','nc_leakage_estimate'
            ):
                if key in row:
                    row[key] = _safe_float(row.get(key))
            # success may be blank or non-integer in some lines
            succ = row.get('lookup_success')
            try:
                row['lookup_success'] = int(succ) if succ is not None and str(succ).strip() != '' else None
            except ValueError:
                row['lookup_success'] = None
            rows.append(row)
    return rows


def group_by_mode(rows: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        m = r.get('mode') or 'unknown'
        grouped[m].append(r)
    return grouped


def _ensure_outdir(outdir: str):
    outdir = os.path.abspath(outdir)
    os.makedirs(outdir, exist_ok=True)
    return outdir


def _import_matplotlib():
    try:
        import matplotlib.pyplot as plt  # type: ignore
        return plt
    except Exception as e:
        raise RuntimeError(
            "matplotlib is required for plotting. Install via: pip install matplotlib"
        ) from e


def plot_lookup_time_boxplot(grouped: Dict[str, List[Dict[str, Any]]], outdir: str):
    plt = _import_matplotlib()
    modes = []
    data = []
    for mode, rows in grouped.items():
        vals = [r['lookup_time_ms'] for r in rows if r.get('lookup_time_ms') is not None]
        if not vals:
            continue
        modes.append(mode)
        data.append(vals)
    if not data:
        return
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.boxplot(data, labels=modes, showfliers=False)
    ax.set_title('Lookup Time by Mode (ms)')
    ax.set_ylabel('Lookup time (ms)')
    ax.grid(True, linestyle='--', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, 'lookup_time_boxplot.png'), dpi=150)
    plt.close(fig)


def plot_lookup_time_avg_bar(grouped: Dict[str, List[Dict[str, Any]]], outdir: str):
    plt = _import_matplotlib()
    modes = []
    avgs = []
    errs = []
    for mode, rows in grouped.items():
        vals = [r['lookup_time_ms'] for r in rows if r.get('lookup_time_ms') is not None]
        if not vals:
            continue
        modes.append(mode)
        avgs.append(mean(vals))
        errs.append(pstdev(vals) if len(vals) > 1 else 0.0)
    if not modes:
        return
    fig, ax = plt.subplots(figsize=(8, 5))
    x = list(range(len(modes)))
    ax.bar(x, avgs, yerr=errs, capsize=4)
    ax.set_xticks(x, modes)
    ax.set_title('Average Lookup Time by Mode (ms)')
    ax.set_ylabel('Avg lookup time (ms)')
    ax.grid(True, axis='y', linestyle='--', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, 'lookup_time_avg_bar.png'), dpi=150)
    plt.close(fig)


def plot_success_rate_bar(grouped: Dict[str, List[Dict[str, Any]]], outdir: str):
    plt = _import_matplotlib()
    modes = []
    rates = []
    for mode, rows in grouped.items():
        succs = [r['lookup_success'] for r in rows if r.get('lookup_success') is not None]
        if not succs:
            continue
        rate = sum(1 for s in succs if s) / len(succs) if succs else 0.0
        modes.append(mode)
        rates.append(rate)
    if not modes:
        return
    fig, ax = plt.subplots(figsize=(8, 5))
    x = list(range(len(modes)))
    ax.bar(x, rates)
    ax.set_xticks(x, modes)
    ax.set_ylim(0, 1)
    ax.set_title('Lookup Success Rate by Mode')
    ax.set_ylabel('Success rate')
    ax.grid(True, axis='y', linestyle='--', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, 'lookup_success_rate.png'), dpi=150)
    plt.close(fig)


def plot_storage_bytes_bar(grouped: Dict[str, List[Dict[str, Any]]], outdir: str):
    plt = _import_matplotlib()
    modes = []
    avgs = []
    for mode, rows in grouped.items():
        vals = [r['storage_bytes_total'] for r in rows if r.get('storage_bytes_total') is not None]
        if not vals:
            continue
        modes.append(mode)
        avgs.append(mean(vals))
    if not modes:
        return
    fig, ax = plt.subplots(figsize=(8, 5))
    x = list(range(len(modes)))
    ax.bar(x, avgs)
    ax.set_xticks(x, modes)
    ax.set_title('Average Storage Used by Mode (bytes)')
    ax.set_ylabel('Avg storage bytes')
    ax.grid(True, axis='y', linestyle='--', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, 'storage_bytes_bar.png'), dpi=150)
    plt.close(fig)


def plot_lookup_vs_storage_scatter(grouped: Dict[str, List[Dict[str, Any]]], outdir: str):
    plt = _import_matplotlib()
    fig, ax = plt.subplots(figsize=(7, 5))
    colors = {
        'brdht': '#1f77b4',
        'tor': '#ff7f0e',
        'xvine': '#2ca02c',
        'nc_dht': '#d62728',
    }
    any_points = False
    for mode, rows in grouped.items():
        xs = []
        ys = []
        for r in rows:
            lt = r.get('lookup_time_ms')
            st = r.get('storage_bytes_total')
            if lt is None or st is None:
                continue
            xs.append(st)
            ys.append(lt)
        if xs and ys:
            any_points = True
            ax.scatter(xs, ys, label=mode, alpha=0.7, s=30, c=colors.get(mode, None))
    if not any_points:
        plt.close(fig)
        return
    ax.set_title('Lookup Time vs Total Storage')
    ax.set_xlabel('Storage bytes total')
    ax.set_ylabel('Lookup time (ms)')
    ax.grid(True, linestyle='--', alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, 'lookup_vs_storage_scatter.png'), dpi=150)
    plt.close(fig)


def main():
    p = argparse.ArgumentParser(description="Generate plots from perf_results.csv")
    p.add_argument('--csv', type=str, default='perf_results.csv', help='Input CSV path')
    p.add_argument('--outdir', type=str, default='plots', help='Output directory for images')
    p.add_argument('--show', action='store_true', help='Show plots interactively (requires matplotlib)')
    args = p.parse_args()

    csv_path = os.path.abspath(args.csv)
    outdir = _ensure_outdir(args.outdir)

    rows = load_results(csv_path)
    grouped = group_by_mode(rows)

    # Generate all plots
    plot_lookup_time_boxplot(grouped, outdir)
    plot_lookup_time_avg_bar(grouped, outdir)
    plot_success_rate_bar(grouped, outdir)
    plot_storage_bytes_bar(grouped, outdir)
    plot_lookup_vs_storage_scatter(grouped, outdir)

    if args.show:
        plt = _import_matplotlib()
        # Show a quick summary figure: average lookup time
        modes = []
        avgs = []
        for mode, rows in grouped.items():
            vals = [r['lookup_time_ms'] for r in rows if r.get('lookup_time_ms') is not None]
            if not vals:
                continue
            modes.append(mode)
            avgs.append(mean(vals))
        if modes:
            fig, ax = plt.subplots(figsize=(7, 4))
            x = list(range(len(modes)))
            ax.bar(x, avgs)
            ax.set_xticks(x, modes)
            ax.set_title('Average Lookup Time (ms)')
            ax.set_ylabel('Avg lookup time (ms)')
            ax.grid(True, axis='y', linestyle='--', alpha=0.3)
            fig.tight_layout()
        plt.show()


if __name__ == '__main__':
    main()


