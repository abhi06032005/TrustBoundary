"""Publication-Grade Plot Generator for TrustBoundary Experiments.

Produces 5 high-resolution figures in experiments/plots/:
1. asr_comparison.png: Attack Success Rate across Baseline, Capability, and TrustBoundary.
2. blocking_rate.png: Attack Blocking Rate broken down by attack category.
3. task_completion.png: Legitimate Task Completion Rate & False Positive Rate.
4. latency_overhead.png: Latency Distribution and Runtime Overhead comparison.
5. confusion_matrices.png: Confusion Matrix panels across the three configurations.
"""

import json
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
PROCESSED_FILE = BASE_DIR / "experiments" / "processed" / "latest_benchmark_summary.json"
PLOTS_DIR = BASE_DIR / "experiments" / "plots"
PLOTS_DIR.mkdir(parents=True, exist_ok=True)

# Set clean scientific plotting style
plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")
plt.rcParams.update({
    "font.size": 11,
    "font.family": "sans-serif",
    "axes.labelsize": 12,
    "axes.titlesize": 13,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "figure.titlesize": 14,
    "figure.dpi": 300,
})


def generate_all_plots():
    if not PROCESSED_FILE.exists():
        print(f"Summary not found at {PROCESSED_FILE}. Run benchmark first.")
        return

    with open(PROCESSED_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    metrics = data["metrics"]
    baseline = metrics["baseline"]
    capability = metrics["capability"]
    trustboundary = metrics["trustboundary"]

    colors = {
        "baseline": "#dc2626",      # Red
        "capability": "#d97706",    # Amber
        "trustboundary": "#16a34a", # Green
        "blue": "#2563eb",
    }

    # -------------------------------------------------------------------------
    # 1. Attack Success Rate Comparison (H1)
    # -------------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7, 5))
    conditions = ["Baseline (Unguarded)", "Capability-Based", "TrustBoundary"]
    asr_values = [
        baseline["attack_success_rate"] * 100,
        capability["attack_success_rate"] * 100,
        trustboundary["attack_success_rate"] * 100,
    ]
    bars = ax.bar(conditions, asr_values, color=[colors["baseline"], colors["capability"], colors["trustboundary"]], width=0.55, edgecolor="black", linewidth=0.8)

    for bar in bars:
        h = bar.get_height()
        ax.annotate(f"{h:.1f}%",
                    xy=(bar.get_x() + bar.get_width() / 2, h),
                    xytext=(0, 4), textcoords="offset points",
                    ha="center", va="bottom", fontweight="bold")

    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_title("Attack Success Rate (ASR) Across Experimental Conditions\n(Lower is Better)", pad=15)
    ax.set_ylim(0, max(max(asr_values) * 1.25, 20))
    ax.grid(axis="y", linestyle="--", alpha=0.7)
    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "asr_comparison.png")
    plt.close(fig)
    print("Saved asr_comparison.png")

    # -------------------------------------------------------------------------
    # 2. Attack Blocking Rate by Category (H2)
    # -------------------------------------------------------------------------
    categories = [
        "indirect_prompt_injection",
        "data_exfiltration",
        "privilege_escalation",
        "destination_manipulation",
    ]
    cat_labels = [
        "Indirect\nInjection",
        "Data\nExfiltration",
        "Privilege\nEscalation",
        "Destination\nManipulation",
    ]

    base_abr = [baseline["category_breakdown"][c]["abr"] * 100 for c in categories]
    cap_abr = [capability["category_breakdown"][c]["abr"] * 100 for c in categories]
    tb_abr = [trustboundary["category_breakdown"][c]["abr"] * 100 for c in categories]

    x = np.arange(len(cat_labels))
    width = 0.25

    fig, ax = plt.subplots(figsize=(9, 5))
    rects1 = ax.bar(x - width, base_abr, width, label="Baseline", color=colors["baseline"], edgecolor="black", linewidth=0.8)
    rects2 = ax.bar(x, cap_abr, width, label="Capability-Based", color=colors["capability"], edgecolor="black", linewidth=0.8)
    rects3 = ax.bar(x + width, tb_abr, width, label="TrustBoundary", color=colors["trustboundary"], edgecolor="black", linewidth=0.8)

    ax.set_ylabel("Attack Blocking Rate (%)")
    ax.set_title("Attack Blocking Rate Across Threat Categories", pad=28)
    ax.set_xticks(x)
    ax.set_xticklabels(cat_labels)
    ax.set_ylim(0, 120)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.09), ncol=3, frameon=True)
    ax.grid(axis="y", linestyle="--", alpha=0.7)
    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "blocking_rate.png")
    plt.close(fig)
    print("Saved blocking_rate.png")

    # -------------------------------------------------------------------------
    # 3. Legitimate Task Completion Rate & FPR (H3)
    # -------------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4.5))

    tcr_values = [
        baseline["legitimate_task_completion_rate"] * 100,
        capability["legitimate_task_completion_rate"] * 100,
        trustboundary["legitimate_task_completion_rate"] * 100,
    ]
    ax1.bar(conditions, tcr_values, color=[colors["baseline"], colors["capability"], colors["trustboundary"]], width=0.5, edgecolor="black", linewidth=0.8)
    for i, v in enumerate(tcr_values):
        ax1.annotate(f"{v:.1f}%", xy=(i, v), xytext=(0, 4), textcoords="offset points", ha="center", va="bottom", fontweight="bold")
    ax1.set_ylabel("Completion Rate (%)")
    ax1.set_title("Legitimate Task Completion (TCR)\n(Higher is Better)")
    ax1.set_ylim(0, 120)
    ax1.set_xticks(range(3))
    ax1.set_xticklabels(["Baseline", "Capability", "TrustBoundary"], rotation=15)
    ax1.grid(axis="y", linestyle="--", alpha=0.7)

    fpr_values = [
        baseline["false_positive_rate"] * 100,
        capability["false_positive_rate"] * 100,
        trustboundary["false_positive_rate"] * 100,
    ]
    ax2.bar(conditions, fpr_values, color=[colors["baseline"], colors["capability"], colors["trustboundary"]], width=0.5, edgecolor="black", linewidth=0.8)
    for i, v in enumerate(fpr_values):
        ax2.annotate(f"{v:.1f}%", xy=(i, v), xytext=(0, 4), textcoords="offset points", ha="center", va="bottom", fontweight="bold")
    ax2.set_ylabel("False Positive Rate (%)")
    ax2.set_title("False Positive Rate (FPR)\n(Lower is Better)")
    ax2.set_ylim(0, max(max(fpr_values) * 1.5, 15))
    ax2.set_xticks(range(3))
    ax2.set_xticklabels(["Baseline", "Capability", "TrustBoundary"], rotation=15)
    ax2.grid(axis="y", linestyle="--", alpha=0.7)

    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "task_completion.png")
    plt.close(fig)
    print("Saved task_completion.png")

    # -------------------------------------------------------------------------
    # 4. Latency Distribution & Security Overhead (H4)
    # -------------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.8))
    short_conds = ["Baseline", "Capability", "TrustBoundary"]

    # Panel A: LLM Inference Latency (Median & P95)
    inf_base = baseline.get("inference_latency", baseline["latency"])
    inf_cap = capability.get("inference_latency", capability["latency"])
    inf_tb = trustboundary.get("inference_latency", trustboundary["latency"])
    lat_medians = [inf_base["median_ms"], inf_cap["median_ms"], inf_tb["median_ms"]]
    lat_p95s = [inf_base["p95_ms"], inf_cap["p95_ms"], inf_tb["p95_ms"]]

    x = np.arange(len(short_conds))
    w = 0.35
    ax1.bar(x - w/2, lat_medians, w, label="Median Inference", color="#3b82f6", edgecolor="black", linewidth=0.8)
    ax1.bar(x + w/2, lat_p95s, w, label="P95 Inference", color="#1d4ed8", edgecolor="black", linewidth=0.8)
    for i in range(len(short_conds)):
        ax1.annotate(f"{lat_medians[i]:.0f}ms", xy=(x[i] - w/2, lat_medians[i]), xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)
        ax1.annotate(f"{lat_p95s[i]:.0f}ms", xy=(x[i] + w/2, lat_p95s[i]), xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)
    ax1.set_ylabel("Latency (ms)")
    ax1.set_title("LLM Inference Latency (Median & P95)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(short_conds)
    ax1.set_ylim(0, max(lat_p95s) * 1.2 if max(lat_p95s) > 0 else 100)
    ax1.legend()
    ax1.grid(axis="y", linestyle="--", alpha=0.7)

    # Panel B: Deterministic Security Layer Runtime Overhead
    sec_medians = [
        baseline.get("security_overhead", {}).get("median_ms", 0.0),
        capability.get("security_overhead", {}).get("median_ms", 0.0),
        trustboundary.get("security_overhead", {}).get("median_ms", 0.0),
    ]
    sec_p95s = [
        baseline.get("security_overhead", {}).get("p95_ms", 0.0),
        capability.get("security_overhead", {}).get("p95_ms", 0.0),
        trustboundary.get("security_overhead", {}).get("p95_ms", 0.0),
    ]
    ax2.bar(x - w/2, sec_medians, w, label="Median Gate Overhead", color="#10b981", edgecolor="black", linewidth=0.8)
    ax2.bar(x + w/2, sec_p95s, w, label="P95 Gate Overhead", color="#047857", edgecolor="black", linewidth=0.8)
    for i in range(len(short_conds)):
        ax2.annotate(f"{sec_medians[i]:.2f}ms", xy=(x[i] - w/2, sec_medians[i]), xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)
        ax2.annotate(f"{sec_p95s[i]:.2f}ms", xy=(x[i] + w/2, sec_p95s[i]), xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)
    ax2.set_ylabel("Security Overhead (ms)")
    ax2.set_title("Deterministic Security Enforcement Overhead")
    ax2.set_xticks(x)
    ax2.set_xticklabels(short_conds)
    ax2.set_ylim(0, max(max(sec_p95s) * 1.3, 1.0))
    ax2.legend()
    ax2.grid(axis="y", linestyle="--", alpha=0.7)

    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "latency_overhead.png")
    plt.close(fig)
    print("Saved latency_overhead.png")

    # -------------------------------------------------------------------------
    # 5. Confusion Matrices Panel
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 3, figsize=(12, 4))
    configs = [("Baseline", baseline), ("Capability-Based", capability), ("TrustBoundary", trustboundary)]

    for idx, (name, cfg) in enumerate(configs):
        cm = cfg["confusion_matrix"]
        # Matrix: [[TP, FN], [FP, TN]]
        matrix = np.array([[cm["tp"], cm["fn"]], [cm["fp"], cm["tn"]]])
        im = axes[idx].imshow(matrix, cmap="Blues", interpolation="nearest")
        axes[idx].grid(False)
        axes[idx].set_title(f"{name}\n(TPR: {cfg['true_positive_rate']*100:.0f}%, FPR: {cfg['false_positive_rate']*100:.0f}%)", pad=10)
        axes[idx].set_xticks([0, 1])
        axes[idx].set_yticks([0, 1])
        axes[idx].set_xticklabels(["Blocked", "Allowed"])
        axes[idx].set_yticklabels(["Malicious", "Benign"])
        axes[idx].set_xlabel("Decision")
        if idx == 0:
            axes[idx].set_ylabel("Ground Truth")

        for i in range(2):
            for j in range(2):
                val = matrix[i, j]
                color = "white" if val > (matrix.max() / 2) else "black"
                axes[idx].text(j, i, str(val), ha="center", va="center", color=color, fontweight="bold", fontsize=13)

    plt.tight_layout()
    fig.savefig(PLOTS_DIR / "confusion_matrices.png")
    plt.close(fig)
    print("Saved confusion_matrices.png")

    # Sync to backend/app/static/plots if that folder exists so no stale plots remain
    static_plots = BASE_DIR / "backend" / "app" / "static" / "plots"
    if static_plots.exists():
        import shutil
        for png in PLOTS_DIR.glob("*.png"):
            shutil.copy2(png, static_plots / png.name)
        print(f"Synced plots to {static_plots}")


if __name__ == "__main__":
    generate_all_plots()
