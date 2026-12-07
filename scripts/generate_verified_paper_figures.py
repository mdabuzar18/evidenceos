import os
import matplotlib.pyplot as plt
import numpy as np

output_dir = "/Users/abuzar/Downloads/Multi Agent Project/paper/audit_and_rewrite/figures"
os.makedirs(output_dir, exist_ok=True)

plt.rcParams.update({
    'font.family': 'sans-serif',
    'font.size': 10,
    'axes.labelsize': 11,
    'axes.titlesize': 12,
    'xtick.labelsize': 9,
    'ytick.labelsize': 9,
    'legend.fontsize': 9,
    'figure.titlesize': 13,
    'figure.dpi': 300,
})

# -------------------------------------------------------------
# Figure 1: System Architecture Diagram (Unbranded)
# -------------------------------------------------------------
fig, ax = plt.subplots(figsize=(10, 6.5))
ax.axis('off')

layers = [
    {"name": "Layer 1: Telemetry Ingestion & Cryptographic Evidence Ledger", "y": 0.82, "h": 0.15, "color": "#E3F2FD", "border": "#1976D2"},
    {"name": "Layer 2: Statistical Baseline Detection & Model Explainability (SHAP)", "y": 0.60, "h": 0.16, "color": "#EDE7F6", "border": "#512DA8"},
    {"name": "Layer 3: Event-Centric 10-Agent Deliberation Pipeline", "y": 0.28, "h": 0.26, "color": "#E8F5E9", "border": "#388E3C"},
    {"name": "Layer 4: External Threat Intelligence & Human Analyst Oversight", "y": 0.04, "h": 0.18, "color": "#FFF3E0", "border": "#F57C00"},
]

for l in layers:
    rect = plt.Rectangle((0.02, l["y"]), 0.96, l["h"], facecolor=l["color"], edgecolor=l["border"], linewidth=1.5)
    ax.add_patch(rect)
    ax.text(0.04, l["y"] + l["h"] - 0.035, l["name"], weight='bold', color=l["border"], fontsize=11)

# Layer 1 Components
ax.text(0.05, 0.84, "[ CICIDS2017 Flow Data ]\nNetwork Flows (78 features)", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#1976D2'))
ax.text(0.35, 0.84, "[ Zeek Connection Logs ]\nProtocol Diagnostics & Flags", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#1976D2'))
ax.text(0.67, 0.84, "[ Canonical Evidence Ledger ]\nRFC 8785 JSON + SHA-256", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#1976D2'))

# Layer 2 Components
ax.text(0.05, 0.62, "[ Baseline Classifiers ]\nRandom Forest (100 Trees)\nLogistic Regression (L2)", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#512DA8'))
ax.text(0.38, 0.62, "[ Stratified Data Partition ]\n75% Train / 25% Test Split\nLeak-Free Scaling & Imputation", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#512DA8'))
ax.text(0.70, 0.62, "[ Feature Explainability ]\nTreeSHAP & LinearExplainer\nFeature Attribution Weights", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#512DA8'))

# Layer 3 Components (10 Agents)
ax.text(0.04, 0.38, "[ Inception & Planning ]\n* Contextual Question Gen.\n* Hypothesis Generator\n* Investigation Planner", bbox=dict(boxstyle='round,pad=0.3', facecolor='white', edgecolor='#388E3C'), fontsize=8.5)
ax.text(0.36, 0.38, "[ Grounding & Evidence ]\n* Evidence Gathering Coord.\n* Traffic Evidence Retriever\n* Topology Evidence Retriever", bbox=dict(boxstyle='round,pad=0.3', facecolor='white', edgecolor='#388E3C'), fontsize=8.5)
ax.text(0.68, 0.38, "[ Evaluation & Review ]\n* Hypothesis Evaluator\n* Flow Controller (Max 2 Rds)\n* Explanation Generator\n* Explanation Reviewer", bbox=dict(boxstyle='round,pad=0.3', facecolor='white', edgecolor='#388E3C'), fontsize=8.5)
ax.text(0.05, 0.30, "Competing Hypothesis Triad:  H_malicious (Attack)  <--->  H_benign (Operational Surge)  <--->  H_config (Protocol/State Anomaly)", 
        style='italic', color='#1B5E20', fontsize=8.5)

# Layer 4 Components
ax.text(0.05, 0.06, "[ Google Safe Browsing API v5 ]\nLookup Client + SQLite Cache\nForensic Boundary (No IP spoofing)", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#F57C00'))
ax.text(0.48, 0.06, "[ Forensic Desktop Interface & Analyst Review ]\nMandatory Human Sign-off: Confirmed / False Positive / Unresolved\nCryptographic Dossier Export (ReportLab / JSON)", bbox=dict(boxstyle='round,pad=0.4', facecolor='white', edgecolor='#F57C00'))

# Arrows
ax.annotate("", xy=(0.5, 0.77), xytext=(0.5, 0.81), arrowprops=dict(arrowstyle="->", lw=1.5, color="#555"))
ax.annotate("", xy=(0.5, 0.55), xytext=(0.5, 0.59), arrowprops=dict(arrowstyle="->", lw=1.5, color="#555"))
ax.annotate("", xy=(0.5, 0.23), xytext=(0.5, 0.27), arrowprops=dict(arrowstyle="->", lw=1.5, color="#555"))

plt.title("Fig. 1. End-to-End System Architecture of the Multi-Agent Forensic Investigation Framework", pad=15, weight='bold')
plt.tight_layout()
plt.savefig(f"{output_dir}/Fig1_System_Architecture.png", dpi=300)
plt.close()
print("Generated Fig 1")

# -------------------------------------------------------------
# Figure 2: Deliberation Workflow & State Machine
# -------------------------------------------------------------
fig, ax = plt.subplots(figsize=(9, 5))
ax.axis('off')

boxes = [
    (0.05, 0.75, "1. Alert Ingestion\n(ML Detection Prior)", "#E1F5FE"),
    (0.28, 0.75, "2. Formulate Questions\n(Traffic, Role, Config)", "#E8F5E9"),
    (0.51, 0.75, "3. Competing Triad\n(H_mal, H_ben, H_cfg = UNVERIFIED)", "#FFF9C4"),
    (0.74, 0.75, "4. Execution Planning\n(Semantic Source Mapping)", "#F3E5F5"),
    
    (0.74, 0.35, "5. Telemetry Retrieval\n(Flows + Topology Entities)", "#F3E5F5"),
    (0.51, 0.35, "6. Canonical Hashing\n(RFC 8785 + SHA-256 Digest)", "#FFE0B2"),
    (0.28, 0.35, "7. Tri-State Evaluation\n(SUPPORTED / REFUTED / UNRESOLVED)", "#FFCDD2"),
    (0.05, 0.35, "8. Bounded Refinement\n(Rounds <= 2 ? Loop : Halt)", "#D1C4E9"),

    (0.25, 0.05, "9. Explanation Synthesis & Rubric Audit\n(Grounding Checks + 1-5 Scoring)", "#C8E6C9"),
    (0.65, 0.05, "10. Mandatory Human Sign-Off\n(Confirmed Incident / False Positive / Unresolved)", "#B2DFDB")
]

for x, y, text, color in boxes:
    ax.text(x, y, text, bbox=dict(boxstyle='round,pad=0.5', facecolor=color, edgecolor='#333', lw=1.2),
            ha='center', va='center', fontsize=8.5, weight='bold')

ax.annotate("", xy=(0.17, 0.75), xytext=(0.16, 0.75), arrowprops=dict(arrowstyle="->", lw=1.5))
ax.annotate("", xy=(0.40, 0.75), xytext=(0.39, 0.75), arrowprops=dict(arrowstyle="->", lw=1.5))
ax.annotate("", xy=(0.63, 0.75), xytext=(0.62, 0.75), arrowprops=dict(arrowstyle="->", lw=1.5))
ax.annotate("", xy=(0.74, 0.48), xytext=(0.74, 0.62), arrowprops=dict(arrowstyle="->", lw=1.5))

ax.annotate("", xy=(0.62, 0.35), xytext=(0.63, 0.35), arrowprops=dict(arrowstyle="->", lw=1.5))
ax.annotate("", xy=(0.39, 0.35), xytext=(0.40, 0.35), arrowprops=dict(arrowstyle="->", lw=1.5))
ax.annotate("", xy=(0.16, 0.35), xytext=(0.17, 0.35), arrowprops=dict(arrowstyle="->", lw=1.5))

ax.annotate("Refine Gap", xy=(0.05, 0.62), xytext=(0.05, 0.48), arrowprops=dict(arrowstyle="->", lw=1.5, ls='dashed'), ha='center', fontsize=8, color='#512DA8')
ax.annotate("", xy=(0.25, 0.17), xytext=(0.05, 0.22), arrowprops=dict(arrowstyle="->", lw=1.5))
ax.annotate("", xy=(0.47, 0.05), xytext=(0.43, 0.05), arrowprops=dict(arrowstyle="->", lw=1.5))

plt.title("Fig. 2. Event-Centric Deliberation Loop and Bounded Refinement State Machine", pad=15, weight='bold')
plt.tight_layout()
plt.savefig(f"{output_dir}/Fig2_Deliberation_Workflow.png", dpi=300)
plt.close()
print("Generated Fig 2")

# -------------------------------------------------------------
# Figure 3: Ablation Study Comparison Chart (With Latency Note)
# -------------------------------------------------------------
variants = [
    "Full 10-Agent\nWorkflow",
    "w/o Contextual\nQuestions",
    "w/o Deliberation\nPlanning",
    "Traffic-Only\n(No Topology)",
    "Topology-Only\n(No Traffic)",
    "w/o Explanation\nReview"
]

completeness = [5.0, 4.0, 5.0, 5.0, 5.0, 2.0]
evidence_count = [4.0, 4.0, 6.0, 2.0, 2.0, 4.0]
resolution_pct = [33.3, 33.3, 33.3, 33.3, 0.0, 33.3]

x = np.arange(len(variants))
width = 0.25

fig, ax1 = plt.subplots(figsize=(10, 5))

rects1 = ax1.bar(x - width, completeness, width, label='Completeness Rubric (1-5)', color='#1976D2')
rects2 = ax1.bar(x, evidence_count, width, label='Evidence Items Retrieved', color='#388E3C')
rects3 = ax1.bar(x + width, [r/10.0 for r in resolution_pct], width, label='Resolution Rate (x10 %)', color='#F57C00')

ax1.set_ylabel('Scores & Item Counts')
ax1.set_xticks(x)
ax1.set_xticklabels(variants, fontsize=9)
ax1.set_ylim(0, 7.5)
ax1.grid(axis='y', linestyle='--', alpha=0.5)

for rect in rects1:
    h = rect.get_height()
    ax1.annotate(f'{h:.1f}', xy=(rect.get_x() + rect.get_width()/2, h), xytext=(0, 3), textcoords="offset points", ha='center', fontsize=8)

for rect in rects2:
    h = rect.get_height()
    ax1.annotate(f'{int(h)}', xy=(rect.get_x() + rect.get_width()/2, h), xytext=(0, 3), textcoords="offset points", ha='center', fontsize=8)

for rect in rects3:
    h = rect.get_height()
    ax1.annotate(f'{h*10:.0f}%', xy=(rect.get_x() + rect.get_width()/2, h), xytext=(0, 3), textcoords="offset points", ha='center', fontsize=8)

ax1.legend(loc='upper right')
plt.title("Fig. 3. Empirical Ablation Benchmarking Across Six Architectural Configurations\n(Note: In-memory evaluation < 1 ms; logged 85.8 ms includes simulated baseline desktop overhead)", pad=15, weight='bold', fontsize=10.5)
plt.tight_layout()
plt.savefig(f"{output_dir}/Fig3_Ablation_Comparison.png", dpi=300)
plt.close()
print("Generated Fig 3")

# -------------------------------------------------------------
# Figure 4: Verified Genuine TreeSHAP Global Feature Importance
# -------------------------------------------------------------
features = [
    "Fwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Fwd Packet Length Mean",
    "Init_Win_bytes_backward",
    "Total Length of Bwd Pkts",
    "ACK Flag Count",
    "PSH Flag Count",
    "Total Length of Fwd Pkts",
    "SYN Flag Count"
]
# Actual mean |SHAP| values computed from Random Forest artifact on CICIDS2017
shap_values_real = [0.0277, 0.0237, 0.0205, 0.0149, 0.0146, 0.0107, 0.0105, 0.0094, 0.0090, 0.0050]
importance_pcts = [16.9, 14.5, 12.5, 9.1, 8.9, 6.5, 6.4, 5.8, 5.5, 3.0]

fig, ax = plt.subplots(figsize=(8.5, 5.2))
y_pos = np.arange(len(features))
bars = ax.barh(y_pos, shap_values_real[::-1], color='#5C6BC0', edgecolor='#3949AB', height=0.6)
ax.set_yticks(y_pos)
ax.set_yticklabels(features[::-1], fontsize=9)
ax.set_xlabel('Mean |SHAP Value| (TreeSHAP on Random Forest Baseline)', fontsize=10)
ax.grid(axis='x', linestyle='--', alpha=0.5)

for i, (v, pct) in enumerate(zip(shap_values_real[::-1], importance_pcts[::-1])):
    ax.text(v + 0.0006, i - 0.12, f'{v:.4f} ({pct:.1f}%)', fontsize=8.5, color='#1A237E', weight='bold')

ax.set_xlim(0, 0.035)
plt.title("Fig. 4. Verified Global Feature Attribution via TreeSHAP on CICIDS2017 Benchmark\n(Extracted from Trained Random Forest Model Artifact)", pad=15, weight='bold', fontsize=10.5)
plt.tight_layout()
plt.savefig(f"{output_dir}/Fig4_SHAP_Feature_Importance.png", dpi=300)
plt.close()
print("Generated Fig 4")

# -------------------------------------------------------------
# Figure 5: Verified Confusion Matrix on Held-Out Test Partition (N=63)
# -------------------------------------------------------------
cm = np.array([
    [35, 0, 1, 0],
    [0, 6, 0, 0],
    [0, 0, 12, 0],
    [0, 0, 0, 9]
])
classes = ['BENIGN', 'DDoS', 'DoS Hulk', 'PortScan']

fig, ax = plt.subplots(figsize=(6.2, 5.2))
cax = ax.matshow(cm, cmap='Blues', alpha=0.85)

for i in range(len(classes)):
    for j in range(len(classes)):
        val = cm[i, j]
        ax.text(j, i, str(val), ha='center', va='center',
                color='white' if val > 15 else 'black', fontsize=12, weight='bold')

fig.colorbar(cax)
ax.set_xticks(range(len(classes)))
ax.set_yticks(range(len(classes)))
ax.set_xticklabels(classes, rotation=25, fontsize=9.5)
ax.set_yticklabels(classes, fontsize=9.5)
ax.set_xlabel('Predicted Class', weight='bold', fontsize=10.5)
ax.set_ylabel('Ground Truth Class', weight='bold', fontsize=10.5)
ax.xaxis.set_ticks_position('bottom')

plt.title("Fig. 5. Confusion Matrix on Held-Out CICIDS2017 Test Partition (N=63)\n(Logistic Regression: 98.41% Accuracy, Macro F1: 0.9865, FPR: 0.49%)", pad=15, weight='bold', fontsize=10)
plt.tight_layout()
plt.savefig(f"{output_dir}/Fig5_Confusion_Matrix.png", dpi=300)
plt.close()
print("Generated Fig 5")
