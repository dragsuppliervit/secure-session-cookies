import os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT_DIR = os.path.join(os.path.dirname(__file__), '..', 'docs', 'research', 'figures')
os.makedirs(OUT_DIR, exist_ok=True)

plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['Times New Roman', 'DejaVu Serif']
plt.rcParams['font.size'] = 8
plt.rcParams['axes.linewidth'] = 0.7


def box(ax, x, y, w, h, title, subtitle='', fc='#F8FAFC', ec='#334155', lw=0.9, title_size=8.2, sub_size=7.0):
    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle='round,pad=0.02,rounding_size=0.06',
        facecolor=fc, edgecolor=ec, linewidth=lw, zorder=2,
    )
    ax.add_patch(patch)
    if subtitle:
        ax.text(x + w / 2, y + h * 0.66, title, ha='center', va='center',
                fontsize=title_size, fontweight='bold', color='#0F172A', zorder=3)
        ax.text(x + w / 2, y + h * 0.29, subtitle, ha='center', va='center',
                fontsize=sub_size, color='#334155', zorder=3)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha='center', va='center',
                fontsize=title_size, fontweight='bold', color='#0F172A', zorder=3)


def arrow(ax, x1, y1, x2, y2, label='', rad=0.0, color='#334155', ls='-', lw=0.9, lx_off=0.0, ly_off=0.0, label_pos=0.5):
    arr = FancyArrowPatch(
        (x1, y1), (x2, y2),
        connectionstyle=f'arc3,rad={rad}',
        arrowstyle='-|>,head_length=4.5,head_width=2.5',
        color=color, linestyle=ls, linewidth=lw, zorder=4,
    )
    ax.add_patch(arr)
    if label:
        mx = x1 + (x2 - x1) * label_pos + lx_off
        my = y1 + (y2 - y1) * label_pos + ly_off
        ax.text(mx, my, label, ha='center', va='center', fontsize=7.0,
                color='#0F172A', zorder=5,
                bbox=dict(boxstyle='round,pad=0.12', facecolor='white', edgecolor='none', alpha=0.92))


def make_fig1_architecture():
    fig, ax = plt.subplots(figsize=(7.2, 3.35), dpi=300)
    ax.set_xlim(0, 10.6)
    ax.set_ylim(0, 4.9)
    ax.axis('off')

    # Zone boxes
    ax.add_patch(FancyBboxPatch((0.15, 0.2), 2.8, 4.5, boxstyle='round,pad=0.05',
                                facecolor='#F8FAFC', edgecolor='#94A3B8', linestyle='--', linewidth=0.8))
    ax.text(1.55, 4.52, 'Isolated Browser Profiles', ha='center', fontsize=8, fontweight='bold', color='#334155')

    ax.add_patch(FancyBboxPatch((4.65, 0.18), 3.45, 4.52, boxstyle='round,pad=0.05',
                                facecolor='#F8FAFC', edgecolor='#94A3B8', linestyle='--', linewidth=0.8))
    ax.text(6.37, 4.52, 'Fastify v5 Modular Monolith', ha='center', fontsize=8, fontweight='bold', color='#334155')

    # Profiles
    box(ax, 0.30, 3.30, 2.5, 0.92, 'Profile A (Traditional)', '__Host-TRAD-SID Bearer\nPassword Auth & Step-Up', fc='#EFF6FF', ec='#1D4ED8')
    box(ax, 0.30, 1.85, 2.5, 1.18, 'Profile B (HASSP)', 'AT + RT Cookies; IDB Non-Exportable\nP-256 Keys + WebAuthn UV', fc='#ECFDF5', ec='#047857')
    box(ax, 0.30, 0.40, 2.5, 1.15, 'Profile C (Controller)', '__Host-HASSP-WS (Role C)\nConsole SSE + Lab Runner', fc='#FEF3C7', ec='#B45309')

    # Caddy TLS proxy
    box(ax, 3.25, 1.85, 1.1, 1.18, 'Caddy TLS', 'Same-Origin\nHTTPS Proxy\nRaw Target', fc='#F1F5F9', ec='#0F172A')

    # Fastify modules (wider boxes so text fits comfortably inside)
    box(ax, 4.82, 3.60, 3.1, 0.68, 'Security & Transport Layer', 'Origin, Fetch-Meta, Raw Body, Strict Cookies', fc='#FFFFFF', ec='#334155', sub_size=6.8)
    box(ax, 4.82, 2.70, 3.1, 0.72, 'Traditional Auth Engine', 'Opaque SID Verify, Idle & Hard Expiry')
    box(ax, 4.82, 1.75, 3.1, 0.78, 'HASSP Protocol Engine', 'JCS Proof, P-256 Verify, Replay, Risk, RSR', fc='#ECFDF5', ec='#047857', sub_size=6.8)
    box(ax, 4.82, 0.88, 3.1, 0.70, 'Shared Dummy Banking', 'Account, History, Transfer Intents & Grants')
    box(ax, 4.82, 0.25, 3.1, 0.50, 'Monitor SSE & Synthetic Lab', 'Redacted Events + Ephemeral Fixtures', title_size=7.6, sub_size=6.8)

    # PostgreSQL
    box(ax, 8.45, 1.35, 2.0, 2.2, 'PostgreSQL 18.4', '18 Tenant-Scoped Tables\nComposite FKs (ws_id, id)\nRow Locks (FOR UPDATE)\nUnique (gen_id, rid)\nImmutable Hard Expiry', fc='#EEF2FF', ec='#3730A3', sub_size=6.9)

    arrow(ax, 2.82, 3.76, 3.23, 2.68)
    arrow(ax, 2.82, 2.44, 3.23, 2.44, 'HTTPS')
    arrow(ax, 2.82, 0.98, 3.23, 2.18)
    arrow(ax, 4.37, 2.44, 4.80, 3.92)
    arrow(ax, 4.37, 2.44, 4.80, 3.06)
    arrow(ax, 4.37, 2.44, 4.80, 2.14)
    arrow(ax, 4.37, 2.44, 4.80, 0.50)

    arrow(ax, 7.94, 3.06, 8.43, 2.82)
    arrow(ax, 7.94, 2.14, 8.43, 2.45, 'TX')
    arrow(ax, 7.94, 1.22, 8.43, 2.05)
    arrow(ax, 7.94, 0.50, 8.43, 1.65)

    plt.tight_layout(pad=0.2)
    plt.savefig(os.path.join(OUT_DIR, 'fig1_architecture.png'), dpi=300)
    plt.close(fig)


def make_fig2_state_machine():
    fig, ax = plt.subplots(figsize=(7.2, 3.45), dpi=300)
    ax.set_xlim(0, 10.4)
    ax.set_ylim(0, 4.9)
    ax.axis('off')

    box(ax, 0.20, 2.60, 1.65, 0.95, 'INITIAL', 'Pending Login (LT)\n<= 180 s, No Access', fc='#F1F5F9', ec='#475569')
    box(ax, 2.45, 2.60, 1.95, 0.95, 'ACTIVE', 'AT + RT Valid\nIdle <= 60 s\nAccess & Step-Up', fc='#ECFDF5', ec='#047857')
    box(ax, 5.45, 3.40, 1.95, 0.95, 'DORMANT', 'AT Revoked; No Access\nRecovery <= 300 s\nRT CONTROL Only', fc='#FEF3C7', ec='#B45309')
    box(ax, 5.45, 1.60, 1.95, 0.95, 'LOCKED', 'Risk Score 50-79\nAT Revoked; No Access\nUnlock <= 300 s', fc='#FEE2E2', ec='#B91C1C')
    box(ax, 8.35, 2.55, 1.85, 0.95, 'RECOVERING', 'Open UV Challenge\n(30 s), prior_state\nNo Bank Access', fc='#E0F2FE', ec='#0369A1')
    box(ax, 3.45, 0.20, 3.60, 0.88, 'TERMINATED (Irreversible)', 'Hard Expiry (900 s), Logout, Critical Risk (>= 80),\nor Recovery Window Elapsed; All Generations Revoked', fc='#FFE4E6', ec='#9F1239')

    arrow(ax, 1.87, 3.08, 2.43, 3.08, 'Keys + UV', ly_off=0.22)
    arrow(ax, 4.42, 3.30, 5.43, 3.82, 'Idle >= 60 s', ly_off=0.18)
    arrow(ax, 4.42, 2.82, 5.43, 2.15, 'Risk 50-79', ly_off=-0.18)

    # DORMANT <-> RECOVERING (separated vertically so labels never touch)
    arrow(ax, 7.42, 3.72, 8.33, 3.22, 'recover/start', lx_off=-0.05, ly_off=0.18)
    arrow(ax, 8.33, 3.42, 7.42, 4.08, 'Chal Exp', rad=0.24, ls='--', ly_off=0.22)

    # LOCKED <-> RECOVERING (separated vertically)
    arrow(ax, 7.42, 2.22, 8.33, 2.72, 'unlock/start', lx_off=-0.05, ly_off=0.18)
    arrow(ax, 8.33, 2.52, 7.42, 1.86, 'Chal Exp', rad=-0.24, ls='--', ly_off=-0.22)

    # RECOVERING -> ACTIVE atomic RSR
    arrow(ax, 9.25, 3.52, 3.42, 3.57, 'UV + Dev/New Keys -> Atomic RSR (Gen n+1, Hard Expiry Unchanged)', rad=0.27, color='#047857', lw=1.1, ly_off=0.80)

    # To TERMINATED (routed cleanly without crossing LOCKED box!)
    arrow(ax, 3.40, 2.58, 4.25, 1.10, 'Logout / Hard Exp', lx_off=-0.45)
    arrow(ax, 5.43, 3.55, 4.75, 1.10, 'Window Exp', rad=0.22, ls='--', lx_off=-0.35, ly_off=0.52)
    arrow(ax, 6.25, 1.58, 5.65, 1.10, 'Lock Exp', lx_off=0.40)
    arrow(ax, 9.25, 2.53, 7.07, 0.72, 'Hard Exp', rad=-0.16, ly_off=-0.20)

    plt.tight_layout(pad=0.2)
    plt.savefig(os.path.join(OUT_DIR, 'fig2_state_machine.png'), dpi=300)
    plt.close(fig)


def make_fig3_rsr_sequence():
    fig, ax = plt.subplots(figsize=(7.2, 3.65), dpi=300)
    ax.set_xlim(0, 10.2)
    ax.set_ylim(0, 5.1)
    ax.axis('off')

    actors = [
        (1.25, 'Profile B\n(SDK + IDB Keys)'),
        (3.85, 'WebAuthn\nAuthenticator'),
        (6.35, 'Fastify Server\n(HASSP Guard)'),
        (8.95, 'PostgreSQL\n18.4 (TX)'),
    ]
    for x, label in actors:
        box(ax, x - 0.9, 4.35, 1.8, 0.58, label, fc='#F1F5F9', ec='#0F172A', title_size=7.6)
        ax.plot([x, x], [0.22, 4.35], linestyle=':', color='#64748B', linewidth=0.9)

    steps = [
        (3.92, 1.25, 6.35, '1. GET /session/status (RT + CONTROL, K_dev)', '#334155', 0.5),
        (3.54, 6.35, 8.95, '2. FOR UPDATE lock + normalize -> DORMANT', '#3730A3', 0.45),
        (3.16, 6.35, 1.25, '3. 200 Metadata (state=DORMANT, recoveryDeadline)', '#334155', 0.5),
        (2.80, 1.25, 1.25, '4. Generate fresh non-exportable P-256 K_sess,n+1 (pending)', '#047857', 0.5),
        (2.42, 1.25, 6.35, '5. POST /recovery/start (K_dev proof, pub K_sess,n+1)', '#047857', 0.5),
        (2.04, 6.35, 1.25, '6. Canonical OperationChallengeMessage + WebAuthn options', '#334155', 0.5),
        (1.66, 1.25, 3.85, '7. User Verification (PIN / Biometric) -> UV=1', '#B45309', 0.5),
        (1.28, 1.25, 6.35, '8. POST /recovery/complete (Sig_dev, Sig_newSess, Assertion)', '#047857', 0.5),
        (0.90, 6.35, 8.95, '9. Consume chal, Insert rid, Revoke gen n, Issue n+1', '#3730A3', 0.45),
        (0.50, 6.35, 1.25, '10. 200 Set-Cookie (new AT, RT) + Context -> Activate K_sess,n+1', '#047857', 0.5),
    ]
    for y, x1, x2, text, col, pos in steps:
        if x1 == x2:
            ax.text(x1 + 0.14, y, text, ha='left', va='center', fontsize=7.0,
                    color=col, fontweight='bold',
                    bbox=dict(boxstyle='round,pad=0.14', facecolor='#ECFDF5', edgecolor='#A7F3D0'))
        else:
            arrow(ax, x1, y, x2, y, '', color=col, lw=0.95)
            mx = x1 + (x2 - x1) * pos
            ax.text(mx, y + 0.11, text, ha='center', va='bottom', fontsize=6.9, color='#0F172A')

    plt.tight_layout(pad=0.2)
    plt.savefig(os.path.join(OUT_DIR, 'fig3_rsr_sequence.png'), dpi=300)
    plt.close(fig)


def make_fig4_benchmarks():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.7), dpi=300)

    labels = ['Traditional\nGET', 'HASSP\nGET', 'P-256\nSigning', 'Software\nRSR']
    medians = [13.66, 25.61, 0.50, 91.74]
    p95s = [26.18, 30.80, 0.70, 91.74]

    x = [0, 1, 2, 3]
    w = 0.36
    b1 = ax1.bar([i - w / 2 for i in x], medians, width=w, label='Median / Single', color='#1E293B')
    b2 = ax1.bar([i + w / 2 for i in x[:3]], p95s[:3], width=w, label='95th Percentile', color='#94A3B8')

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=7.5)
    ax1.set_ylabel('Server / Operation Latency (ms)', fontsize=8)
    ax1.set_title('(a) Measured Latency (n=100, 10 Warmup)', fontsize=8, fontweight='bold')
    ax1.set_ylim(0, 108)
    ax1.grid(axis='y', linestyle=':', alpha=0.5)
    ax1.legend(fontsize=7, frameon=True, loc='upper left')

    for rect in b1:
        h = rect.get_height()
        ax1.text(rect.get_x() + rect.get_width() / 2, h + 1.5, f'{h:.1f}', ha='center', va='bottom', fontsize=6.8)
    for rect in b2:
        h = rect.get_height()
        ax1.text(rect.get_x() + rect.get_width() / 2, h + 1.5, f'{h:.1f}', ha='center', va='bottom', fontsize=6.8)

    w_labels = ['Traditional\nCookie', 'HASSP\nCookies', 'X-HASSP-Proof\nHeader', 'HASSP\nTotal']
    w_vals = [120, 199, 539, 738]
    colors = ['#64748B', '#0F766E', '#0369A1', '#1E293B']
    bars = ax2.bar(range(len(w_labels)), w_vals, width=0.52, color=colors)
    ax2.set_xticks(range(len(w_labels)))
    ax2.set_xticklabels(w_labels, fontsize=7.5)
    ax2.set_ylabel('HTTP Request Header Size (bytes)', fontsize=8)
    ax2.set_title('(b) Request Credential & Proof Overhead', fontsize=8, fontweight='bold')
    ax2.set_ylim(0, 860)
    ax2.grid(axis='y', linestyle=':', alpha=0.5)

    for rect in bars:
        h = rect.get_height()
        ax2.text(rect.get_x() + rect.get_width() / 2, h + 16, f'{int(h)} B', ha='center', va='bottom', fontsize=7.0)

    plt.tight_layout(pad=0.6)
    plt.savefig(os.path.join(OUT_DIR, 'fig4_benchmarks.png'), dpi=300)
    plt.close(fig)


def make_fig_proof_pipeline():
    fig, ax = plt.subplots(figsize=(7.2, 3.05), dpi=300)
    ax.set_xlim(0, 10.4)
    ax.set_ylim(0, 4.35)
    ax.axis('off')

    # Zone 1: Canonical Wire Structure
    ax.add_patch(FancyBboxPatch((0.15, 2.55), 10.1, 1.62, boxstyle='round,pad=0.04',
                                facecolor='#F8FAFC', edgecolor='#64748B', linestyle='--', linewidth=0.8))
    ax.text(5.2, 4.00, 'X-HASSP-Proof Header Format & Canonical Payload P', ha='center',
            fontsize=8.0, fontweight='bold', color='#0F172A')

    box(ax, 0.30, 2.75, 4.75, 1.05,
        'Segment 1: base64url( UTF8( JCS(P) ) )',
        '11 Fixed Fields: v, purpose, sid, gen, cid, mth, origin,\npath (raw origin-form), bodySha256 (raw bytes), iat, rid',
        fc='#EFF6FF', ec='#1D4ED8', title_size=7.6, sub_size=6.5)
    ax.text(5.22, 3.27, '.', ha='center', va='center', fontsize=14, fontweight='bold', color='#0F172A')
    box(ax, 5.40, 2.75, 4.70, 1.05,
        'Segment 2: base64url( ECDSA_P256( SHA256(JCS) ) )',
        'IEEE P1363 Fixed 64-byte (r || s) Signature\nSigned by K_sess,n (Access/Renew/Step-Up) or K_dev (Recover/Control)',
        fc='#ECFDF5', ec='#047857', title_size=7.6, sub_size=6.5)

    # Zone 2: Fail-Closed 6-Stage Server Verification Pipeline
    ax.add_patch(FancyBboxPatch((0.15, 0.18), 10.1, 2.15, boxstyle='round,pad=0.04',
                                facecolor='#FFFFFF', edgecolor='#64748B', linestyle='--', linewidth=0.8))
    ax.text(5.2, 2.15, 'Fail-Closed Server Verification & Atomic Replay Order', ha='center',
            fontsize=8.0, fontweight='bold', color='#0F172A')

    stages = [
        (0.28, '1. Hygiene', 'Method/Origin,\nNo Dup Headers\n-> 400'),
        (1.94, '2. Cookie/Role', 'SHA-256 Hash,\nAT != RT Check\n-> 401'),
        (3.60, '3. JCS & Time', 'Strict JCS ==\niat Window\n-> 401'),
        (5.26, '4. ECDSA P-256', 'Pubkey Verify\n(Unauth No\nRisk Impact)->401'),
        (6.92, '5. TX State Lock', 'FOR UPDATE\nNormalize TTL\n-> 403 / 410'),
        (8.58, '6. Replay Insert', 'Unique(gen,rid)\nON CONFLICT\n-> 409 REPLAY'),
    ]
    for idx, (x, title, sub) in enumerate(stages):
        fc = '#EEF2FF' if idx >= 4 else '#F8FAFC'
        ec = '#3730A3' if idx >= 4 else '#334155'
        box(ax, x, 0.35, 1.48, 1.52, title, sub, fc=fc, ec=ec, title_size=7.2, sub_size=6.4)
        if idx < len(stages) - 1:
            arrow(ax, x + 1.50, 1.11, x + 1.64, 1.11, lw=0.9)

    plt.tight_layout(pad=0.2)
    plt.savefig(os.path.join(OUT_DIR, 'fig_proof_pipeline.png'), dpi=300)
    plt.close(fig)


if __name__ == '__main__':
    make_fig1_architecture()
    make_fig_proof_pipeline()
    make_fig2_state_machine()
    make_fig3_rsr_sequence()
    make_fig4_benchmarks()
    print('Regenerated Figures successfully.')
