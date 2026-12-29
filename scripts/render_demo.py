import os
import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

from pathlib import Path

OUT_PATH = str(Path(__file__).resolve().parent.parent / "docs" / "demo.mp4")
W, H = 1280, 720
FPS = 24

def get_font(size, bold=False):
    candidates = [
        r"C:\Windows\Fonts\segoeuib.ttf" if bold else r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\consolab.ttf" if bold else r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\arialbd.ttf" if bold else r"C:\Windows\Fonts\arial.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()

def get_mono(size):
    for p in [r"C:\Windows\Fonts\consola.ttf", r"C:\Windows\Fonts\lucon.ttf"]:
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()

SLIDES = [
    {
        "tag": "BNB CHAIN PRIVACY HACKATHON | NYM TRACK ($10K)",
        "title": "bnb-nym-agent-shield",
        "subtitle": "Fail-Closed Nym Mixnet Privacy + Post-Quantum Security for BNB Chain AI Agents",
        "bullets": [
            "Zero clearnet RPC fallback (MixnetLeakBlockedError fail-closed guard)",
            "Remote-DNS enforcement (socks5h://) + strict browser CSP connect-src audit",
            "NIST FIPS 203 (X25519+ML-KEM-768) & FIPS 204 (Ed25519+ML-DSA-65) attestation",
            "Solidity 0.8.28 BnbPrivateAgentGuard + 8-tool MCP server + live workbench",
        ],
        "code": [
            "$ bnb-nym-agent-shield audit-privacy --mode nym-mix-fetch",
            "verdict: PASS (100/100) | failClosed: true | clearnetLeaks: 0",
            "pqRuntime: Node v26.13.1 / OpenSSL 3.5.9 (native ML-KEM-768 + ML-DSA-65)",
        ],
        "accent": (36, 209, 159),
        "sec": 8,
    },
    {
        "tag": "LAYER 1 | FAIL-CLOSED NYM MIXNET TRANSPORT",
        "title": "Hard-Blocking Clearnet & DNS Leaks",
        "subtitle": "Autonomous agents never leak IP, timing, or wallet address graphs to clearnet RPCs",
        "bullets": [
            "Routes eth_chainId, eth_getBalance, eth_call, eth_sendRawTransaction via @nymproject/mix-fetch",
            "Blocks silent fallback to clearnet when mixnet gateway is offline",
            "Rejects socks5:// (local OS DNS leak) and mandates socks5h:// remote resolution",
            "Emits cryptographically signed Mixnet Routing Evidence Reports",
        ],
        "code": [
            "const transport = new NymMixnetTransport({ mode: 'nym-mix-fetch', failClosed: true });",
            "// Offline mixnet -> throws MixnetLeakBlockedError (0 clearnet requests)",
            "const evidence = transport.generateSignedEvidenceReport(); // Ed25519+ML-DSA-65",
        ],
        "accent": (56, 189, 248),
        "sec": 8,
    },
    {
        "tag": "LAYER 2 | POST-QUANTUM CRYPTOGRAPHIC AGILITY",
        "title": "NIST FIPS 203/204 + 32-Byte Header Commitments",
        "subtitle": "HNDL-resistant telemetry encryption and hybrid signatures inside 8 KB proxy budgets",
        "bullets": [
            "X25519+ML-KEM-768 + AES-256-GCM with AAD-bound suite headers (blocks downgrades)",
            "Ed25519+ML-DSA-65 co-signing + zero-dep WOTS-SHA3-256 fallback",
            "Compact 32-byte SHA3-256 X-PQ-Commitment fits 8 KB headers & EVM calldata",
            "Deterministic BNB PQ Readiness scoring flags EOA nonce > 0 pubkey exposure",
        ],
        "code": [
            "X-PQ-Commitment:   0x9f3a...e41c (83 bytes << 8,192 B HTTP proxy limit)",
            "X-Mixnet-Evidence: 0x4b12...7a89 (anchored in BnbPrivateAgentGuard.sol)",
            "cbom.json: CycloneDX 1.6 inventory verified in CI",
        ],
        "accent": (243, 186, 47),
        "sec": 8,
    },
    {
        "tag": "LAYER 3 | ON-CHAIN GUARD & HTTP 402 (X402)",
        "title": "BnbPrivateAgentGuard.sol + Replay-Safe x402",
        "subtitle": "Non-custodial spend caps, rolling 24h limits, TOCTOU lock, and atomic FileReplayStore",
        "bullets": [
            "Solidity 0.8.28 compiled cleanly (well under EIP-170 24 KB limit)",
            "Enforces per-tx cap, daily limit, recipient allowlist, and monotonic nonce",
            "Anchors pqCommitment + mixnetEvidenceHash atomically on BNB Smart Chain",
            "x402 verifier blocks underpayment, cross-resource spoofing, and cross-restart replay",
        ],
        "code": [
            "executeGuardedPayment(recipient, expectedNonce, pqCommitment, mixnetEvidenceHash, resourceHash)",
            "-> emit AgentPaymentAnchored(receiptId, agent, recipient, amountWei, nonce, ...)",
        ],
        "accent": (36, 209, 159),
        "sec": 8,
    },
    {
        "tag": "VERIFIED END-TO-END | READY FOR JUDGES",
        "title": "8-Tool MCP Server & Live GitHub Pages Workbench",
        "subtitle": "Try live BSC RPC preflight, leak-guard audit, and evidence generation in browser",
        "bullets": [
            "Vitest suite: 100% passing (fail-closed, DNS leak, FIPS 203/204 tamper/downgrade, x402, MCP E2E)",
            "GitHub Repo: github.com/cy53rg/bnb-nym-agent-shield",
            "Live Workbench: cy53rg.github.io/bnb-nym-agent-shield/",
            "Built by MeshFrontLab (cy53rg) | MIT License",
        ],
        "code": [
            "npm run build && npm test && npm run check:sol  -> ALL GREEN",
            "MCP Tools: bnb_nym_audit_privacy | bnb_nym_routing_report | bnb_nym_rpc_call",
            "           bnb_preflight_account | bnb_preflight_contract | bnb_x402_challenge | bnb_pq_*",
        ],
        "accent": (243, 186, 47),
        "sec": 8,
    },
]

def render_slide(slide, progress):
    img = Image.new("RGB", (W, H), (7, 11, 18))
    draw = ImageDraw.Draw(img)
    acc = slide["accent"]

    # Top accent bar
    draw.rectangle([0, 0, W, 6], fill=acc)
    # Subtle card backdrop
    draw.rounded_rectangle([48, 44, W - 48, H - 48], radius=22, fill=(14, 21, 34), outline=(32, 48, 73), width=2)

    f_tag = get_font(17, bold=True)
    f_title = get_font(44, bold=True)
    f_sub = get_font(22)
    f_bul = get_font(21)
    f_code = get_mono(17)

    draw.text((84, 76), slide["tag"], fill=acc, font=f_tag)
    draw.text((84, 112), slide["title"], fill=(235, 242, 252), font=f_title)
    draw.text((84, 174), slide["subtitle"], fill=(143, 163, 191), font=f_sub)

    draw.line([(84, 218), (W - 84, 218)], fill=(32, 48, 73), width=2)

    y = 242
    for idx, b in enumerate(slide["bullets"]):
        reveal = min(1.0, max(0.0, (progress * 5.0) - idx * 0.45))
        if reveal > 0.05:
            draw.ellipse([86, y + 8, 98, y + 20], fill=acc)
            draw.text((114, y), b, fill=(224, 234, 248), font=f_bul)
        y += 46

    # Code terminal box
    draw.rounded_rectangle([84, 456, W - 84, 610], radius=14, fill=(6, 10, 17), outline=(36, 56, 84), width=2)
    cy = 478
    for line in slide["code"]:
        draw.text((108, cy), line, fill=(176, 245, 224), font=f_code)
        cy += 34

    # Footer progress bar
    bar_w = int((W - 168) * progress)
    draw.rounded_rectangle([84, 636, W - 84, 646], radius=5, fill=(22, 33, 52))
    if bar_w > 6:
        draw.rounded_rectangle([84, 636, 84 + bar_w, 646], radius=5, fill=acc)

    return cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)

def main():
    fourcc = cv2.VideoWriter_fourcc(*"mp4v")
    writer = cv2.VideoWriter(OUT_PATH, fourcc, FPS, (W, H))
    total_frames = sum(s["sec"] * FPS for s in SLIDES)
    done = 0
    for s in SLIDES:
        n = s["sec"] * FPS
        for f in range(n):
            frame = render_slide(s, (done + f) / max(1, total_frames - 1))
            writer.write(frame)
        done += n
    writer.release()
    print(f"Wrote {OUT_PATH} ({os.path.getsize(OUT_PATH)} bytes, {total_frames / FPS:.1f}s)")

if __name__ == "__main__":
    main()
