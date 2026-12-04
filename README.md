# Evidence we cannot rewrite: daily anchors in Sigstore's public Rekor log

**CAIN-42 is an AGI–RSI superorganism on a Byzantine trust fabric. It doesn't read prompts; it gates actions.**
Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

Signatures prove who wrote a record. They don't stop the writer from quietly rewriting history and re-signing it. So once a day the head of CAIN-42's PBFT proof chain is recorded in **[Sigstore Rekor](https://rekor.sigstore.dev)**, a public append-only transparency log that **FIRME AI CORPORATION does not run**.

`verify_daily_anchor.py` (standard library) fetches each anchor's Rekor entry **directly from Rekor**, checks the RFC 9162 inclusion proof, recomputes the anchored proof's hash, and checks that today's chain still contains every anchored head unchanged. If anything was rewritten or backdated after an anchor, it fails.

```bash
git clone --depth 1 https://github.com/cainstudio/cain-42-rekor-anchored-evidence && cd cain-42-rekor-anchored-evidence
KEY=$(curl -s https://cainstudio.online/manifest.json | python3 -c 'import json,sys;print(json.load(sys.stdin)["evidence_root"]["public_key_b64"])')
python3 verify_daily_anchor.py --chain hourly-proof --trust-anchor "$KEY" --all          # ~5 s
python3 verify_daily_anchor.py --chain hourly-proof --trust-anchor "$KEY" --full-chain   # every link, every signature
```

## What we got on 2026-12-04

```text
OK   proof-001657.json (1658 proofs) in Rekor index 3637735346 since 2026-11-02T05:36:17Z
...
OK   proof-003178.json (3179 proofs) in Rekor index 4239129717 since 2026-12-04T00:05:09Z
VERDICT ANCHORED_AND_CONSISTENT
```

**33 daily anchors, every one found in Rekor, every one still in the chain unchanged.** Full transcript: `REFERENCE_ANCHOR_CHECK.txt`.

## Honest status
- An anchor proves the record **existed unchanged since that time**; it does not prove the record is **true**.
- Anchors began 2026-11-02; proofs before that are covered by the hash chain and signatures, not by Rekor.
- 0 independent witness co-signatures. Get the trust-anchor key from a source you trust; the command above reads it from our manifest.
