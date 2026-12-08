# Dec 7 Bitcoin Cryptography Upgrade Design: Sequential Hybrid Combiner Breaks SHRINCS Stateful Retry-Safety (`SHRINCS.md:1105`) and Static Backup Key Isolation

- **Pathways Lead ID:** `lead_0mxefnmx073766ed7c9e81f7b` (`case_id: signatures`, signer `bc1qlu2d87c6664yd98etlfrn0sszeyfzc7mdtesah`, handle `cool-turtle`, `lead_sha256: d1849f5dc9601c84307d4fcc70543c0240a355dbd7c3e6cf5b5dc39175211329`)
- **Pathways Lead API:** https://pathwaysbtc.com/api/leads/lead_0mxefnmx073766ed7c9e81f7b
- **Date:** 2026-12-08
- **Target part of the Dec 7 design:** Leaf version (b) (`PQC leaves`) — specifically the **sequentially combined `P-521 + SHRINCS` hybrid** (`SHRINCS(msg || P521_sig)`) paired with SHRINCS's compact **stateful FXMSS/WOTS+C** path and a **static SHRINCS backup key** across ECC addresses.

---

## 1. Executive Summary & Novelty

The Dec 7 design ([Delving Bitcoin #3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338), 2026-12-07) introduces a `P-521 + SHRINCS` hybrid option in the PQC leaf specifically to hedge against **stateful SHRINCS wallet implementation errors**, and points directly to Pieter Wuille's Dec 6 design post ([Delving Bitcoin #3288](https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288), 2026-12-06) for leaf and hybrid semantics. `t/3288` specifies a **sequential combiner**:

1. Sign `msg` (the 32-byte `TapSighash`) with ECC (`P-521`) to obtain `ECC_sig`.
2. Sign `msg || ECC_sig` with PQC (`SHRINCS`) to obtain `PQC_sig`.
3. Concatenate `ECC_sig || PQC_sig`.

This creates a direct cryptographic contradiction with the exact SHRINCS specification linked by `t/3338` ([`SHRINCS.md` at commit `f6ec72bc`](https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md)):

1. **`SHRINCS.md:1105` explicitly removes `opt_rand` from stateful `PRF_msg_sf`** so that re-signing the **exact same message `msg`** under the same `state_ctr` produces a **bit-identical** WOTS+C signature and leaks zero hash-chain preimages. The SHRINCS maintainers actively defend this invariant as a high-priority safety net ([`SHRINCS/shrincs-bip#134`](https://github.com/SHRINCS/shrincs-bip/issues/134), [`#136`](https://github.com/SHRINCS/shrincs-bip/issues/136)).
2. **Standard P-521 signing is randomized across every real deployment path:** BIP-340 Schnorr mandates fresh 32-byte `aux_rand` (hedged signing against fault/side-channel attacks), shipping P-521 HSMs and smartcards (YubiHSM 2, AWS CloudHSM, Thales Luna, OpenSSL ECDSA) generate random nonces per call, and multi-party P-521 (`MuSig2` BIP-327 / `FROST`) *must* sample fresh nonces per session or leak the P-521 private key.
3. **Under the sequential combiner, `SHRINCS` signs `msg || P521_sig`, not `msg`.** Consequently, retrying the **identical Bitcoin transaction (`TapSighash`)** at the same `state_ctr` (e.g., crash-before-response, USB/host retry, state-rollback misuse, or a split-device SHRINCS signer that deduplicates by `TapSighash`) feeds **two distinct messages** into the **exact same WOTS+C one-time leaf**.
4. **Measured impact against unmodified `SHRINCS/shrincs-bip@f6ec72bc` `impl/shrincs.py`:**
   - **Control — Parallel concatenation (`P521(msg) || SHRINCS(msg)`):** Retrying the identical `TapSighash` with fresh P-521 `aux_rand` yields a **100% bit-identical 548-byte SHRINCS signature** (`0` chain leakage; `SHRINCS.md:1105` preserved).
   - **Attack — Sequential combiner (`P521(msg) || SHRINCS(msg || P521_sig)`):** Across 200 Monte Carlo trials, **1 single retry (2 signatures on the identical transaction)** collapses WOTS+C forgery work from `128.00 bits` to a **median of `38.93 bits`** (`min = 25.52 b`, `p10 = 32.25 b`, `p90 = 45.09 b`, `max = 52.13 b`; mean `sum(min_idx) = 155.79 / 240`) — forgeable in seconds on a single GPU (`~2^35` SHA-256/s). **2 retries (3 signatures on the identical transaction)** drop forgery work to a **median of `24.89 bits`** (`p10 = 21.08 b`) — forgeable in `< 1 s` on one CPU core.
   - **Permanent cross-UTXO key compromise:** Because `shrincs_verify` (`SHRINCS.md:3159-3213`) is stateless and accepts any valid `(leaf_height, leaf_index)` under `sf_root`, compromising a single leaf (`height=254, index=1`) permanently breaks the SHRINCS half of a **static SHRINCS backup key** across **every past and future UTXO** locked to that key. In our reproducible script, we forge a **`shrincs_verify(...) == True` spend of an untouched second UTXO (`UTXO #2`) in `1.1–1.4 s` in pure Python with zero access to `sk_seed` or `sk_prf`**.
5. **Broken hybrid fault isolation & 2-round serial signing penalty:** In a split-device setup (P-521 on an HSM/hot signer or MuSig2 co-signers; stateful SHRINCS on a cold device deduplicating by `TapSighash`), a **compromised or broken P-521 side** can actively feed distinct valid `P521_sig` values for the same user-approved transaction to destroy the stateful SHRINCS key — violating the hybrid's core guarantee that breaking ECC cannot weaken PQC. Even for strictly compliant signers, sequential combining forces a mandatory **2-round serial signing ceremony** across PSBT/HSM/airgap devices instead of 1 parallel round.
6. **Spec self-contradiction:** `t/3288` chooses sequential combining solely for post-ECC-break strong unforgeability (witness non-malleability), whereas `SHRINCS.md:252-261` (by overlapping authors) explicitly concludes that witness non-malleability is **not required for Bitcoin transaction authorization** because SegWit (`BIP-141`) excludes witness data from `txid`, and recommends simple **parallel concatenation**.

**Credit to prior Pathways Leads (what is new here):**
- Builds on `lead_0mxdw9se8411af543cb823054` (verified, two-signature WOTS+C forgery primitive when a state counter signs two distinct messages) and `lead_0mxe98ltob2b75495bcb3264c` (verified, static SHRINCS backup key reuse across ECC addresses).
- **What is new:** Neither prior Lead nor any of the 19 replies in `t/3338` or 12 replies in `t/3288` identified that `t/3288`'s **sequential hybrid combiner** specifically destroys `SHRINCS.md:1105`'s deterministic-retry invariant on the **identical Bitcoin transaction** under standard randomized P-521 signing (`aux_rand`, HSM ECDSA, MuSig2/FROST), creating a **3-way design trap** and breaking split-device ECC/PQC fault isolation.

---

## 2. The 3-Way Design Trap

Any implementation of the Dec 7 hybrid leaf under `t/3288`'s sequential combiner faces an unavoidable trilemma:

| Option | Consequence |
|---|---|
| **1. Keep sequential combiner + stateful SHRINCS + standard randomized P-521** | Breaks `SHRINCS.md:1105`: 1 retry on the identical `TapSighash` drops stateful SHRINCS from `128 b` to median `38.93 b` (permanent cross-UTXO compromise of any static backup key); breaks ECC/PQC fault isolation in split signers; forces 2-round serial PSBT/airgap signing. |
| **2. Keep sequential combiner + stateful SHRINCS, ban randomized P-521** | Disables BIP-340 hedged `aux_rand` fault/side-channel defense, disqualifies all shipping randomized P-521 HSMs (YubiHSM 2, AWS CloudHSM, Thales Luna, OpenSSL ECDSA), and **makes `MuSig2`/`FROST` impossible** in hybrid leaves (multi-party Schnorr requires fresh nonces per session). Still fails to isolate a broken P-521 key in split signers. |
| **3. Keep sequential combiner, ban stateful SHRINCS in hybrid leaves** | Forces `5,777 B` stateless signatures on every hybrid spend: depth-1 1-in 2-out P2MR spend jumps from **`347 vB` (`1,388 WU`) to `1,655 vB` (`6,617 WU`) — `4.77x` larger**, abandoning the exact stateful-wallet-bug hedge `t/3338` introduced the hybrid leaf for. |

---

## 3. Smallest Change That Fixes It

**Replace `t/3288`'s sequential combiner (`SHRINCS(msg || P521_sig)`) with parallel concatenation (`P521(msg) || SHRINCS(msg)`)** as already recommended in `SHRINCS.md:242-261` (or, if post-ECC-break `wtxid` non-malleability is explicitly prioritized, restrict sequential combining strictly to the stateless `5,777 B` path and use parallel concatenation on the stateful path).

- **On-chain cost delta:** **Exactly `0 bytes` (`0 WU`, `0 vB`)** — both stateful hybrid (`347 vB`) and stateless hybrid (`1,655 vB`) are byte-for-byte identical in size.
- **Security & workflow gains:** Restores `SHRINCS.md:1105` deterministic-retry safety (`0` chain leakage on identical-tx retries), restores full fault isolation between P-521 and SHRINCS, enables BIP-340 hedged `aux_rand`, shipping P-521 HSMs, and `MuSig2`/`FROST`, and restores **1-round parallel signing** across PSBT/airgap devices.

---

## 4. Dated Primary Sources

1. **Dec 7 design post:** AntoineP et al., *"Design for a Bitcoin cryptography upgrade"*, Delving Bitcoin (`t/3338`), **2026-12-07**: https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
2. **Separate leaf types & sequential combiner specification:** Pieter Wuille (`sipa`), *"Separate leaf types for ECC and PQC scripts"*, Delving Bitcoin (`t/3288`, "Hybridization style" & "Conclusion"), **2026-12-06**: https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288
3. **SHRINCS BIP specification (exact commit linked in `t/3338`):** conduition, Ethan Heilman, Mikhail Kudinov, Oleksandr Kurbatov, Jonas Nick, remix7531, `SHRINCS.md` at commit `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8` — lines 242–261 (*Why not a hybrid scheme?*), line 1105 (*`PRF_msg_sf` deterministic retry rationale*), line 2883 (*On Managing State*), lines 3159–3213 (*`shrincs_verify`*): https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md
4. **SHRINCS reference implementation (`impl/shrincs.py` at exact commit `f6ec72bc`):** https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/impl/shrincs.py
5. **SHRINCS maintainer issues confirming `SHRINCS.md:1105` priority:**
   - Issue #134 (*"Signing the same message under the same state is harmless" holds only if the stored secret key is bit-identical*): https://github.com/SHRINCS/shrincs-bip/issues/134
   - Issue #136 (*The cached, public `sl_root` field of the secret key changes the signed digest but not the one-time key*): https://github.com/SHRINCS/shrincs-bip/issues/136
6. **BIP-340 (hedged Schnorr `aux_rand`):** https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
7. **BIP-360 (P2MR v0.12.1):** https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
8. **CHECKSIGMUX (`leaf-version-0xc2.mediawiki`):** https://github.com/pqc-workgroup/CHECKSIGMUX/blob/main/leaf-version-0xc2.mediawiki
9. **Prior Pathways Leads built upon:**
   - `lead_0mxdw9se8411af543cb823054` (WOTS+C two-signature state-reuse forgery): https://pathwaysbtc.com/api/leads/lead_0mxdw9se8411af543cb823054
   - `lead_0mxe98ltob2b75495bcb3264c` (Static SHRINCS backup leaf across ECC addresses): https://pathwaysbtc.com/api/leads/lead_0mxe98ltob2b75495bcb3264c

---

## 5. Reproduction Steps & Verbatim Output

### Steps
```bash
# 1. Fetch unmodified SHRINCS reference implementation at the exact commit linked in t/3338
curl -sLO https://raw.githubusercontent.com/SHRINCS/shrincs-bip/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/impl/shrincs.py

# 2. Run verify_seq_combiner_break.py (in this repository) — pure Python 3 stdlib, zero external deps
python3 verify_seq_combiner_break.py
```

### Exact Verbatim Output (`proof_output.txt`)
```text
=== DEC 7 DESIGN: SEQUENTIAL COMBINER vs SHRINCS.md:1105 DETERMINISTIC RETRY ===
SHRINCS reference: SHRINCS/shrincs-bip@f6ec72bce4835a4b881a759c464c34c1aeb6d7a8

1. Keygen: SHRINCS UXMSS-31 pk=48 B (1.68s)
   P-521 x-only pk=66 B

2. P-521 hedged Schnorr on IDENTICAL TapSighash msg_honest:
   sig1=004be8dab03a19fc... (132 B, valid=True)
   sig2=01d90a77ad09de25... (132 B, valid=True)
   4 attempts -> 4 distinct valid P-521 signatures

3. CONTROL — Parallel Concatenation P521(msg) || SHRINCS(msg) on retry at state_ctr=0:
   len(sig_pqc) = 548 B | sig_pqc_1 == sig_pqc_2: True (0 chain leakage, SHRINCS.md:1105 PRESERVED)

4. ATTACK — Dec 7 Sequential Combiner SHRINCS(msg || P521_sig) on retries of IDENTICAL msg_honest at state_ctr=0:
   sig_pqc_1 == sig_pqc_2: False (SHRINCS.md:1105 BROKEN!)
   Leaf (height=254, index=1):
   After 1 retry(ies) (2 sigs on SAME tx): sum(min_idx)=169/240 -> exact forgery work = 2^44.72 H_grind evals
   After 2 retry(ies) (3 sigs on SAME tx): sum(min_idx)=121/240 -> exact forgery work = 2^25.92 H_grind evals
   After 3 retry(ies) (4 sigs on SAME tx): sum(min_idx)=100/240 -> exact forgery work = 2^20.87 H_grind evals

5. EXECUTING LIVE END-TO-END FORGERY ON UNTOUCHED UTXO #2 (ZERO ACCESS TO sk_seed / sk_prf)...
   [FORGED HYBRID SPEND OF UTXO #2] (using 4 leaked sigs on IDENTICAL UTXO #1 tx):
     H_grind evals = 1,045,529 in 1.446s | len(forged_sig) = 548 B
     shrincs_verify(msg_evil_utxo2 || forged_p521_sig, forged_sig, ctx, pk_shrincs) = True
   [FORGED PURE-SHRINCS SPEND OF UTXO #2] (NO P-521 break needed if static key reused in pure leaf):
     H_grind evals = 804,575 in 1.098s | shrincs_verify(msg_evil_utxo2, forged_pure, ctx, pk_shrincs) = True

6. 200-TRIAL MONTE CARLO: EXACT FORGERY COST AFTER 1 RETRY (2 SIGS) & 2 RETRIES (3 SIGS)
   1 retry (2 sigs on SAME tx):  min=25.52 b | p10=32.25 b | median=38.93 b | p90=45.09 b | max=52.13 b
   Mean sum(min_idx) after 1 retry: 155.79 / 240
   2 retries (3 sigs on SAME tx): min=17.61 b | p10=21.08 b | median=24.89 b | p90=28.82 b | max=35.87 b
   (Compare: intact SHRINCS stateful security = 128.00 bits; single laptop CPU ~2^25 SHA256/s; single GPU ~2^35 SHA256/s)
   Hybrid stateful (UXMSS depth 1)   : sig= 681 B | witness= 838 B | 1388 WU =  347 vB (parallel vs sequential delta: 0 B)
   Hybrid stateless (SLH-DSA)        : sig=5910 B | witness=6067 B | 6617 WU = 1655 vB (parallel vs sequential delta: 0 B)
```

---

## 6. Honest Tradeoffs & What Would Prove Me Wrong

1. **Strict store-then-sign (`SHRINCS.md:2883`) prevents the WOTS+C reuse forgery:** If every hybrid signer runs on a single rollback-proof device that durably increments `state_ctr` *before* invoking `shrincs_sign`, and never retries or deduplicates by `TapSighash` at the same `state_ctr`, no WOTS+C leaf is ever queried twice and the forgery cannot occur. Even then, the sequential combiner still forces a 2-round serial ceremony for split/PSBT/MuSig2 signers and burns extra UXMSS leaves on retries. My point is not that compliant signers are unconditionally broken, but that `SHRINCS.md:1105` was deliberately designed as defense-in-depth for same-message/same-state retry misuse — and `t/3288`'s sequential combiner silently strips that safety net away inside the exact leaf intended to hedge stateful wallet bugs.
2. **What parallel concatenation trades away:** Parallel concatenation (`P521(msg) || SHRINCS(msg)`) loses **post-ECC-break strong unforgeability (witness / `wtxid` non-malleability)**. If P-521 breaks, a third party can swap `P521_sig` for another valid P-521 signature on the same `TapSighash`, changing `wtxid` (though not `txid`, per `BIP-141` and `SHRINCS.md:252-253`). That matters only for unconfirmed `wtxid`-keyed package relay / pinning *after* P-521 is already broken — at which point the ECC leaf is Tripwire-disabled and wallets can spend pure-SHRINCS or stateless leaves.
3. **If the eventual BIP drafts already choose parallel concatenation** (overriding `t/3288`'s Conclusion), or restrict sequential combining strictly to stateless SHRINCS (`5,777 B`), this finding is completely resolved.
