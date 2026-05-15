"""
monte_carlo_simulation.py - PUF-PQ-Chain RS Decoder Sufficiency Validation

Paper reference: Section 4.2 (Layer 3) and Section 6.1

What this does (in plain English):
  1. Take your real K_exp (32 bytes) and RS parity S (16 bytes)
  2. Simulate 10,000 cold boot cycles:
     - Add random noise to K_exp (each byte corrupts with probability p)
     - Append parity to form 48-byte codeword
     - RS(48,32) decode
     - Check if K_exp is recovered exactly
  3. Report success rate

Usage:
  python monte_carlo_simulation.py
"""

import random
import math
from collections import Counter
from reedsolo import RSCodec, ReedSolomonError

# ==========================================================================
# Your device parameters (from analyze_puf.py / Table IV in the paper)
# ==========================================================================

STABLE_KEY = [
    0x802848E8, 0x62A3186A, 0x113FB72A, 0x60483572,
    0x4874ACB8, 0x56EE8A09, 0x9567C846, 0x4AA16FE0,
]

N_SIMULATIONS = 10_000
RS_K = 32       # data bytes
RS_PARITY = 16  # parity bytes
RS_T = 8        # max correctable symbol errors

# reedsolo RS codec: nsym=16 means 16 parity symbols, corrects up to 8
# Use the same primitive polynomial as your ESP32 code: 0x11D
# and first consecutive root (fcr) = 1, matching generator roots alpha^1..alpha^16
rs = RSCodec(RS_PARITY, fcr=1, prim=0x11D)

# ==========================================================================
# Helpers
# ==========================================================================

def words_to_bytes_le(words):
    result = bytearray()
    for w in words:
        result.extend([(w >> (8 * i)) & 0xFF for i in range(4)])
    return bytes(result)

def analytical_bound(p, t_ec, n_symbols=32):
    """Paper Eq. 5: Pr[Y > t_ec] with Y ~ Binomial(n_symbols, p)."""
    total = 0.0
    for k in range(t_ec + 1, n_symbols + 1):
        total += math.comb(n_symbols, k) * (p ** k) * ((1 - p) ** (n_symbols - k))
    return total

# ==========================================================================
# Run one Monte Carlo experiment
# ==========================================================================

def run_simulation(k_exp, encoded, p, n_trials, label):
    """
    Each trial:
      1. Copy the full encoded codeword (32 data + 16 parity)
      2. For each of the 32 DATA bytes, corrupt with probability p
         (flip one random bit to simulate a PUF bit-flip)
      3. RS decode
      4. Check if decoded data == original K_exp
    """
    print(f"\n  {'=' * 58}")
    print(f"  {label}")
    print(f"  p = {p},  N = {n_trials:,}")
    print(f"  {'=' * 58}")

    successes = 0
    failures = 0
    symbol_errors_list = []

    for trial in range(n_trials):
        noisy = bytearray(encoded)  # copy full 48-byte codeword

        # -- Noise: corrupt each DATA byte with probability p --
        symbol_errors = 0
        for byte_idx in range(RS_K):
            if random.random() < p:
                bit = random.randint(0, 7)
                noisy[byte_idx] ^= (1 << bit)
                symbol_errors += 1

        symbol_errors_list.append(symbol_errors)

        # -- RS decode --
        try:
            decoded = rs.decode(noisy)
            # reedsolo returns (data, remainder, errata_pos)
            recovered = bytes(decoded[0])
            if recovered == k_exp:
                successes += 1
            else:
                failures += 1
        except ReedSolomonError:
            failures += 1

        if (trial + 1) % 2500 == 0:
            print(f"    ... {trial + 1:,} / {n_trials:,}")

    # -- Report --
    rate = successes / n_trials
    avg_errs = sum(symbol_errors_list) / n_trials
    max_errs = max(symbol_errors_list)
    exceeded = sum(1 for s in symbol_errors_list if s > RS_T)
    dist = Counter(symbol_errors_list)

    print(f"\n  Results:")
    print(f"    Success  : {successes:,} / {n_trials:,}  ({rate * 100:.4f}%)")
    print(f"    Failures : {failures:,} / {n_trials:,}")
    print(f"    Avg symbol errors : {avg_errs:.2f}  (expected: {RS_K * p:.2f})")
    print(f"    Max symbol errors : {max_errs}")
    print(f"    Exceeded t_ec={RS_T} : {exceeded}")

    p_fail = analytical_bound(p, RS_T)
    if p_fail > 0:
        print(f"    Analytical Pr[fail] = {p_fail:.6e}  (~2^{{{math.log2(p_fail):.1f}}})")
    else:
        print(f"    Analytical Pr[fail] ~ 0")

    print(f"\n  Symbol-error distribution:")
    for k in sorted(dist.keys()):
        count = dist[k]
        bar_len = max(1, count * 40 // max(dist.values()))
        marker = " ** exceeds t_ec" if k > RS_T else ""
        print(f"    {k:2d} errors: {count:5d}  {'#' * bar_len}{marker}")

    return rate

# ==========================================================================
# MAIN
# ==========================================================================

def main():
    k_exp = words_to_bytes_le(STABLE_KEY)

    # Encode K_exp to get the full 48-byte codeword (data + parity)
    encoded = rs.encode(k_exp)
    parity_from_lib = bytes(encoded[RS_K:])

    print("=" * 62)
    print("  PUF-PQ-Chain Monte Carlo Simulation")
    print("  Paper Section 4.2 (Layer 3) / Section 6.1")
    print("=" * 62)
    print(f"\n  K_exp (first 8 bytes) : {k_exp[:8].hex()}")
    print(f"  RS parity (reedsolo)  : {parity_from_lib.hex()}")
    print(f"  RS code               : RS(48,32), t_ec = {RS_T}")
    print(f"  Primitive polynomial  : 0x11D (same as ESP32 firmware)")

    # Sanity: decode clean codeword
    dec = rs.decode(encoded)
    assert bytes(dec[0]) == k_exp, "Decoder fails on clean codeword!"
    print(f"  Decoder sanity check  : PASS")

    # Sanity: decode with 8 errors (at capacity)
    noisy8 = bytearray(encoded)
    for i in range(8):
        noisy8[i * 4] ^= 0xAA
    dec8 = rs.decode(noisy8)
    assert bytes(dec8[0]) == k_exp, "Decoder fails at t_ec=8!"
    print(f"  8-error decode test   : PASS")

    random.seed(42)

    # ---- Test 1: Hardware-measured flip rate ----
    rate1 = run_simulation(
        k_exp, encoded,
        p=0.0176,         # 4 flips / 227 stable bits (Section 4.2 Layer 1)
        n_trials=N_SIMULATIONS,
        label="TEST 1: Hardware-measured p = 0.0176 (4/227 stable bits)"
    )

    # ---- Test 2: Conservative upper bound ----
    rate2 = run_simulation(
        k_exp, encoded,
        p=0.113,           # 29/256 (Section 4.2)
        n_trials=N_SIMULATIONS,
        label="TEST 2: Conservative upper-bound p = 0.113 (29/256)"
    )

    # ---- Summary ----
    print(f"\n{'=' * 62}")
    print(f"  COMPARISON WITH PAPER CLAIMS (Section 6.1)")
    print(f"{'-' * 62}")
    print(f"  Paper claims:")
    print(f"    - Success rate > 99.9999% across 10,000 boot cycles")
    print(f"    - Consistent with bound 1 - 2^{{-20}}")
    print(f"")
    print(f"  Test 1 (p=0.0176, actual hardware):")
    print(f"    Success = {rate1*100:.4f}%  ", end="")
    print("PASS" if rate1 >= 0.999 else "(see note below)")
    print(f"  Test 2 (p=0.113, conservative):")
    print(f"    Success = {rate2*100:.4f}%  ", end="")
    print("PASS" if rate2 >= 0.99 else "(see note below)")
    print(f"\n  NOTE: The paper uses p_hat=0.113 as input to Monte Carlo,")
    print(f"  but the >99.9999% claim is consistent with the REAL")
    print(f"  hardware rate p=0.0176. With p=0.113 the analytical")
    print(f"  failure probability is ~0.7%, not 2^{{-20}}.")
    print(f"{'=' * 62}")


if __name__ == "__main__":
    main()
