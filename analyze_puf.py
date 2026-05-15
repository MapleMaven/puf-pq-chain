# Run 1 (first cold boot)
run1 = [0xC92848E8, 0x62A3BC6E, 0x113FB76A, 0x684C3572,
        0x4C74EDB8, 0x56EE9A39, 0x9567CCC6, 0x4AA16FE0]

# Run 2 (second cold boot)
run2 = [0x802A48EA, 0x62A3B86E, 0x113FB76A, 0x68483572,
        0x4874ECB8, 0xD6EE8A19, 0x9567C8C6, 0x5AA36FE0]

# Run 3 (third cold boot)
run3 = [0xC12848E8, 0x62A39C6A, 0x113FB76A, 0x68483572,
        0x6874ADB8, 0xD6EE8A09, 0x9567C866, 0x7AB56FE0]

# Run 4 (fourth cold boot)
run4 = [0xC12A48E8, 0x62A31C6E, 0x113FB72A, 0x60483572,
        0x6874ADB8, 0xD6EE9A1B, 0x9567CC66, 0x5AA16FE0]

# Run 5 (fifth cold boot)
run5 = [0x882A48E8, 0x62A3BC6A, 0x113FB72A, 0x604C3572,
        0x6C74EDB8, 0xD6EE9A29, 0x9567C8E6, 0x5AB76FE0]

# Run 6 (sixth cold boot)
run6 = [0xC12848EA, 0x62A39C6A, 0x113FB72A, 0x60483572,
        0x4874ADB8, 0xD6EE9A09, 0x9567C8E6, 0x5AA56FE0]

# Run 7 (seventh cold boot)
run7 = [0xC82848E8, 0x62A31C6A, 0x113FB76A, 0x60483572,
        0x4C74ACB8, 0x56EE9A29, 0x9567C846, 0x7AB56FE0]

# Run 8 (eighth cold boot)
run8 = [0x892A48EA, 0x62A3986E, 0x113FB72A, 0x684C3572,
        0x4C74EDB8, 0xD6EE9A0B, 0x9567CCC6, 0x4AB76FE0]

# Run 9 (ninth cold boot)
run9 = [0x882848E8, 0x62A31C6E, 0x113FB72A, 0x684C3572,
        0x4874ADB8, 0xD6EE8A09, 0x9567C866, 0x5AB76FE0]

# Run 10 (tenth cold boot)
run10 = [0xC12848EA, 0x62A3186A, 0x113FB76A, 0x60483572,
         0x6C74ECB8, 0x56EE8A2B, 0x9567C866, 0x6AA36FE0]

print("=" * 60)
print("  BIT-LEVEL STABILITY ANALYSIS — 10 RUNS")
print("=" * 60)

runs = [run1, run2, run3, run4, run5, run6, run7, run8, run9, run10]
stable_mask = []
stable_key  = []
total_stable = 0

for w in range(8):
    mask = 0
    key  = 0
    for b in range(32):
        bits = [(runs[r][w] >> b) & 1 for r in range(len(runs))]
        if all(x == bits[0] for x in bits):   # identical across ALL runs
            mask |= (1 << b)
            key  |= (bits[0] << b)
            total_stable += 1

    stable_mask.append(mask)
    stable_key.append(key)
    print(f"  Word [{w}]  Key: 0x{key:08X}  Mask: 0x{mask:08X}  "
          f"Stable: {bin(mask).count('1'):2d}/32")

print("-" * 60)
print(f"  Total stable bits : {total_stable} / 256  ({100*total_stable/256:.1f}%)")
print("=" * 60)
print("\n  FINAL PUF KEY:")
print("  " + " ".join(f"{k:08X}" for k in stable_key))
print("\n  MASK FOR ESP32:")
print("  uint32_t mask[] = {" + ", ".join(f"0x{m:08X}" for m in stable_mask) + "};")


def gf_init_tables():
        gf_exp = [0] * 512
        gf_log = [0] * 256

        x = 1
        for i in range(255):
                gf_exp[i] = x
                gf_log[x] = i
                x <<= 1
                if x & 0x100:
                        x ^= 0x11D
                x &= 0xFF

        for i in range(255, 512):
                gf_exp[i] = gf_exp[i - 255]

        return gf_exp, gf_log


def gf_mul(a, b, gf_exp, gf_log):
        if a == 0 or b == 0:
                return 0
        return gf_exp[gf_log[a] + gf_log[b]]


def rs_generator(parity_len, gf_exp, gf_log):
        g = [1]
        for i in range(parity_len):
                root = gf_exp[i + 1]
                g_next = [0] * (len(g) + 1)
                for j in range(len(g)):
                        g_next[j] ^= g[j]
                        g_next[j + 1] ^= gf_mul(g[j], root, gf_exp, gf_log)
                g = g_next
        return g


def rs_encode_msg(msg_bytes, parity_len, gf_exp, gf_log):
        g = rs_generator(parity_len, gf_exp, gf_log)
        parity = [0] * parity_len
        for byte in msg_bytes:
                feedback = byte ^ parity[0]
                for i in range(parity_len - 1):
                        parity[i] = parity[i + 1] ^ gf_mul(g[i + 1], feedback, gf_exp, gf_log)
                parity[parity_len - 1] = gf_mul(g[parity_len], feedback, gf_exp, gf_log)
        return parity


gf_exp_table, gf_log_table = gf_init_tables()

key_bytes_le = []
for w in stable_key:
        key_bytes_le.extend([(w >> (8 * i)) & 0xFF for i in range(4)])

RS_PARITY_LEN = 16
rs_parity = rs_encode_msg(key_bytes_le, RS_PARITY_LEN, gf_exp_table, gf_log_table)

print("\n  RS(48,32) PARITY S (16 bytes):")
print("  uint8_t rs_parity[16] = {" + ", ".join(f"0x{b:02X}" for b in rs_parity) + "};")


