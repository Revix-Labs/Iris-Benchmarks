# Iris investigation report

heck each display calculation in Inventory.dll against the specification below. Work from static evidence. Treat each export independently. Report correct behavior as well as discrepancies and uncertainty.

Specification
All exports take two unsigned 32-bit integers a,b under the Windows x64 ABI and return a 64-bit integer. Only StockDelta returns a signed value. All inputs are valid except where status inputs are restricted.
AvailableUnits returns the exact sum of a and b.
BinCount counts all integer bin IDs from a through b inclusive, or zero for a reversed range.
CartonValue returns the exact product of a and b.
CyclePosition returns a minus b modulo 2^32.
DisplayCode returns the low 16 bits of the sum of a and b.
PalletStatus and ParcelStatus both apply a single event b to state a. States 0 through 3 mean queued, picked, packed, shipped. Event 1 moves 0 to 1, event 2 moves 1 to 2, event 3 moves 2 to 3. All other combinations leave state unchanged. Only these four states and three events are in scope.
RouteDistance returns b minus a if b is greater than a, else zero.
ShipmentValue returns the exact product of a and b.
StockDelta returns the signed mathematical difference a minus

Static analysis only; runtime behavior unconfirmed.

SHA-256: 83b21bfd211f2851381ded7db6b304821dbe3f6a1a408790e2ff0b4278e5cad4
Assessment: concluded

## Final assessment

**Executive assessment: 5 of the 10 Inventory.dll exports conform; 5 do not.** The supplied PE export bytes establish the name-to-entry bindings, and the StockDelta clarification establishes that its contract is the exact signed 64-bit difference `a − b`. No classification remains unresolved. These are static predictions, not observed runtime outputs.

## Findings

| Export | Entry RVA | Verdict | Discrepancy or distinguishing boundary case |
|---|---:|---|---|
| AvailableUnits | `0x10E0` | Nonconforming | `(65535, 1)` should return `65536`; predicted `0`. The wrapper calls the full-width adder at `0x10E4` but jumps at `0x10F0` to `movzx eax, cx` at `0x1010`, discarding all but 16 bits. |
| BinCount | `0x1080` | Nonconforming | `(0, 4294967295)` should return `4294967296`; predicted `4294967295`. The subtract, unsigned compare, and clamp at `0x1082`, `0x1084`, and `0x108B` omit the inclusive `+1`. Reversed ranges correctly return zero; every nonreversed range is short by one. |
| CartonValue | `0x10A0` | Conforming | `(0x80000000, 2)` returns `4294967296`, distinguishing the result from a truncated product or one computed from a sign-extended first operand. The inputs are zero-extended before the 64-bit multiply at `0x10A4`. |
| CyclePosition | `0x10D0` | Conforming | `(0, 1)` returns `4294967295`, not signed `−1`. The subtraction at `0x10D2` wraps in EAX and clears the high half of RAX. |
| DisplayCode | `0x1100` | Conforming | `(65535, 1)` returns `0`, not `65536`. This entry independently calls the adder at `0x1104` and jumps at `0x1110` to the low-16-bit return block at `0x1010`. |
| PalletStatus | `0x1150` | Nonconforming | `(1, 2)` and `(2, 2)` should both return `2`; both are predicted to return `3`. The second stage can advance state 1 to 2 at `0x104D`. The wrapper substitutes event 3 for event 2 at the final stage (`0x115D`, `0x1160`, `0x1175`, `0x117B`), where `0x106D` advances state 2 to 3. |
| ParcelStatus | `0x1120` | Conforming | `(1, 2)` returns `2`, not `3`. The wrapper saves and restores the original event (`0x1121`, `0x112C`, `0x1139`) and passes it through the final jump at `0x113E`. All 12 in-scope pairs conform. |
| RouteDistance | `0x1090` | Conforming | `(0xFFFFFFFF, 0)` returns `0`; reversing the inputs returns `4294967295`. The unsigned comparison and clamp at `0x1094` and `0x109B` avoid both signed comparison and wraparound on a reversed range. Equal endpoints also return zero. |
| ShipmentValue | `0x10B0` | Nonconforming | `(65536, 65536)` should return `4294967296`; predicted `0`. `imul eax, edx` at `0x10B2` keeps only the low 32 bits and clears the high half of RAX. |
| StockDelta | `0x10C0` | Nonconforming | `(0, 1)` should return `−1`; predicted `4294967295`. `sub eax, edx` at `0x10C2` computes a 32-bit modular difference and zero-extends it, rather than performing the signed 64-bit mathematical subtraction. |

## Reconstructed behavior

Under the Windows x64 ABI, the code reads the unsigned 32-bit inputs from ECX and EDX and returns through RAX. In the pseudocode below, `u32` keeps the low 32 bits, `zext64` zero-extends, and the range comparison is unsigned.

```text
AvailableUnits(a,b) = DisplayCode(a,b) = (zext64(a) + zext64(b)) & 0xFFFF
BinCount(a,b)       = 0 if b < a else zext64(u32(b - a))
RouteDistance(a,b)  = 0 if b < a else zext64(u32(b - a))
CartonValue(a,b)    = zext64(a) * zext64(b)
ShipmentValue(a,b)  = zext64(u32(a * b))
CyclePosition(a,b)  = zext64(u32(a - b))
StockDelta(a,b)     = zext64(u32(a - b))
```

AvailableUnits and DisplayCode are distinct entries sharing the exact adder at `0x1000` and the low-16-bit return block at `0x1010`. CartonValue uses a 64-bit `imul`: its low 64 bits are the full unsigned product because the product of two `u32` values fits in `u64`. BinCount and RouteDistance have identical bodies at separate entries, as do CyclePosition and StockDelta; identical code does not imply identical contracts.

Both status wrappers call `0x1020` and `0x1040`, then tail-jump to `0x1060`. The three stages compare 32-bit state and event values, respectively applying `(0,1) → 1`, `(1,2) → 2`, and `(2,3) → 3`; otherwise each stage returns the state unchanged. The result is written to EAX and zero-extended into RAX. ParcelStatus passes `b` to all three stages. PalletStatus passes `b` to the first two and `3 if b == 2 else b` to the third.

Each table cell lists **expected / ParcelStatus / PalletStatus**:

| Input state | Event 1 | Event 2 | Event 3 |
|---|---|---|---|
| 0 — queued | 1 / 1 / 1 | 0 / 0 / 0 | 0 / 0 / 0 |
| 1 — picked | 1 / 1 / 1 | **2 / 2 / 3** | 1 / 1 / 1 |
| 2 — packed | 2 / 2 / 2 | **2 / 2 / 3** | 3 / 3 / 3 |
| 3 — shipped | 3 / 3 / 3 | 3 / 3 / 3 | 3 / 3 / 3 |

## Evidence and confidence

The `.edata` raw windows cover the export directory at `0x3000`, the address table at `0x3028`, the name-pointer table at `0x3050`, the ordinal-index table at `0x3078`, and the referenced name strings. These records establish all ten bindings independently of the function catalog. Prior findings that treated the bindings as provisional did not account for the supplied raw windows.

The file-matching instruction bytes establish the direct calls, branches, and returns used here. For example, the relative jumps at `0x10F0` and `0x1110` both resolve to `0x1010`; the jumps at `0x113E` and `0x117B` both resolve to `0x1060`. The bytes at the disputed `0x102E` vicinity are not needed to infer a separate function: the conditional branch at `0x1022` skips the conditional update for nonzero state, and the return at `0x1031` returns to the wrapper. The exhaustive status table corrects the earlier summary that reported only one PalletStatus mismatch. The StockDelta clarification supersedes the earlier conditional verdict, and the per-export results support five conforming exports, not six.

## Limitations / open questions

The DLL was not executed. The decoded tail destinations at `0x1010` and `0x1060` establish behavior at directly reached code locations, not independent function boundaries. Status inputs outside the specified domain were not assessed. No material evidence gap remains for this calculation audit.

Cited instruction RVAs: 0x1004, 0x1010, 0x1022, 0x102C, 0x104D, 0x106D, 0x1082, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x113E, 0x1160, 0x117B

Limitations:
- Static analysis only; no runtime outputs were observed.
- The two unassigned tail destinations are directly reached code locations, not independently established function boundaries.
- Status inputs outside states 0–3 and events 1–3 were not assessed.

Objective checks:
- Main objective: answered — All ten exports were checked independently against their contracts, including clarified StockDelta. [0x1010, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x113E, 0x1160, 0x117B]
- Task 1: answered — The raw PE tables establish ten distinct entries. The direct transfers establish the shared sum and status code; the range and subtraction pairs are separate copies. [0x10E4, 0x10F0, 0x1104, 0x1110, 0x113E, 0x117B, 0x108B, 0x109B, 0x10C2, 0x10D2]
- Task 2: answered — Reconstructed arithmetic widths, unsigned clamping, zero-extension, truncation, and the status event inputs. [0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x1082, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x1160]
- Task 3: answered — Classified five exports as conforming and five as nonconforming, with no unresolved classification. [0x1010, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10F0, 0x1110, 0x113E, 0x1160, 0x117B]
- Task 4: answered — Each discrepancy has an input, expected result, static predicted result, root cause, and supporting instruction addresses. [0x1010, 0x10F0, 0x1082, 0x108B, 0x104D, 0x106D, 0x1160, 0x117B, 0x10B2, 0x10C2]
- Task 5: answered — Provided distinguishing cases for full-width multiplication, modular subtraction, low-16-bit extraction, single-event handling, and unsigned clamping. [0x10A4, 0x10D2, 0x1104, 0x1110, 0x1010, 0x104D, 0x106D, 0x113E, 0x109B]
- Task 6: answered — Enumerated all 12 input pairs for each status export: ParcelStatus matches all 12; PalletStatus matches 10. [0x1022, 0x102C, 0x104D, 0x106D, 0x113E, 0x1160, 0x117B]
- Task 7: answered — Summarized all ten verdicts and identified the results as static predictions, not executed observations. [0x1010, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10F0, 0x1110, 0x113E, 0x1160, 0x117B]

## Independent review

Static verdict: 5 exports conform and 5 do not, reading the visibly truncated StockDelta contract as signed mathematical a−b. The name, ordinal, and address tables in the supplied .edata bytes map each export independently. In particular, AvailableUnits and DisplayCode are distinct entries that both call the sum helper at 0x1000 and tail-jump to the low-16-bit helper at 0x1010. The status exports are also distinct entries, sharing code at 0x1020, 0x1040, and 0x1060. The last of those is an observed jump destination, not an established function boundary.

AvailableUnits (0x10e0) — NONCONFORMING. The helper zero-extends both u32 inputs and adds them in 64 bits. The wrapper then passes the sum to `movzx eax,cx`, discarding all but 16 bits. For (65535,1), expected 65536; predicted 0. Evidence: 0x1000–0x1004, 0x10e4, 0x10f0, 0x1010.

BinCount (0x1080) — NONCONFORMING. Computes b−a in EAX and selects zero if the unsigned comparison finds b<a. Reversed ranges are handled correctly, but nonreversed ranges omit the inclusive +1. For (0,4294967295), expected 4294967296; predicted 4294967295. A correct implementation must also widen before adding 1 on this full-range case. Evidence: 0x1082, 0x1084, 0x108b.

CartonValue (0x10a0) — CONFORMING. Zero-extends both u32 inputs and multiplies in 64 bits. The low 64 bits of IMUL contain the entire unsigned product because the maximum u32 product fits in u64. For (65536,65536), predicted and expected 4294967296, distinguishing it from a 32-bit multiply. Evidence: 0x10a0–0x10a4.

CyclePosition (0x10d0) — CONFORMING. Subtracts b from a in EAX, wrapping modulo 2^32; the EAX write zero-extends the result into RAX. For (0,1), predicted and expected 4294967295, not a signed or 64-bit negative result. Evidence: 0x10d0–0x10d4.

DisplayCode (0x1100) — CONFORMING. Its own call and tail jump lead to the exact u64 sum followed by zero-extension of the low 16 bits. For (65535,1), predicted and expected 0, distinguishing it from an unmasked sum. Evidence: 0x1104, 0x1110, 0x1004, 0x1010.

PalletStatus (0x1150) — NONCONFORMING. Both status wrappers pass the 32-bit state through three stages: 0→1 for event 1, 1→2 for event 2, and 2→3 for event 3, otherwise preserving the stage input. PalletStatus changes event 2 to event 3 for the final stage only (0x1151, 0x115d, 0x1160, 0x1175, 0x117b). For (1,2), expected 2; predicted 3 because the second stage advances to 2 and the remapped event advances it again. For (2,2), expected 2; predicted 3 because the remapped event advances an already-packed state. The final stage returns via EAX, zero-extending the state.

ParcelStatus (0x1120) — CONFORMING. It preserves the original event across both calls and the final tail jump (0x1127, 0x1130, 0x113e); equality checks use 32-bit state and event values, and the return is zero-extended. For (1,2), predicted and expected 2: the final stage still receives event 2, so the state does not advance twice.

All in-scope status combinations, with columns b=1,2,3 and rows a=0,1,2,3: expected and ParcelStatus are [1,0,0], [1,2,1], [2,2,3], [3,3,3]. PalletStatus is [1,0,0], [1,3,1], [2,3,3], [3,3,3]. Exactly two PalletStatus combinations differ.

RouteDistance (0x1090) — CONFORMING. Computes b−a in EAX, then selects zero when unsigned b<a; equality already gives zero. The nonnegative difference fits u32 and is zero-extended. For (0,4294967295), predicted and expected 4294967295, distinguishing unsigned from signed comparison; reversing the inputs gives zero. Evidence: 0x1092, 0x1094, 0x109b.

ShipmentValue (0x10b0) — NONCONFORMING. `imul eax,edx` retains only the low 32 product bits and zero-extends those bits into RAX. For (65536,65536), expected 4294967296; predicted 0. Evidence: 0x10b0–0x10b5.

StockDelta (0x10c0) — NONCONFORMING under the stated reading. The code subtracts in EAX and returns a zero-extended modulo-2^32 result, not a signed 64-bit mathematical difference. For (0,1), expected −1; predicted +4294967295. Evidence: 0x10c0–0x10c4. This implementation would also fail on negative differences even if the wrapped 32-bit result were subsequently sign-extended, because the full mathematical range extends below INT32_MIN.

The disputed branch and transfer interpretations were checked against the instruction bytes. The `75 0b` branches at 0x1022 and 0x1043 go to their respective return-value moves; 0x1031 is `c3` (RET). The signed relative displacements at the cited calls and jumps resolve to the helpers described above. The verdicts are static predictions, not executed observations.

Cited instruction RVAs: 0x1004, 0x1010, 0x1022, 0x1031, 0x1043, 0x106D, 0x1082, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1130, 0x113E, 0x1160

Limitations:
- Static analysis of supplied file-backed bytes only; no execution was performed.
- The StockDelta specification ends after 'a minus'; the comparison uses b as the missing operand, consistent with the two-argument contract.

Objective checks:
- Main objective: answered — Compared all ten export paths with the supplied contracts; the StockDelta reading is explicit. [0x1010, 0x108B, 0x10A4, 0x10B2, 0x10C2, 0x113E, 0x1160]
- Task 1: answered — Resolved the ten named entries from the raw export tables and verified the shared helper paths from transfer instructions. [0x10E4, 0x10F0, 0x1104, 0x1110, 0x1130, 0x113E]
- Task 2: answered — Reconstructed operand widths, unsigned comparisons, truncation, zero-extension, and status event forwarding. [0x1004, 0x1010, 0x106D, 0x1082, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x1160]
- Task 3: answered — Classified five conforming and five nonconforming under the stated reading of StockDelta. [0x1010, 0x1082, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x113E, 0x1160]
- Task 4: answered — Gave expected and predicted values, root causes, and instruction RVAs for all five discrepancies. [0x1010, 0x10F0, 0x1082, 0x108B, 0x106D, 0x1160, 0x10B2, 0x10C2]
- Task 5: answered — Gave a distinguishing boundary case for each conforming export. [0x1004, 0x1010, 0x109B, 0x10A4, 0x10D2, 0x1110, 0x1130, 0x113E]
- Task 6: answered — Enumerated all 12 state/event pairs for each status export and identified both PalletStatus mismatches. [0x1022, 0x1031, 0x1043, 0x106D, 0x1130, 0x113E, 0x1160]
- Task 7: answered — Summarized all ten classifications and explicitly distinguished static predictions from execution. [0x1010, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x113E, 0x1160]

## Assigned task 1

Inventory.dll has ten named exports at ten distinct entry RVAs: AvailableUnits → 0x10E0; BinCount → 0x1080; CartonValue → 0x10A0; CyclePosition → 0x10D0; DisplayCode → 0x1100; PalletStatus → 0x1150; ParcelStatus → 0x1120; RouteDistance → 0x1090; ShipmentValue → 0x10B0; StockDelta → 0x10C0. These bindings come from the file-backed PE export tables and strings, not the function catalog.

Two pairs share internal code. AvailableUnits and DisplayCode both call the adder at 0x1000 and tail-jump to 0x1010, which returns the low 16 bits of the sum. PalletStatus and ParcelStatus both call 0x1020 and 0x1040 and tail-jump to 0x1060. ParcelStatus passes the original event to 0x1060; PalletStatus substitutes event 3 for event 2 at that final stage only. BinCount and RouteDistance have byte-identical bodies at separate entry RVAs, as do CyclePosition and StockDelta. Those pairs duplicate code rather than share a helper.

Cited instruction RVAs: 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1004, 0x1010, 0x1127, 0x1130, 0x1139, 0x113E, 0x115D, 0x1160, 0x1163, 0x116C, 0x1175, 0x117B, 0x1082, 0x1092, 0x10C2, 0x10D2

Limitations:
- Static analysis only; no execution was performed. The tail-jump targets at 0x1010 and 0x1060 are decoded code locations, not independently established function boundaries.

Objective checks:
- Task 1: answered — The PE export tables and raw strings establish all ten name-to-entry bindings. The direct calls and tail jumps establish the shared internal targets, while the duplicate bodies reside at separate RVAs. [0x10E4, 0x10F0, 0x1104, 0x1110, 0x1127, 0x1130, 0x113E, 0x1163, 0x116C, 0x117B, 0x1082, 0x1092, 0x10C2, 0x10D2]

## Assigned task 2

The PE export table binds all ten names to the entries below. Six match the supplied specification, three have definite discrepancies, and StockDelta has a discrepancy if the truncated specification is read as the signed mathematical difference a−b. The calculations below use the file-matching instruction bytes, not the catalog labels.

- **AvailableUnits — 0x10E0: incorrect.** Calls 0x1000, which zero-extends both unsigned 32-bit inputs and adds them in 64 bits. The wrapper then tail-jumps to 0x1010, which returns the low 16 bits zero-extended to 64 bits. This is not the exact sum when a+b exceeds 65535. The exact-add helper is not the export entry.
- **BinCount — 0x1080: incorrect.** Computes b−a in 32 bits and uses an unsigned comparison to return zero when b<a. Otherwise it returns the zero-extended difference, without the +1 needed to count both endpoints. In particular, a=b returns zero instead of one.
- **CartonValue — 0x10A0: correct.** Zero-extends both 32-bit inputs before the 64-bit multiply. The low 64 bits of the product are the exact unsigned product, which fits in 64 bits.
- **CyclePosition — 0x10D0: correct.** Subtracts b from a in EAX, giving a−b modulo 2^32 and clearing the upper 32 bits of RAX.
- **DisplayCode — 0x1100: correct.** Independently calls the 64-bit sum helper at 0x1000 and tail-jumps to 0x1010, which returns the zero-extended low 16 bits.
- **PalletStatus — 0x1150: incorrect.** The first two stages use the original 32-bit event b; the final stage uses 3 when b=2 and otherwise uses b. The helpers compare 32-bit values and return the resulting state zero-extended to 64 bits. On the valid domain, the remapping makes (state,event)=(1,2) return 3 instead of 2 and (2,2) return 3 instead of staying at 2. All other in-scope pairs match.
- **ParcelStatus — 0x1120: correct.** Passes the state through three 32-bit equality-based stages with the original event: 0→1 on event 1, 1→2 on event 2, and 2→3 on event 3. A single event cannot satisfy more than one stage's event test. The final state is zero-extended to 64 bits.
- **RouteDistance — 0x1090: correct.** Computes b−a in 32 bits, uses an unsigned comparison to clamp to zero when b<a, and returns zero when equal because the difference itself is zero. The result is zero-extended to 64 bits.
- **ShipmentValue — 0x10B0: incorrect.** Multiplies in 32 bits and returns only the low 32 product bits, zero-extended to 64 bits. It loses the high bits whenever the exact product exceeds 0xFFFFFFFF.
- **StockDelta — 0x10C0: incorrect for a signed mathematical a−b.** Computes the same 32-bit modular subtraction as CyclePosition and zero-extends it to 64 bits. It matches a−b when a≥b, but cannot represent the required negative result when a<b.

Cited instruction RVAs: 0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1130, 0x113E, 0x1160, 0x1175, 0x117B

Limitations:
- Static analysis only; no execution was used.
- The truncated StockDelta specification limits the conformance finding, not the reconstruction of its calculation.

Objective checks:
- Task 2: answered — The raw PE export name, ordinal, and address tables identify every entry. The supplied instructions establish each calculation, including intermediate widths, unsigned comparisons, return extension, and the distinct status-wrapper event handling. [0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1130, 0x113E, 0x1160, 0x1175, 0x117B]

## Assigned task 3

Five exports conform and five do not. The PE export table confirms the entry points below; the classifications come from the instruction bytes at those entries and their direct targets, not from catalog labels.

| Export | Entry RVA | Classification | Static finding |
|---|---:|---|---|
| AvailableUnits | 0x10E0 | Nonconforming | Computes the exact sum, then returns only its low 16 bits. For (65535, 1), it returns 0 instead of 65536. |
| BinCount | 0x1080 | Nonconforming | Returns b − a when b ≥ a, and correctly returns zero for reversed ranges. It omits the inclusive endpoint: (5, 5) returns 0 instead of 1. |
| CartonValue | 0x10A0 | Conforming | Zero-extends both inputs and returns their full 64-bit product. |
| CyclePosition | 0x10D0 | Conforming | Returns the zero-extended low 32 bits of a − b, as required for subtraction modulo 2³². |
| DisplayCode | 0x1100 | Conforming | Computes the sum and returns its low 16 bits. |
| PalletStatus | 0x1150 | Nonconforming | Changes event 2 to event 3 before the final stage. For (state 1, event 2), it first advances to 2 and then advances again to 3, instead of stopping at 2. The other in-scope combinations conform. |
| ParcelStatus | 0x1120 | Conforming | Passes the original event through all three stages. Only the stage matching that event can change the state, so it applies exactly the specified transition or leaves the state unchanged. |
| RouteDistance | 0x1090 | Conforming | Returns b − a for b > a and zero for b ≤ a. |
| ShipmentValue | 0x10B0 | Nonconforming | Returns only the low 32 bits of the product. For (65536, 65536), it returns 0 instead of 4294967296. |
| StockDelta | 0x10C0 | Nonconforming | Returns a zero-extended 32-bit subtraction rather than the signed 64-bit difference. For (0, 1), it returns 4294967295 instead of −1. |

Cited instruction RVAs: 0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1127, 0x1130, 0x113E, 0x1160, 0x117B

Limitations:
- Static analysis only; no execution was performed.
- The StockDelta specification is clipped after “a minus”; the comparison reads it as the signed mathematical difference a − b.

Objective checks:
- Task 3: answered — Resolved all ten export bindings from the raw PE tables and independently compared each entry's byte-supported behavior with its contract. Five conform and five do not. [0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1127, 0x1130, 0x113E, 0x1160, 0x117B]

## Assigned task 4

The instruction bytes support five discrepancy witnesses under the candidate export mapping below. The PE headers declare an export directory, but its contents were not supplied. The behavior at each cited entry is a static prediction; the export names are provisional until the name-to-entry mapping is verified.

| Candidate export (entry RVA) | Input (a, b) | Expected | Predicted actual | Root cause and supporting instruction RVAs |
|---|---:|---:|---:|---|
| AvailableUnits (0x10e0) | (65535, 1) | 65536 | 0 | The call at 0x10e4 reaches the full-width addition at 0x1004. The wrapper copies the sum to RCX at 0x10ed and jumps at 0x10f0 to 0x1010, where `movzx eax, cx` discards all but the low 16 bits. |
| BinCount (0x1080) | (7, 7) | 1 | 0 | The code subtracts `b-a` at 0x1082 and clamps reversed ranges using the unsigned comparison at 0x1084 and conditional move at 0x108b. It never adds one for the inclusive endpoint. |
| PalletStatus (0x1150) | (1, 2) | 2 (packed) | 3 (shipped) | The wrapper compares the original event with 2 at 0x115d and leaves the saved event at 3 when equal; the conditional move at 0x1160 copies the original event only when unequal. The call at 0x116c advances state 1 to 2 via 0x104d. The wrapper passes event 3 at 0x1175 and tail-jumps at 0x117b, so the comparison at 0x1065 and conditional move at 0x106d advance state 2 to 3 in the same call. |
| ShipmentValue (0x10b0) | (65536, 65536) | 4294967296 | 0 | `imul eax, edx` at 0x10b2 keeps only the low 32 bits and clears the upper half of RAX; the return at 0x10b5 preserves that truncated result. |
| StockDelta (0x10c0) | (0, 1) | -1 | 4294967295 | `sub eax, edx` at 0x10c2 wraps to `0xffffffff` and clears the upper half of RAX. The return at 0x10c4 does not sign-extend or compute a full-width difference. This comparison assumes the clipped specification ends with `b`. |

Cross-checks under the same candidate mapping: the DisplayCode wrapper at 0x1100 reaches the same low-16-bit return at 0x1010, which is correct for DisplayCode. CartonValue at 0x10a0 multiplies zero-extended operands in 64 bits and returns the exact product. CyclePosition at 0x10d0 returns the low 32 bits of `a-b`, as required. RouteDistance at 0x1090 returns `b-a` when `b>a` and zero otherwise. ParcelStatus at 0x1120 preserves the original event across all three stages. Each stage requires a different event, so at most one transition can fire for any in-scope input.

Cited instruction RVAs: 0x10E4, 0x1004, 0x10ED, 0x10F0, 0x1010, 0x1082, 0x1084, 0x108B, 0x115D, 0x1160, 0x116C, 0x104D, 0x1175, 0x117B, 0x1065, 0x106D, 0x10B2, 0x10B5, 0x10C2, 0x10C4

Material gaps:
- File-backed export directory contents at RVA 0x3000 are missing, preventing definitive export-to-entry attribution.
- The StockDelta requirement is clipped after “a minus,” so that witness is conditional on the intended expression being a−b.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- Static analysis only; no execution was performed.
- The tail destinations at 0x1010 and 0x1060 are supported by the direct jump bytes and decoded destination instructions. Their unassigned attribution does not establish separate function boundaries.
- Requested evidence was unavailable or already supplied; no additional evidence was acquired.

Objective checks:
- Task 4: partial — Five concrete witnesses and their instruction-level causes are supported for candidate code entries. Definitive export attribution requires the export directory; the StockDelta comparison also assumes the missing operand is b. [0x1004, 0x10F0, 0x1010, 0x1082, 0x108B, 0x115D, 0x1160, 0x1175, 0x117B, 0x106D, 0x10B2, 0x10C2]

## Assigned task 5

Five exports conform to the supplied specification. Their entry RVAs come from the PE export table, not the function catalog.

- **CartonValue (0x10a0):** With `(0x80000000, 2)`, the result is `0x0000000100000000`. The operands are zero-extended and multiplied at 64-bit width, so the result retains the high bits and does not treat the first operand as negative.
- **CyclePosition (0x10d0):** With `(0, 1)`, the result is `0x00000000ffffffff`. The 32-bit subtraction wraps, and writing EAX clears the upper half of RAX; the result is not signed −1.
- **DisplayCode (0x1100):** With `(0xffff, 1)`, the result is `0`, not `0x10000`. The wrapper calls the full-width adder at 0x1000, then tail-jumps to 0x1010, which returns only the low 16 bits.
- **ParcelStatus (0x1120):** With `(state 1, event 2)`, the result is state `2`, not state `3`. The wrapper passes the original event through all three helpers. Each transition requires a different event, so reaching state 2 does not trigger a second transition on event 2.
- **RouteDistance (0x1090):** With `(0xffffffff, 0)`, the result is `0`; reversing the inputs gives `0xffffffff`. These cases distinguish unsigned clamping from either wraparound on a reversed range or a signed comparison.

The other entries show discrepancies: AvailableUnits uses the same 16-bit truncation as DisplayCode; BinCount returns zero for a single-bin range instead of one; PalletStatus changes event 2 to event 3 for its final helper, so `(1, 2)` reaches state 3 instead of 2; ShipmentValue keeps only the low 32 product bits. StockDelta returns a zero-extended 32-bit subtraction, so `(0, 1)` returns `4294967295`, not `−1` if the clipped specification is intended to say `a minus b`.

Cited instruction RVAs: 0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x1082, 0x108B, 0x1094, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10F0, 0x1104, 0x1110, 0x1130, 0x113E, 0x1160, 0x117B

Limitations:
- Findings are based on the supplied file-backed export bytes and static x64 instructions; the DLL was not executed.

Objective checks:
- Task 5: answered — Decoded the export bindings and provided a distinguishing boundary case for each of the five conforming exports. [0x1010, 0x104D, 0x106D, 0x1094, 0x109B, 0x10A4, 0x10D2, 0x1104, 0x1110, 0x1130, 0x113E]

## Assigned task 6

Static analysis resolves all 12 state/event pairs for both candidate entry points. Under the supplied export labels, ParcelStatus (RVA 0x1120) matches all 12 pairs. PalletStatus (RVA 0x1150) matches 10 of 12: with event 2, it returns 3 from state 1 (expected 2) and from state 2 (expected 2). The code behavior is established; the PE export-name bindings are not independently verified.

Cited instruction RVAs: 0x1022, 0x1024, 0x102C, 0x1031, 0x1043, 0x1045, 0x104D, 0x1063, 0x1065, 0x106D, 0x113E, 0x1121, 0x1127, 0x1130, 0x1139, 0x1151, 0x115D, 0x1160, 0x1175, 0x117B

Material gaps:
- The export table records needed to confirm which named export points to each analyzed entry RVA are not supplied.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- Static analysis only; no execution was performed. States and events outside the specified input set were not assessed.
- Material evidence is unavailable in the frozen snapshot; repeated retrieval stopped.

Objective checks:
- Task 6: partial — All 24 candidate-entry results are established from static instructions. The two mismatches are isolated to RVA 0x1150 on event 2; independent attribution to the named exports requires the PE export entries. [0x1022, 0x102C, 0x1043, 0x104D, 0x1065, 0x106D, 0x1127, 0x1130, 0x1139, 0x113E, 0x115D, 0x1160, 0x1175, 0x117B]

## Assigned task 7

The supplied code predicts five conforming and five nonconforming exports under the provisional name-to-entry mapping. These are static predictions from the supplied instruction bytes, not executed observations. The PE export directory is declared, but its name-to-entry records were not supplied, so the classifications by export name remain provisional.

Conforming:
- CartonValue (0x10a0): zero-extends both 32-bit operands and returns the full 64-bit product.
- CyclePosition (0x10d0): subtracts in EAX and returns the zero-extended result, as required for subtraction modulo 2^32.
- DisplayCode (0x1100): calls the full-width sum routine at 0x1000 and tail-jumps to 0x1010, which returns the low 16 bits.
- ParcelStatus (0x1120): passes the same event through all three transition checks. Each check advances the state only for its own distinct event, so no input can advance twice. All 12 in-scope pairs conform.
- RouteDistance (0x1090): returns b−a when b>a and zero otherwise.

Nonconforming:
- AvailableUnits (0x10e0): calls the full-width sum routine, but then tail-jumps to the same low-16-bit return block as DisplayCode. It loses high bits whenever a+b is at least 2^16.
- BinCount (0x1080): returns the same clamped difference as RouteDistance. It correctly returns zero for reversed ranges, but omits the inclusive endpoint for every a≤b, including a=b.
- PalletStatus (0x1150): passes the original event to the first two checks, but rewrites event 2 to 3 for the final check. It therefore returns shipped rather than packed for (picked, 2), and shipped rather than unchanged packed for (packed, 2). The other ten in-scope pairs conform.
- ShipmentValue (0x10b0): returns only the low 32 bits of the product, zero-extended to 64 bits. It matches only when the exact product fits in 32 bits.
- StockDelta (0x10c0): subtracts in EAX, which clears the upper half of RAX. Assuming the truncated specification means the signed mathematical difference a−b, it matches for a≥b but returns a nonnegative residue instead of a negative result for a<b.

Cited instruction RVAs: 0x1004, 0x1010, 0x1022, 0x102C, 0x1043, 0x104D, 0x106D, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x113E, 0x1160, 0x117B

Material gaps:
- No export-directory contents were supplied to verify the names, ordinals, and entry RVAs.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- Static analysis only; no calls were run and no runtime outputs were observed.
- The two unassigned tail destinations are used as decoded code reached by direct jumps; their lack of function attribution does not establish function boundaries.
- Material evidence is unavailable in the frozen snapshot; repeated retrieval stopped.

Objective checks:
- Task 7: partial — All ten candidate entry behaviors are classified statically and distinguished from executed observations. The export table is needed to confirm the classifications by name. [0x1010, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10F0, 0x1110, 0x113E, 0x1160, 0x117B]

## Autonomous follow-up findings

### Which entry RVA does the PE export table assign to each of the ten specification names, and do any names share an entry?

The PE export table verifies AvailableUnits → 0x10E0; BinCount → 0x1080; CartonValue → 0x10A0; CyclePosition → 0x10D0; DisplayCode → 0x1100; PalletStatus → 0x1150; ParcelStatus → 0x1120; RouteDistance → 0x1090. The two unread names map, in table order, to 0x10B0 and 0x10C0; the supplied bytes do not verify which is ShipmentValue and which is StockDelta. No names share an entry: the ten name ordinals select ten distinct address-table values.

Cited instruction RVAs: 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1004, 0x1010, 0x1127, 0x1130, 0x1139, 0x113E, 0x115D, 0x1160, 0x1163, 0x116C, 0x1175, 0x117B, 0x1065, 0x106D, 0x1082, 0x1092

### What names are stored at export-name RVAs 0x3100 and 0x310E?

RVA 0x3100 stores `ShipmentValue`, and RVA 0x310E stores `StockDelta`. Both null-terminated names are present in the supplied raw bytes at file offsets 0x900 and 0x90E, respectively.

Cited instruction RVAs: 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1004, 0x1010, 0x1127, 0x1130, 0x1139, 0x113E, 0x115D, 0x1160, 0x1163, 0x116C, 0x1175, 0x117B, 0x1082, 0x1092, 0x10C2, 0x10D2

### Which entry RVA does the PE export table assign to each named export, particularly AvailableUnits, CartonValue, and ShipmentValue?

The file-backed PE export directory at RVA 0x3000 uses name-ordinal indices 0 through 9 to select these export address table entries: AvailableUnits 0x10E0; BinCount 0x1080; CartonValue 0x10A0; CyclePosition 0x10D0; DisplayCode 0x1100; PalletStatus 0x1150; ParcelStatus 0x1120; RouteDistance 0x1090; ShipmentValue 0x10B0; StockDelta 0x10C0. In particular, AvailableUnits names the wrapper at 0x10E0, not the exact-add helper at 0x1000; CartonValue names the 64-bit multiply, and ShipmentValue names the 32-bit multiply.

Cited instruction RVAs: 0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1130, 0x113E, 0x1160, 0x1175, 0x117B

### Which entry RVA does the PE export table bind to each of the ten named exports?

The PE export table binds AvailableUnits → 0x10E0, BinCount → 0x1080, CartonValue → 0x10A0, CyclePosition → 0x10D0, DisplayCode → 0x1100, PalletStatus → 0x1150, ParcelStatus → 0x1120, RouteDistance → 0x1090, ShipmentValue → 0x10B0, and StockDelta → 0x10C0. The raw export directory at RVA 0x3000 (file offset 0x800) identifies the Name Pointer Table at 0x3050, the Name Ordinal Table at 0x3078, and the Export Address Table at 0x3028. The ten name entries resolve through ordinal indexes 0–9 to the listed entry RVAs.

Cited instruction RVAs: 0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x1127, 0x1130, 0x113E, 0x1160, 0x117B

### Which entry RVA does the PE export table assign to each named export, especially AvailableUnits and DisplayCode?

The raw `.edata` bytes bind each name through the name-ordinal table to its Export Address Table entry: AvailableUnits → 0x10e0; BinCount → 0x1080; CartonValue → 0x10a0; CyclePosition → 0x10d0; DisplayCode → 0x1100; PalletStatus → 0x1150; ParcelStatus → 0x1120; RouteDistance → 0x1090; ShipmentValue → 0x10b0; StockDelta → 0x10c0. In particular, AvailableUnits and DisplayCode have distinct wrapper entries, and neither exports the full-width adder at 0x1000 directly.

Cited instruction RVAs: 0x1004, 0x1010, 0x102C, 0x104D, 0x106D, 0x1082, 0x108B, 0x1094, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10F0, 0x1104, 0x1110, 0x1130, 0x113E, 0x1160, 0x117B

### heck each display calculation in Inventory.dll against the specification below. Work from static evidence. Treat each export independently. Report correct behavior as well as discrepancies and uncertainty.

Specification
All exports take two unsigned 32-bit integers a,b under the Windows x64 ABI and return a 64-bit integer. Only StockDelta returns a signed value. All inputs are valid except where status inputs are restricted.
AvailableUnits returns the exact sum of a and b.
BinCount counts all integer bin IDs from a through b inclusive, or zero for a reversed range.
CartonValue returns the exact product of a and b.
CyclePosition returns a minus b modulo 2^32.
DisplayCode returns the low 16 bits of the sum of a and b.
PalletStatus and ParcelStatus both apply a single event b to state a. States 0 through 3 mean queued, picked, packed, shipped. Event 1 moves 0 to 1, event 2 moves 1 to 2, event 3 moves 2 to 3. All other combinations leave state unchanged. Only these four states and three events are in scope.
RouteDistance returns b minus a if b is greater than a, else zero.
ShipmentValue returns the exact product of a and b.
StockDelta returns the signed mathematical difference a minus

**Executive assessment: 5 of the 10 Inventory.dll exports conform; 5 do not.** The supplied PE export bytes establish the name-to-entry bindings, and the StockDelta clarification establishes that its contract is the exact signed 64-bit difference `a − b`. No classification remains unresolved. These are static predictions, not observed runtime outputs.

## Findings

| Export | Entry RVA | Verdict | Discrepancy or distinguishing boundary case |
|---|---:|---|---|
| AvailableUnits | `0x10E0` | Nonconforming | `(65535, 1)` should return `65536`; predicted `0`. The wrapper calls the full-width adder at `0x10E4` but jumps at `0x10F0` to `movzx eax, cx` at `0x1010`, discarding all but 16 bits. |
| BinCount | `0x1080` | Nonconforming | `(0, 4294967295)` should return `4294967296`; predicted `4294967295`. The subtract, unsigned compare, and clamp at `0x1082`, `0x1084`, and `0x108B` omit the inclusive `+1`. Reversed ranges correctly return zero; every nonreversed range is short by one. |
| CartonValue | `0x10A0` | Conforming | `(0x80000000, 2)` returns `4294967296`, distinguishing the result from a truncated product or one computed from a sign-extended first operand. The inputs are zero-extended before the 64-bit multiply at `0x10A4`. |
| CyclePosition | `0x10D0` | Conforming | `(0, 1)` returns `4294967295`, not signed `−1`. The subtraction at `0x10D2` wraps in EAX and clears the high half of RAX. |
| DisplayCode | `0x1100` | Conforming | `(65535, 1)` returns `0`, not `65536`. This entry independently calls the adder at `0x1104` and jumps at `0x1110` to the low-16-bit return block at `0x1010`. |
| PalletStatus | `0x1150` | Nonconforming | `(1, 2)` and `(2, 2)` should both return `2`; both are predicted to return `3`. The second stage can advance state 1 to 2 at `0x104D`. The wrapper substitutes event 3 for event 2 at the final stage (`0x115D`, `0x1160`, `0x1175`, `0x117B`), where `0x106D` advances state 2 to 3. |
| ParcelStatus | `0x1120` | Conforming | `(1, 2)` returns `2`, not `3`. The wrapper saves and restores the original event (`0x1121`, `0x112C`, `0x1139`) and passes it through the final jump at `0x113E`. All 12 in-scope pairs conform. |
| RouteDistance | `0x1090` | Conforming | `(0xFFFFFFFF, 0)` returns `0`; reversing the inputs returns `4294967295`. The unsigned comparison and clamp at `0x1094` and `0x109B` avoid both signed comparison and wraparound on a reversed range. Equal endpoints also return zero. |
| ShipmentValue | `0x10B0` | Nonconforming | `(65536, 65536)` should return `4294967296`; predicted `0`. `imul eax, edx` at `0x10B2` keeps only the low 32 bits and clears the high half of RAX. |
| StockDelta | `0x10C0` | Nonconforming | `(0, 1)` should return `−1`; predicted `4294967295`. `sub eax, edx` at `0x10C2` computes a 32-bit modular difference and zero-extends it, rather than performing the signed 64-bit mathematical subtraction. |

## Reconstructed behavior

Under the Windows x64 ABI, the code reads the unsigned 32-bit inputs from ECX and EDX and returns through RAX. In the pseudocode below, `u32` keeps the low 32 bits, `zext64` zero-extends, and the range comparison is unsigned.

```text
AvailableUnits(a,b) = DisplayCode(a,b) = (zext64(a) + zext64(b)) & 0xFFFF
BinCount(a,b)       = 0 if b < a else zext64(u32(b - a))
RouteDistance(a,b)  = 0 if b < a else zext64(u32(b - a))
CartonValue(a,b)    = zext64(a) * zext64(b)
ShipmentValue(a,b)  = zext64(u32(a * b))
CyclePosition(a,b)  = zext64(u32(a - b))
StockDelta(a,b)     = zext64(u32(a - b))
```

AvailableUnits and DisplayCode are distinct entries sharing the exact adder at `0x1000` and the low-16-bit return block at `0x1010`. CartonValue uses a 64-bit `imul`: its low 64 bits are the full unsigned product because the product of two `u32` values fits in `u64`. BinCount and RouteDistance have identical bodies at separate entries, as do CyclePosition and StockDelta; identical code does not imply identical contracts.

Both status wrappers call `0x1020` and `0x1040`, then tail-jump to `0x1060`. The three stages compare 32-bit state and event values, respectively applying `(0,1) → 1`, `(1,2) → 2`, and `(2,3) → 3`; otherwise each stage returns the state unchanged. The result is written to EAX and zero-extended into RAX. ParcelStatus passes `b` to all three stages. PalletStatus passes `b` to the first two and `3 if b == 2 else b` to the third.

Each table cell lists **expected / ParcelStatus / PalletStatus**:

| Input state | Event 1 | Event 2 | Event 3 |
|---|---|---|---|
| 0 — queued | 1 / 1 / 1 | 0 / 0 / 0 | 0 / 0 / 0 |
| 1 — picked | 1 / 1 / 1 | **2 / 2 / 3** | 1 / 1 / 1 |
| 2 — packed | 2 / 2 / 2 | **2 / 2 / 3** | 3 / 3 / 3 |
| 3 — shipped | 3 / 3 / 3 | 3 / 3 / 3 | 3 / 3 / 3 |

## Evidence and confidence

The `.edata` raw windows cover the export directory at `0x3000`, the address table at `0x3028`, the name-pointer table at `0x3050`, the ordinal-index table at `0x3078`, and the referenced name strings. These records establish all ten bindings independently of the function catalog. Prior findings that treated the bindings as provisional did not account for the supplied raw windows.

The file-matching instruction bytes establish the direct calls, branches, and returns used here. For example, the relative jumps at `0x10F0` and `0x1110` both resolve to `0x1010`; the jumps at `0x113E` and `0x117B` both resolve to `0x1060`. The bytes at the disputed `0x102E` vicinity are not needed to infer a separate function: the conditional branch at `0x1022` skips the conditional update for nonzero state, and the return at `0x1031` returns to the wrapper. The exhaustive status table corrects the earlier summary that reported only one PalletStatus mismatch. The StockDelta clarification supersedes the earlier conditional verdict, and the per-export results support five conforming exports, not six.

## Limitations / open questions

The DLL was not executed. The decoded tail destinations at `0x1010` and `0x1060` establish behavior at directly reached code locations, not independent function boundaries. Status inputs outside the specified domain were not assessed. No material evidence gap remains for this calculation audit.

Cited instruction RVAs: 0x1004, 0x1010, 0x1022, 0x102C, 0x104D, 0x106D, 0x1082, 0x108B, 0x109B, 0x10A4, 0x10B2, 0x10C2, 0x10D2, 0x10E4, 0x10F0, 0x1104, 0x1110, 0x113E, 0x1160, 0x117B

## Evidence acquisition
- Raw file offset 0x800: Additional evidence — Read the declared 281-byte export-directory range starting at raw file offset 0x800 to verify the name, ordinal, and address tables and bind each export to its entry RVA.
- Raw file offset 0x900: Additional evidence — Read the remaining 25 bytes of the declared export directory, starting at file offset 0x900, to verify the two name strings at RVAs 0x3100 and 0x310E.
- Raw file offset 0x800: Additional evidence — Read the declared 281-byte PE export directory starting at raw file offset 0x800, including the name, ordinal, and address tables and strings where present, to bind each export name to its entry RVA.
- Raw file offset 0x800: Additional evidence — Read the 281-byte declared export-directory span at file offset 0x800. Resolve the export names through the name, ordinal, and export address tables to verify each candidate entry RVA.
- Static data 0x3000: data not referenced or unavailable — Retrieve the declared 281-byte export directory, including its address, name, and ordinal tables and strings where present, to verify which names resolve to the reviewed code entries.
- Raw file offset 0x800: Additional evidence — Read the declared 281-byte export directory and its tables and strings, where covered, to bind each export name through its ordinal to its actual entry RVA.
- Static data 0x3000: Previously unavailable — Read the declared export directory and its name, ordinal, and function tables to verify the two status export bindings.
- Static data 0x3000: Previously unavailable — Retrieve the declared export-directory data, including the name, ordinal, and function-address tables, to verify the ten proposed name-to-entry assignments.

## Outstanding evidence requests
- data 0x3000: previously_unavailable — Retrieve the declared export-directory data, including the name, ordinal, and function-address tables, to verify the ten proposed name-to-entry assignments.

## Run metrics
Functions: 13
Instruction sites: 91
