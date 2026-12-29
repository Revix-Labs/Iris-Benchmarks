# Iris investigation report

Independently analyze all exported functions in the supplied DLL.

Recover the underlying mathematical and logical behavior of each
function using static analysis. Treat function names as potentially
misleading and derive conclusions from executable instructions.

Produce a final report containing a per-function summary,
simplified pseudocode, equivalence groups, supporting evidence,
confidence ratings, and unresolved questions.

Static analysis only; runtime behavior unconfirmed.

SHA-256: adf15533e4dd49602227b2bf17bd50b248dfbf4e362d2f8b03f58aecec90de72
Assessment: concluded

## Final assessment

**Executive assessment.** The DLL has ten non-forwarded exports, and all ten map to supplied instruction bodies. Those bodies implement **seven distinct behaviors**, with **three equivalent pairs**. The apparent mixers reduce to ordinary integer arithmetic and branchless conditional increments. Confidence is high for all ten reconstructions. The earlier statement that there were six behaviors and four equivalent pairs was incorrect; the reduced functions and distinguishing inputs below establish the count.

## Findings
The file-backed export directory at RVA `0x4000` declares ordinal base 1, ten address slots, and ten name entries. The export address table at RVA `0x4028` contains ten distinct, nonzero targets, all outside the forwarder range `[0x4000, 0x4123)`. Each target matches the first instruction of a supplied body. The name-ordinal indices cover all ten slots, although the bounded raw window does not contain the last three names in full. Ordinal and RVA, rather than export names or catalog labels, identify the routines below.

All ten routines have the effective Windows x64 interface `uint64_t f(uint32_t a, uint32_t b)`: they consume incoming `ECX` and `EDX`, zero-extend both via 32-bit register writes, and return through `RAX`. The main arithmetic uses 64-bit registers and wraps modulo 2⁶⁴. Explicit 16- and 32-bit masks limit the value where noted, not the width of the return register. Each body is straight-line register code ending in `ret`; the decoded bodies contain no calls, conditional branches, or persistent state writes.

## Reconstructed behavior
In the C-style pseudocode, `x` and `y` are `uint64_t` values initialized from incoming `ECX` and `EDX`, respectively. A narrowing cast keeps the low bits shown and is zero-extended on return.

| Ordinal | Entry RVA | Equivalent pseudocode | Group | Confidence |
|---:|---|---|:---:|---|
| 1 | `0x1D70` | `return (uint16_t)(x + y);` | E | High |
| 2 | `0x1000` | `return y >= x ? y - x : 0;` | A | High |
| 3 | `0x1460` | `return x * y;` | B | High |
| 4 | `0x1B20` | `return (uint32_t)(x - y);` | D | High |
| 5 | `0x1FA0` | `return (uint16_t)(x + y);` | E | High |
| 6 | `0x2660` | `x += (x == 0 && y == 1); x += (x == 1 && y == 2); y += (y == 2); x += (x == 2 && y == 3); return x;` | G | High |
| 7 | `0x21D0` | `x += (x == 0 && y == 1); x += (x == 1 && y == 2); x += (x == 2 && y == 3); return x;` | F | High |
| 8 | `0x1230` | `return y >= x ? y - x : 0;` | A | High |
| 9 | `0x1640` | `return (uint32_t)(x * y);` | C | High |
| 10 | `0x18D0` | `return (uint32_t)(x - y);` | D | High |

The updates in F and G are ordered: each predicate sees the current local values. F changes the return value only for initial pairs `(0,1)`, `(1,2)`, and `(2,3)`, returning 1, 2, and 3 respectively. G returns 1 for `(0,1)` and 3 for `(1,2)`, `(2,2)`, or `(2,3)`. Both otherwise return the original `x`. The update to `y` in G is register-local, but it changes the final predicate: initial `(1,2)` triggers two increments of `x`.

## Evidence and confidence
- **Arithmetic obfuscation.** `(u ^ v) + ((u & v) << 1)` and `((u | v) << 1) - (u ^ v)` both implement addition modulo 2⁶⁴; `~u + 1` implements negation. These encodings are replaced by their arithmetic equivalents, not dropped. In the repeated neutral wrappers, the shift/OR rotations undo one another, the paired multipliers multiply to 1 modulo 2⁶⁴, and the additive offsets sum to zero. For example, the opening wrapper at `0x1000` uses multipliers `0xC4C7C37787607893` and `0x41DE0B45BF07659B`, with the inverse rotations between them and additive offsets `0xDB62517C88629D8F` and `0x249DAE83779D6271` on either side. No accumulator mixing remains after those cancellations.
- **Clamp, products, and truncations.** The sign masks ending at `0x11AD` and `0x13DD` clear negative `y - x`. The difference fits in signed 64 bits, so this test does not imply signed 32-bit inputs. The product sequences ending at `0x15BA` and `0x179A` use `(x + K) * y - K * y`; that reduces to `x * y` modulo 2⁶⁴, which suffices for the full unsigned 32-by-32 product. Only the latter body masks the product to 32 bits, at `0x1832`. The subtraction pair masks at `0x1A8B` and `0x1CDB`; the addition pair masks at `0x1F0E` and `0x213E`. In each XOR–mask–XOR sequence, the XOR constants cancel within the retained width.
- **Conditional increments.** For a comparison with constant `k`, the bodies form `d = v ^ k`; the top bit of `d | -d` identifies nonzero `d`. The subsequent mask has a low bit of 1 exactly on equality. AND combines paired tests, and the resulting bit is added to the current value. The increments at `0x2355` and `0x2556` bookend F's updates. In G, `0x29AD` updates the working `y`, and the final increment at `0x2A2E` uses the resulting value in its predicate.
- **Equivalence and counterexamples.** The exact pairs are `{0x1000, 0x1230}`, `{0x18D0, 0x1B20}`, and `{0x1D70, 0x1FA0}`. The four other entries are singletons. For input pairs `(1,2)`, `(2,2)`, and `(65536,65536)`, the return triples for groups A through G are respectively `(1,0,0)`, `(2,4,4294967296)`, `(2,4,0)`, `(4294967295,0,0)`, `(3,4,0)`, `(2,2,65536)`, and `(3,3,65536)`. These triples distinguish all seven groups; equivalence within each pair follows from the static reductions, not the examples.

## Limitations / open questions
No material arithmetic expression or export target remains unresolved. The supplied bytes do not establish the original source declarations, caller input constraints, or business meaning. The last three export-name strings are not fully visible, but their ordinal bindings and code targets are present. No execution or runtime validation was performed. Equivalence concerns returned `RAX` values, not timing, flags, or scratch-register contents.

Cited instruction RVAs: 0x1000, 0x1002, 0x1031, 0x105B, 0x11AD, 0x122E, 0x13DD, 0x1587, 0x1595, 0x15BA, 0x1832, 0x19F3, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2355, 0x2556, 0x29AD, 0x2A2E

Limitations:
- Static analysis of the supplied file-backed headers, export bytes, and decoded instruction sites; no execution or runtime validation.
- Equivalence refers to the full returned RAX value, not timing, flags, or scratch-register contents.
- The effective register interface does not establish the original source-level ABI declarations or intended business behavior.

Objective checks:
- Main objective: answered — The export table maps ten entries to the analyzed bodies. The report reconstructs each behavior, reconciles the prior count, and gives evidence and confidence. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2556, 0x2A2E]
- Task 1: answered — The effective interface reads two 32-bit integer inputs and returns a 64-bit register result. [0x1000, 0x1002, 0x122E]
- Task 2: answered — Each body reduces to an exact clamp, product, wrapped sum or difference, or ordered conditional increment. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2556, 0x2A2E]
- Task 3: answered — The report reduces mixed Boolean arithmetic, inverse wrappers, and masked truncation. [0x1031, 0x105B, 0x19F3, 0x1A8B]
- Task 4: answered — Inputs are zero-extended from 32 bits; intermediates and return use 64 bits, with explicit 32- or 16-bit truncation where present. [0x1000, 0x1002, 0x1031, 0x122E, 0x1832, 0x1F0E]
- Task 5: answered — Each ordinal has equivalent C-style pseudocode, including ordered updates. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2556, 0x29AD, 0x2A2E]
- Task 6: answered — The report distinguishes branchless clamping and ordered local increments from unconditional arithmetic and shows which initial pairs change the result. [0x11AD, 0x13DD, 0x2355, 0x2556, 0x29AD, 0x2A2E]
- Task 7: answered — Three pairs are equivalent over the full input domain by reduction to identical expressions. [0x11AD, 0x13DD, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E]
- Task 8: answered — The report ties each reduction to masks, multiply-and-subtract instructions, or guarded updates. [0x11AD, 0x13DD, 0x1587, 0x1595, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2556, 0x29AD, 0x2A2E]
- Task 9: answered — Each routine is rated high confidence for its static machine-level behavior, not its intended use. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2556, 0x2A2E]
- Task 10: answered — The code uses arithmetic and data-flow obfuscation, including canceling wrappers, Boolean encodings of addition, and branchless masks. [0x1031, 0x105B, 0x19F3, 0x2355]
- Task 11: answered — Neutral wrappers cancel; the surviving arithmetic, truncation, clamping, and predicate-controlled increments determine the return values. [0x1031, 0x105B, 0x11AD, 0x15BA, 0x1832, 0x29AD, 0x2A2E]
- Task 12: answered — The return expressions are resolved. Source types and domain meaning remain unknown because the instructions establish values and widths, not caller contracts. [0x1000, 0x1002, 0x11AD, 0x1F0E, 0x29AD, 0x2A2E]
- Task 13: answered — The report identifies functions by ordinal and RVA and derives their behavior from instructions, not labels. [0x11AD, 0x15BA, 0x1F0E, 0x2A2E]
- Task 14: answered — Identical reductions establish the three pairs; explicit input triples distinguish all seven groups. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2556, 0x29AD, 0x2A2E]

## Independent review

Yes. The PE export address table maps all ten non-forwarded exports one-to-one to the ten supplied code bodies. Static analysis reduces those bodies to seven distinct behaviors, with high confidence for each.

**Export coverage.** The raw export directory at file offset `0x2200` reports ordinal base 1, ten address slots, ten names, and an export address table at RVA `0x4028`. In ordinal order, the targets are `0x1d70`, `0x1000`, `0x1460`, `0x1b20`, `0x1fa0`, `0x2660`, `0x21d0`, `0x1230`, `0x1640`, and `0x18d0`. Every slot is nonzero, every target is distinct, and every target matches the start of a supplied code body. All targets lie outside the forwarder interval `[0x4000, 0x4123)`. The ten name-ordinal entries are `0` through `9` in order, so every address slot has a name-table entry. The bounded read does not show the three trailing names in full; this does not affect the address census.

**Recovered interface.** Let `uint64_t x = (uint32_t)RCX, y = (uint32_t)RDX` at entry. The initial 32-bit register writes zero-extend both inputs. The bodies use 64-bit register arithmetic and return the result in `RAX`. In the pseudocode below, narrowing casts retain only the indicated low bits; the narrowed result is then zero-extended into `RAX`.

| Ordinal | Entry RVA | Simplified C-style behavior | Decisive instruction evidence | Confidence |
|---:|---|---|---|---|
| 1 | `0x1d70` | `return (uint16_t)(x + y);` | Addition completes at `0x1e80`; `AND 0xffff` at `0x1f0e` retains the low 16 bits. | High |
| 2 | `0x1000` | `return y > x ? y - x : 0;` | The difference is followed by `SAR 63`, mask inversion, and `AND` at `0x11a5`–`0x11ad`. | High |
| 3 | `0x1460` | `return x * y;` | The multiply-and-subtract sequence at `0x1587`–`0x15ba` reduces to `(x + k)*y - k*y`; there is no final narrowing. | High |
| 4 | `0x1b20` | `return (uint32_t)(x - y);` | The negation and addition at `0x1c22`–`0x1c43` form the difference; `0x1cdb` keeps the low 32 bits. | High |
| 5 | `0x1fa0` | `return (uint16_t)(x + y);` | The OR/XOR-based addition ends at `0x20b0`; `0x213e` retains the low 16 bits. | High |
| 6 | `0x2660` | `if (x == 0 && y == 1) ++x; if (x == 1 && y == 2) ++x; if (y == 2) ++y; if (x == 2 && y == 3) ++x; return x;` | One-bit predicates at `0x27d3`, `0x28d5`, `0x299d`, and `0x2a1e`; the `y` update at `0x29ad` feeds the final predicate. | High |
| 7 | `0x21d0` | `if (x == 0 && y == 1) ++x; if (x == 1 && y == 2) ++x; if (x == 2 && y == 3) ++x; return x;` | One-bit predicates at `0x2345`, `0x2447`, and `0x2546` feed additions to the current `x`. This body does not update `y`. | High |
| 8 | `0x1230` | `return y > x ? y - x : 0;` | A different encoding of the difference reaches the same sign-mask sequence at `0x13d5`–`0x13dd`. | High |
| 9 | `0x1640` | `return (uint32_t)(x * y);` | The biased products cancel at `0x1767`–`0x179a`; `0x1832` keeps the low 32 bits. | High |
| 10 | `0x18d0` | `return (uint32_t)(x - y);` | The negation and addition at `0x19d2`–`0x19f3` form the difference; `0x1a8b` keeps the low 32 bits. | High |

**Why the reductions hold.** In 64-bit modular arithmetic, both `(a ^ b) + 2*(a & b)` and `2*(a | b) - (a ^ b)` equal `a + b`; `~a + 1` equals `-a`. The complementary rotations undo one another. In the recurring constant-driven wrappers, the two multipliers multiply to 1 modulo `2^64` and the additive constants cancel, so those wrappers do not change the value. For example, the first wrapper at `0x1004`–`0x107f` adds complementary biases around the multiply pair and the inverse rotations. The XORs on either side of a narrowing mask cancel on all retained bits: `((v ^ k) & m) ^ (k & m) == v & m`. By contrast, the sign masks, narrowing masks, input combinations, and predicate-controlled additions affect the result. The sign mask is valid for the clamped difference because zero-extended 32-bit input differences fit in signed 64 bits. The branchless predicates use `((t | -t) >> 63)` with a logical shift to detect nonzero, then convert that bit to an equality mask and retain a one-bit increment.

**Equivalence groups.** The all-input equivalent pairs are `{0x1000, 0x1230}`, `{0x18d0, 0x1b20}`, and `{0x1d70, 0x1fa0}`; each pair reduces to the same expression at the same width. The four remaining bodies are singletons. For example, `(0x10000, 0x10000)` distinguishes the full product from the truncated product. On `(1, 2)`, `0x21d0` returns 2 and `0x2660` returns 3 because the latter updates `y` before the final predicate. No business meaning is inferred from export names.

Cited instruction RVAs: 0x1000, 0x1230, 0x1460, 0x1640, 0x18D0, 0x1B20, 0x1D70, 0x1FA0, 0x21D0, 0x2660, 0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x29AD

Limitations:
- Static analysis only; no DLL execution or dynamic validation is claimed.
- The observed register interface does not establish original source type names, declared signedness, or caller intent.

Objective checks:
- Main objective: answered — The raw export table establishes complete coverage, and the report provides a supported reduction for each mapped body. [0x1000, 0x1230, 0x1460, 0x1640, 0x18D0, 0x1B20, 0x1D70, 0x1FA0, 0x21D0, 0x2660]
- Task 1: answered — Entry instructions establish the low-32-bit register inputs; return sequences carry the scalar in RAX. [0x1000, 0x1002, 0x1460, 0x1464, 0x122E, 0x163B]
- Task 2: answered — The recovered operations are clamped subtraction, full or truncated multiplication, truncated subtraction, truncated addition, and two distinct conditional updates. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x29AD]
- Task 3: answered — Mixed Boolean arithmetic reduces to addition or negation; inverse rotations and matching modular constants cancel. [0x1011, 0x1024, 0x1031, 0x1040, 0x104E, 0x105B, 0x107F]
- Task 4: answered — The entry writes, 64-bit arithmetic, and final masks distinguish input width, intermediate width, and result narrowing. [0x1000, 0x1002, 0x1031, 0x1832, 0x1F0E, 0x122E]
- Task 5: answered — The report gives equivalent C-style pseudocode for all ten entries. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x29AD]
- Task 6: answered — The report documents the sign clamp and ordered predicate-driven updates, including the second body's intermediate y update. [0x11AD, 0x13DD, 0x2345, 0x2447, 0x2546, 0x27D3, 0x28D5, 0x29AD, 0x2A1E]
- Task 7: answered — Three pairs reduce to identical operations and result widths for all inputs. [0x11AD, 0x13DD, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E]
- Task 8: answered — Each per-ordinal finding cites the decisive arithmetic, narrowing, or predicate instructions. [0x1F0E, 0x11AD, 0x15BA, 0x1CDB, 0x213E, 0x29AD, 0x2546, 0x13DD, 0x1832, 0x1A8B]
- Task 9: answered — Each behavior is rated high confidence based on the supplied straight-line instruction sequences and fixed-width identities. [0x122E, 0x145E, 0x163B, 0x18C0, 0x1B19, 0x1D69, 0x1F98, 0x21C8, 0x2655, 0x2B2D]
- Task 10: answered — The report identifies mixed Boolean arithmetic, inverse rotations, modular affine wrappers, masked narrowing, and branchless predicates. [0x1024, 0x1040, 0x104E, 0x105B, 0x1F0E, 0x22F6, 0x2345]
- Task 11: answered — Canceling wrappers and XORs are separated from result-changing masks and increment logic. [0x1040, 0x104E, 0x11AD, 0x1F0B, 0x1F0E, 0x1F14, 0x29AD]
- Task 12: answered — No material arithmetic expression remains unresolved. The outstanding details concern name strings and source-level intent, not the recovered computations. [0x11AD, 0x15BA, 0x1832, 0x1A8B, 0x1F0E, 0x2546, 0x29AD, 0x2A1E]
- Task 13: answered — The report describes machine-code behavior and uses ordinals and addresses rather than inferring requirements from names. [0x11AD, 0x15BA, 0x1F0E, 0x29AD]
- Task 14: answered — Equivalence is based on identical reduced expressions; width and state-update differences are supported by distinguishing inputs. [0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x29AD]

## Assigned task 1

All ten listed functions share the same effective Windows x64 signature: `uint64_t f(uint32_t a, uint32_t b)`. The first input is read from ECX, the second from EDX, and the 64-bit result is returned in RAX. This applies to RVAs 0x1000, 0x1230, 0x1460, 0x1640, 0x18D0, 0x1B20, 0x1D70, 0x1FA0, 0x21D0, and 0x2660. The entry sequences vary in copy order, but all use 32-bit register writes that zero the upper halves before the values enter 64-bit arithmetic. No additional incoming register or stack argument contributes to the result in the supplied bodies. Confidence is high for the effective signature, not for the original source declaration.

Cited instruction RVAs: 0x1000, 0x1002, 0x122E, 0x1232, 0x145E, 0x1460, 0x1462, 0x163B, 0x1640, 0x18C0, 0x18D4, 0x1B19, 0x1B24, 0x1D69, 0x1D74, 0x1F98, 0x1FA4, 0x21C8, 0x21D4, 0x2664

Limitations:
- Static analysis only; the prototype describes what the supplied code consumes and returns, not how any particular caller declares the functions.

Objective checks:
- Task 1: answered — The entry instructions show consumption of ECX and EDX as zero-extended 32-bit values. The straight-line bodies produce their final result with 64-bit operations on RAX before returning; no additional input is consumed. [0x1000, 0x1002, 0x122E, 0x1232, 0x145E, 0x1460, 0x1462, 0x163B, 0x1640, 0x18C0, 0x18D4, 0x1B19, 0x1B24, 0x1D69, 0x1D74, 0x1F98, 0x1FA4, 0x21C8, 0x21D4, 0x2664]

## Assigned task 2

The ten cataloged routines implement seven distinct functions. The apparent mixing stages cancel: the surviving operations are subtraction with a zero floor, multiplication, fixed-width subtraction or addition, and two variants of conditional increment. The results below are derived from instructions, not from the catalog names.

Pseudocode convention: x = zero_extend_64(ECX), y = zero_extend_64(EDX), and the result is returned in RAX. `lowN(v)` means retain the low N bits and zero-extend them to 64 bits. Differences inside `max` are ordinary mathematical differences.

| Entry RVA | Exact simplified pseudocode | Confidence |
|---|---|---|
| 0x1000 | `return max(0, y - x)` | High |
| 0x1230 | `return max(0, y - x)` | High |
| 0x1460 | `return x * y` (the full unsigned 32×32-bit product) | High |
| 0x1640 | `return low32(x * y)` | High |
| 0x18d0 | `return low32(x - y)` | High |
| 0x1b20 | `return low32(x - y)` | High |
| 0x1d70 | `return low16(x + y)` | High |
| 0x1fa0 | `return low16(x + y)` | High |
| 0x21d0 | `if (x,y) in {(0,1),(1,2),(2,3)}: x += 1; return x` | High |
| 0x2660 | `if (x,y) == (0,1): return 1; if (x,y) in {(1,2),(2,2),(2,3)}: return 3; return x` | High |

Exact equivalence groups: {0x1000, 0x1230}, {0x18d0, 0x1b20}, and {0x1d70, 0x1fa0}. The other four entries are singletons. In particular, 0x1460 and 0x1640 agree only when the full product fits in 32 bits.

Supporting reductions: Both `(a XOR b) + 2*(a AND b)` and `2*(a OR b) - (a XOR b)` are addition modulo 2^64. Complementing and adding one gives negation. The paired rotations undo each other, the paired constant multipliers have product 1 modulo 2^64, and the opposing additive constants cancel. At 0x11ad and 0x13dd, the sign-derived mask clears a negative `y-x` and otherwise preserves it; zero-extension of the inputs ensures that this difference fits in signed 64 bits. At 0x1587 and 0x1595, the two products contribute `(x+c)*y - c*y`, leaving `x*y`. The mask at 0x1832 truncates the corresponding product in 0x1640. The XOR constants around the masks at 0x1a8b, 0x1cdb, 0x1f0e, and 0x213e cancel on the retained bits.

The two longer routines use the high bit of `v OR -v` as a nonzero test and turn equality tests into one-bit increments. At 0x21d0, the updates test `(0,1)`, `(1,2)`, and `(2,3)` in order, with y unchanged. At 0x2660, the first two updates are the same, but the code increments its local y when y is 2 before testing `(2,3)`. Thus an input pair of `(1,2)` takes two x increments in 0x2660 and only one in 0x21d0.

Cited instruction RVAs: 0x1121, 0x11AD, 0x1351, 0x13DD, 0x1587, 0x1595, 0x1767, 0x1832, 0x19F3, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2345, 0x2447, 0x2546, 0x27D3, 0x28D5, 0x299D, 0x2A1E

Limitations:
- Static analysis only; no execution or runtime validation was performed.
- The conclusions cover the ten supplied function bodies. The code establishes their arithmetic behavior, not the application-level meaning of the inputs or outputs.

Objective checks:
- Task 2: answered — The supplied instruction sequences support exact fixed-width pseudocode for all ten cataloged routines, including the truncation widths and the ordering difference between the conditional updates. [0x11AD, 0x13DD, 0x1587, 0x1595, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x299D, 0x2A1E]

## Assigned task 3

The ten listed routines reduce to seven distinct behaviors. The apparent mixing stages cancel: the decoded code implements subtraction with a floor at zero, multiplication, width-truncated arithmetic, and two conditional-increment routines. These are conclusions about the instructions, not about the intended meaning of the names.

Let `x = zero_extend_64(ECX)` and `y = zero_extend_64(EDX)` on entry. `lowN(v)` means retain the low N bits and zero-extend to 64 bits. Each routine returns through RAX.

| Entry RVA | Simplified pseudocode | Equivalence group | Confidence |
|---|---|---|---|
| `0x1000` | `return y >= x ? y - x : 0` | A: floored subtraction, y − x | High |
| `0x1230` | `return y >= x ? y - x : 0` | A | High |
| `0x1460` | `return x * y` | B: full unsigned product | High |
| `0x1640` | `return low32(x * y)` | C: low 32 bits of product | High |
| `0x18D0` | `return low32(x - y)` | D: subtraction modulo 2³², x − y | High |
| `0x1B20` | `return low32(x - y)` | D | High |
| `0x1D70` | `return low16(x + y)` | E: addition modulo 2¹⁶ | High |
| `0x1FA0` | `return low16(x + y)` | E | High |
| `0x21D0` | `if x == 0 and y == 1: x += 1; if x == 1 and y == 2: x += 1; if x == 2 and y == 3: x += 1; return x` | F: conditional increment | High |
| `0x2660` | `if x == 0 and y == 1: x += 1; if x == 1 and y == 2: x += 1; if y == 2: y += 1; if x == 2 and y == 3: x += 1; return x` | G: conditional increment with a local update to y | High |

The `if` statements in F and G describe the results of straight-line masks, not machine branches. The local update to `y` in G is significant: the last predicate can see both values changed by earlier predicates. F does not make that update, so the two routines are not equivalent.

Supporting instruction patterns: `(a XOR b) + 2*(a AND b)` and `2*(a OR b) - (a XOR b)` both implement addition modulo 2⁶⁴. Adding one to a bitwise complement implements negation. The repeated constant wrappers apply an addition and its inverse, two multiplications whose constants multiply to 1 modulo 2⁶⁴, and a rotate followed by its inverse. For example, the multiplications at `0x1031` and `0x105B` straddle a left rotation by two and its inverse. Once the wrappers are removed, the sign masks at `0x11AD` and `0x13DD` implement the floor at zero; the subtraction fits signed 64 bits because both inputs are zero-extended 32-bit values. In the product routines, the code forms `(x + c)*y - c*y`, which is `x*y`; at `0x1832` the mask keeps only its low 32 bits. Likewise, the XORs on either side of the width masks cancel on the retained bits: `0x1A8B` and `0x1CDB` retain 32 bits, while `0x1F0E` and `0x213E` retain 16. In the conditional routines, the top bit of `z OR -z` tests whether `z` is nonzero; the following mask arithmetic turns equality tests into 0-or-1 increments. The local update at `0x29AD` precedes the last combined predicate at `0x2A1E`.

Cited instruction RVAs: 0x1031, 0x105B, 0x11AD, 0x13DD, 0x1587, 0x15BA, 0x179A, 0x1832, 0x19F3, 0x1A8B, 0x1C43, 0x1CDB, 0x1E80, 0x1F0E, 0x20B0, 0x213E, 0x2546, 0x29AD, 0x2A1E, 0x2A2E

Limitations:
- Static analysis of the supplied decoded instructions only; no execution was performed.
- The report covers the ten listed bodies and does not independently enumerate the PE export directory.

Objective checks:
- Task 3: answered — Recovered short expressions or sequential pseudocode for all ten listed bodies; distinguished exact equivalence groups, operand order, truncation widths, and the local update that separates the two conditional routines. [0x11AD, 0x13DD, 0x1587, 0x15BA, 0x179A, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x29AD, 0x2A1E]

## Assigned task 4

All ten functions consume two 32-bit input bit patterns from ECX and EDX, zero-extend them, and perform the main computation in 64-bit registers. Each function writes its final result to RAX with a 64-bit instruction and returns without narrowing it. The return path is therefore 64-bit in every function, even where an intermediate is explicitly narrowed.

Cited instruction RVAs: 0x1000, 0x1002, 0x1031, 0x11A5, 0x11AD, 0x122B, 0x13DD, 0x1638, 0x1832, 0x18BD, 0x1A8B, 0x1B16, 0x1CDB, 0x1D66, 0x1F0E, 0x1F95, 0x213E, 0x21C5, 0x2345, 0x27D3

Limitations:
- Static instruction evidence establishes operand widths and explicit masks, not source-language signedness or whether every returned bit varies across the input domain.

Objective checks:
- Task 4: answered — The instruction operands establish 32-bit input extraction and 64-bit arithmetic and return paths. The masks and sign handling distinguish effective intermediate ranges from register width. [0x1000, 0x1002, 0x1031, 0x11A5, 0x11AD, 0x122B, 0x13DD, 0x1638, 0x1832, 0x18BD, 0x1A8B, 0x1B16, 0x1CDB, 0x1D66, 0x1F0E, 0x1F95, 0x213E, 0x21C5, 0x2345, 0x27D3]

## Assigned task 5

The ten listed exports reduce to six distinct behaviors. Four pairs are equivalent for every input. The two remaining exports both apply conditional increments, but they differ in how they handle a second input of 2.

Equivalent C-style pseudocode follows. In every function, `x` and `y` are the low 32 bits of incoming `ECX` and `EDX`, respectively, zero-extended to `uint64_t` before any arithmetic. Each expression returns a `uint64_t`. Confidence is high for all ten reconstructions.

| Export RVA(s) | Equivalent pseudocode | Behavior |
|---|---|---|
| `0x1000`, `0x1230` | `return y >= x ? y - x : 0;` | Second minus first, clamped at zero. |
| `0x1460` | `return x * y;` | Full unsigned 32-by-32-bit product. |
| `0x1640` | `return (uint32_t)(x * y);` | Low 32 bits of the product, zero-extended. |
| `0x18D0`, `0x1B20` | `return (uint32_t)(x - y);` | First minus second modulo 2^32, zero-extended. |
| `0x1D70`, `0x1FA0` | `return (uint16_t)(x + y);` | Sum modulo 2^16, zero-extended. |
| `0x21D0` | `if (x == 0 && y == 1) ++x; if (x == 1 && y == 2) ++x; if (x == 2 && y == 3) ++x; return x;` | Three sequential tests against the original `y`. |
| `0x2660` | `if (x == 0 && y == 1) ++x; if (x == 1 && y == 2) ++x; if (y == 2) ++y; if (x == 2 && y == 3) ++x; return x;` | Same first two tests, then a local update of `y` before the last test. |

The table has seven rows because the full and truncated products are separate behaviors, as are the two conditional routines. In total there are seven distinct behaviors and three equivalent pairs.

The static reduction uses 64-bit wraparound: `(a ^ b) + ((a & b) << 1)` and `((a | b) << 1) - (a ^ b)` both implement addition. The repeated arithmetic wrappers cancel: each rotate is followed by its inverse, the paired multipliers multiply to 1 modulo 2^64, and the surrounding additive constants sum to zero modulo 2^64. The sign-mask sites distinguish the clamped subtraction from wrapping subtraction. The explicit low-bit masks distinguish the full product, the truncated product, and the truncated sum. In the last two exports, the top bit of `v | -v` detects nonzero; the subsequent mask operations turn equality tests into conditional increments. Crucially, `0x2660` increments the local `y` before the final comparison, so it differs from `0x21D0` exactly when the original `y` is 2 and the original `x` is 1 or 2. The supplied names do not establish any application-specific meaning.

Cited instruction RVAs: 0x1031, 0x104E, 0x105B, 0x11A5, 0x11AD, 0x13D5, 0x1587, 0x1595, 0x15BA, 0x1767, 0x1832, 0x1A8B, 0x1CDB, 0x1E80, 0x1F0E, 0x20B0, 0x213E, 0x2546, 0x299D, 0x2A1E

Limitations:
- Static analysis of the supplied file-backed instruction sites only; no execution or runtime validation was performed.

Objective checks:
- Task 5: answered — Reconstructed C-style pseudocode for all ten listed exports, preserving operand order, truncation widths, and the difference in the final conditional increment. [0x11A5, 0x13D5, 0x1587, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x299D, 0x2A1E]

## Assigned task 6

All ten listed routines follow a single straight-line instruction path to `ret`. The input-dependent behavior is implemented through arithmetic and masks, not conditional jumps. No routine in the supplied bodies writes persistent state. Confidence is high for the local behavior below; the callers’ interpretation of the values is unknown.

- **0x1000 and 0x1230 — branchless clamp.** Let `x = uint32(ECX)` and `y = uint32(EDX)`. The value reaching the mask is `d = y - x` in 64-bit arithmetic. The `sar 63; xor -1; and` sequence preserves a nonnegative `d` and clears a negative `d`. Thus the conditional operation is `d = max(y - x, 0)`. Equality produces zero without taking a separate path.
- **0x1460, 0x1640, 0x18d0, 0x1b20, 0x1d70, and 0x1fa0 — no conditional state update.** At 0x1460 the register values are combined arithmetically. At 0x1640, 0x18d0, and 0x1b20 the XOR–mask–XOR sequence unconditionally retains the low 32 bits; at 0x1d70 and 0x1fa0 it retains the low 16 bits. The second XOR cancels the first within the retained width. These are truncations, not predicates.
- **0x21d0 — guarded increments with a fixed second input.** With local values `s = uint32(ECX)` and `t = uint32(EDX)`, the ordered pseudocode is: `s += (s == 0 && t == 1); s += (s == 1 && t == 2); s += (s == 2 && t == 3); return s`. Each guard sees the current `s`. Since `t` is unchanged, at most one guard can fire. The effective transitions are `(0,1) -> (1,1)`, `(1,2) -> (2,2)`, and `(2,3) -> (3,3)`; all other pairs leave `s` unchanged.
- **0x2660 — guarded increments with an updated second value.** The ordered pseudocode is: `s += (s == 0 && t == 1); s += (s == 1 && t == 2); t += (t == 2); s += (s == 2 && t == 3); return s`. The last guard reads the **updated** `t`. Consequently an initial `(1,2)` advances `s` twice, from 1 to 2 and then to 3; initial `(2,2)` and `(2,3)` also advance `s` to 3. The change to `t` is register-local, not a separate return value or a write back to the caller.

In the two transition routines, the intervening arithmetic wrappers reduce to identity transformations modulo 2^64: paired rotations undo one another, paired multipliers multiply to 1 modulo 2^64, and the surrounding additive constants cancel. The equality guards reduce to `z = value XOR constant`, followed by a zero test formed from `(z OR -z) >> 63`. The code combines the resulting predicates and adds a 0-or-1 increment.

Cited instruction RVAs: 0x11AD, 0x13DD, 0x1587, 0x1595, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2345, 0x2447, 0x2546, 0x2655, 0x27D3, 0x28D5, 0x299D, 0x29AD, 0x29E7, 0x2A2E, 0x2B2D

Limitations:
- Static analysis of the supplied instruction bodies only; no execution or caller behavior was verified.

Objective checks:
- Task 6: answered — Identified the branchless clamps, distinguished unconditional truncation from conditional updates, and recovered the order of the guarded increments, including the final guard’s dependence on the updated second value at 0x2660. [0x11AD, 0x13DD, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2345, 0x2447, 0x2546, 0x27D3, 0x28D5, 0x29AD, 0x29E7, 0x2A2E]

## Assigned task 7

Three pairs are mathematically equivalent across all inputs. Let x = uint32(ECX) and y = uint32(EDX) at entry, and compare the full 64-bit RAX return values.

| Equivalent function RVAs | Simplified pseudocode |
|---|---|
| 0x1000 and 0x1230 | `return max(y - x, 0)` |
| 0x18D0 and 0x1B20 | `return (x - y) & 0xffffffff` |
| 0x1D70 and 0x1FA0 | `return (x + y) & 0xffff` |

The other four functions are singletons. RVA 0x1460 returns `x * y`; RVA 0x1640 returns `(x * y) & 0xffffffff`. RVA 0x21D0 starts with `t = x`, then in order increments `t` for `(t,y) == (0,1)`, `(1,2)`, and `(2,3)`, and returns `t`. RVA 0x2660 performs the same first two updates, then computes `z = y + (y == 2)` and uses `(t,z) == (2,3)` for the third update. Thus `(x,y) = (2,2)` triggers the third increment only at 0x2660. Confidence is high based on static instruction semantics.

The differing instruction sequences reduce to the same arithmetic where claimed: both `(a XOR b) + 2*(a AND b)` and `2*(a OR b) - (a XOR b)` implement addition modulo 2^64. Opposite rotations cancel, paired multipliers multiply to one modulo 2^64, and paired additive constants cancel. After those reductions, the sign-based clamp and the 32-bit and 16-bit masks distinguish the three equivalence groups.

Cited instruction RVAs: 0x11A5, 0x11AD, 0x13D5, 0x13DD, 0x1587, 0x1595, 0x1767, 0x1775, 0x1832, 0x19F3, 0x1A8B, 0x1C43, 0x1CDB, 0x1E80, 0x1F0E, 0x20B0, 0x213E, 0x250F, 0x2969, 0x29AD

Limitations:
- Static analysis only. Equivalence concerns the 64-bit return value, not scratch-register contents, flags, or timing.

Objective checks:
- Task 7: answered — Reduced the register arithmetic for all ten supplied functions. The matching clamp and mask operations support three equivalence pairs; product truncation and the extra update to the second operand distinguish the remaining functions. [0x11A5, 0x11AD, 0x13D5, 0x13DD, 0x1587, 0x1767, 0x1832, 0x19F3, 0x1A8B, 0x1C43, 0x1CDB, 0x1E80, 0x1F0E, 0x20B0, 0x213E, 0x250F, 0x2969, 0x29AD]

## Assigned task 8

High confidence: the export at RVA 0x1FA0, labeled MixCodeValues, returns the zero-extended low 16 bits of the sum of its two inputs. It is functionally equivalent to the export at RVA 0x1D70, labeled MixUnitInputs. The two bodies use different constants, but neither produces a 64-bit mixed result: both return a 16-bit value in RAX. Simplified pseudocode: `return u64((u64(u32(ECX)) + u64(u32(EDX))) & 0xffff);`

Cited instruction RVAs: 0x1FA0, 0x1FA6, 0x1FD5, 0x1FFF, 0x2053, 0x207D, 0x20B0, 0x20E0, 0x210A, 0x212E, 0x213B, 0x213E, 0x2144, 0x2177, 0x21A1, 0x21C5, 0x21C8, 0x1D70, 0x1F0E, 0x1F98

Limitations:
- Static analysis only; neither function was executed.
- The equivalence is for the returned RAX value, not for incidental register or flag state.

Objective checks:
- Task 8: answered — The supplied instructions support the reduction of the assigned export to 16-bit wrapping addition, including cancellation after the mask, and support equivalence with the neighboring 16-bit sum export. [0x1FA0, 0x20B0, 0x212E, 0x213E, 0x2144, 0x2177, 0x21A1, 0x21C5, 0x21C8, 0x1D70, 0x1F0E, 0x1F98]

## Assigned task 9

High confidence in the recovered machine-level behavior of all ten functions. The supplied instruction sequences show straight-line computations on the low 32 bits of incoming RCX and RDX, with a 64-bit result returned in RAX. The ratings apply to what the instructions compute, not to the export names or the intended use of the results.

| Function RVA | Confidence | Instruction-supported behavior |
|---|---|---|
| 0x1000 | High | Two-input arithmetic transform with a branchless step that replaces a negative 64-bit intermediate with zero before further arithmetic. |
| 0x1230 | High | Two-input arithmetic transform with the same kind of signed-intermediate clamp. That shared step does not establish equivalence with 0x1000. |
| 0x1460 | High | Two-input transform with a multiply-and-subtract stage; subsequent arithmetic produces the returned value. |
| 0x1640 | High | Two-input transform that retains only the low 32 bits of an intermediate before further 64-bit arithmetic. |
| 0x18D0 | High | Two-input transform with a low-32-bit truncation of an intermediate, not of the returned value. |
| 0x1B20 | High | Two-input transform with a low-32-bit truncation before the final arithmetic stage. The inputs are initially zero-extended; the name does not establish a signed-input interpretation. |
| 0x1D70 | High | Two-input transform that retains only the low 16 bits of an intermediate before further 64-bit arithmetic. |
| 0x1FA0 | High | Two-input transform with the same kind of low-16-bit truncation. That shared step does not establish equivalence with 0x1D70. |
| 0x21D0 | High | Two-input transform that uses branchless equality tests on intermediates to generate conditional one-bit increments. |
| 0x2660 | High | Two-input transform that uses branchless equality tests to generate one-bit increments, including one derived from a single intermediate rather than a conjunction. |

Cited instruction RVAs: 0x11AD, 0x122E, 0x13DD, 0x145E, 0x15BA, 0x163B, 0x1832, 0x18C0, 0x1A8B, 0x1B19, 0x1CDB, 0x1D69, 0x1F0E, 0x1F98, 0x213E, 0x21C8, 0x2546, 0x2655, 0x299D, 0x2B2D

Limitations:
- Static analysis of the supplied file-matched instruction excerpts only; no execution or caller behavior was verified.
- The ratings do not establish exact equivalence between functions or validate the semantics suggested by their names.

Objective checks:
- Task 9: answered — Assigned an individual confidence rating to every listed function and grounded each rating in a distinguishing instruction and the corresponding return site. [0x11AD, 0x122E, 0x13DD, 0x145E, 0x15BA, 0x163B, 0x1832, 0x18C0, 0x1A8B, 0x1B19, 0x1CDB, 0x1D69, 0x1F0E, 0x1F98, 0x213E, 0x21C8, 0x2546, 0x2655, 0x299D, 0x2B2D]

## Assigned task 10

The supplied export bodies use arithmetic and data-flow obfuscation rather than control-flow obfuscation. The decoded bodies are straight-line register computations ending in `ret`; no dispatcher, indirect branch, or unpacking stub is visible in those bodies. Confidence is high in the instruction-level patterns below. The instruction listing does not identify the tool that generated them or establish the exports’ application-level purpose.

Cited instruction RVAs: 0x1011, 0x1014, 0x1021, 0x1024, 0x1241, 0x124E, 0x1251, 0x1254, 0x1268, 0x1270, 0x1276, 0x127E, 0x11A5, 0x11A9, 0x11AD, 0x1832, 0x1F0E, 0x22F6, 0x2345, 0x27D3

Limitations:
- Static analysis of the supplied decoded export bodies only; no execution or whole-image absence claim.

Objective checks:
- Task 10: answered — The decoded instructions establish equivalent arithmetic substitutions, a cancelling rotation pair, sign and width masks, and branchless predicate-based corrections across multiple export bodies. [0x1011, 0x1024, 0x1241, 0x1254, 0x1270, 0x127E, 0x11A5, 0x11AD, 0x1832, 0x1F0E, 0x22F6, 0x2345, 0x27D3]

## Assigned task 11

The meaningful operations are subtraction with a zero clamp, multiplication, truncated subtraction or addition, and two distinct conditional-increment sequences. The repeated 64-bit arithmetic around them is mostly obfuscation. Let x = zero_extend_32(ECX) and y = zero_extend_32(EDX) at entry. All reductions below describe the value returned in RAX.

Equivalent functions, grouped by reduced behavior:
- 0x1000 and 0x1230: return max(y - x, 0). The sign-derived mask clears a negative 64-bit difference; it does not interpret the original 32-bit inputs as signed.
- 0x1460: return x * y. The two live products implement (x + K) * y - K * y, not two independent mixing stages.
- 0x1640: return (x * y) & 0xffffffff. The multiplication is meaningful, and so is the truncation.
- 0x18d0 and 0x1b20: return (x - y) & 0xffffffff.
- 0x1d70 and 0x1fa0: return (x + y) & 0xffff.
- 0x21d0: set a = x; if a == 0 and y == 1, increment a; if a == 1 and y == 2, increment a; if a == 2 and y == 3, increment a; return a.
- 0x2660: set a = x; apply the same first two tests in order; then increment a if a == 2 and y is either 2 or 3; return a. Unlike 0x21d0, this body increments its working copy of y when y == 2 before the last test. The pseudocode uses conditionals for clarity; the instructions implement the tests with masks, not branches.

What cancels: (u XOR v) + 2*(u AND v) and 2*(u OR v) - (u XOR v) both implement addition modulo 2^64. They are redundant encodings of addition, not permission to discard the addition itself. In the repeated wrappers, the shift/OR sequences form a rotation followed by its inverse, the multiplier pair has product 1 modulo 2^64, and the surrounding additive offsets cancel. The first wrapper at 0x1000 illustrates this at 0x1031–0x105b. At the truncation sites, the XOR before the mask and the matching low-bit XOR after it cancel, but the mask remains. Conversely, the sign masks and the equality-derived increments survive reduction and must be preserved.

Confidence: high for these return-value reductions and equivalence groups within the ten supplied bodies. The instruction evidence supports fixed-width arithmetic, not the catalog's suggestion of a generic mixer or any specific application meaning.

Cited instruction RVAs: 0x1031, 0x1040, 0x104E, 0x105B, 0x11AD, 0x13DD, 0x1587, 0x1595, 0x15BA, 0x179A, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2355, 0x2556, 0x28E5, 0x29AD, 0x2A2E

Limitations:
- This is a static analysis of the supplied instruction bytes. Equivalence refers to the returned value, not timing, flags, or scratch-register contents.
- The supplied bodies do not establish how callers interpret the results.

Objective checks:
- Task 11: answered — Separated canceling wrappers and alternate arithmetic encodings from the return-value operations, and compared the ten supplied bodies by reduced behavior. [0x1040, 0x104E, 0x11AD, 0x13DD, 0x1587, 0x1595, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2556, 0x29AD, 0x2A2E]

## Assigned task 12

No material expression is unresolved at the instruction level. The apparent opaque operations reduce to fixed-width arithmetic, truncation, or input-dependent predicates. What remains unresolved is the application meaning of the returned values, not how the relevant instructions compute them.

Cited instruction RVAs: 0x1024, 0x104E, 0x105B, 0x11AD, 0x13DD, 0x1587, 0x1595, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2345, 0x2447, 0x2546, 0x27D3, 0x28D5, 0x29AD, 0x2A1E

Limitations:
- Static analysis only. No runtime inputs or outputs were observed.
- The local reductions do not establish a caller contract or whole-function equivalence.

Objective checks:
- Task 12: answered — The supplied instructions explain the apparent residual arithmetic and predicates. The report distinguishes exact instruction semantics from input-dependent outcomes and application meaning that the DLL bodies do not establish. [0x1024, 0x104E, 0x105B, 0x11AD, 0x13DD, 0x1587, 0x1595, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2345, 0x2447, 0x2546, 0x27D3, 0x28D5, 0x29AD, 0x2A1E]

## Assigned task 13

The ten listed routines are deterministic integer transforms. Their instructions establish how they compute a result, not why a caller uses it. No business requirement is inferred from the export names.

The routines take the low 32 bits of incoming RCX and RDX, zero-extend those values, and return a result in RAX. The supplied bodies are straight-line register code. Several sequences that look like bit mixing are ordinary arithmetic in disguise: `(a ^ b) + 2*(a & b)` and `2*(a | b) - (a ^ b)` both equal `a + b` modulo 2^64. Adjacent left and right rotations by the same count cancel.

Structural groups, not claims of identical input/output behavior:
- 0x1000 and 0x1230 combine transformed inputs by subtraction and then zero the intermediate if its sign bit is set, before further arithmetic.
- 0x1460 and 0x1640 compute a product using the identity `P*(Q+K) - P*K = P*Q` modulo 2^64. The latter also narrows a later intermediate to 32 bits.
- 0x18D0 and 0x1B20 combine transformed inputs by subtraction and later narrow an intermediate to 32 bits. 0x1D70 and 0x1FA0 combine theirs by addition and later narrow an intermediate to 16 bits. These masks do not set the return width; arithmetic follows them.
- 0x21D0 and 0x2660 use branchless equality tests to conditionally increment intermediate values before further arithmetic.

Confidence is high in these instruction-level distinctions. The listing does not establish an application-level role, and similar instruction patterns do not establish full functional equivalence.

Cited instruction RVAs: 0x1000, 0x1002, 0x1031, 0x1040, 0x104E, 0x11AD, 0x122E, 0x13DD, 0x1587, 0x1595, 0x1767, 0x1775, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2345, 0x27D3, 0x2B2D

Limitations:
- Static analysis only; no execution or caller behavior was observed.
- The structural groups do not establish exact equivalence between routines or how callers interpret their return values.

Objective checks:
- Task 13: answered — The descriptions are grounded in executable register operations, masks, and returns. No business purpose is assigned from a name. [0x1000, 0x1002, 0x11AD, 0x122E, 0x1587, 0x1595, 0x1832, 0x1F0E, 0x2345, 0x27D3, 0x2B2D]

## Assigned task 14

Static analysis supports seven behavioral groups among the ten listed routines. Three pairs are equivalent for all 32-bit input pairs. The two routines with conditional increments are not equivalent: the one at 0x2660 also increments its working copy of the second input before the final test.

Simplified pseudocode (x = zero-extended ECX, y = zero-extended EDX; results are returned in RAX):
- 0x1000 and 0x1230: `return max(0, y - x)` using a signed 64-bit difference. Both compute the same subtraction and use a sign-derived mask to zero negative results. Confidence: high.
- 0x1460: `return x * y`. The shifted product `(x + K) * y` is corrected by subtracting `K * y`. There is no final truncation, and the product of two unsigned 32-bit inputs fits in 64 bits. Confidence: high.
- 0x1640: `return (x * y) & 0xffffffff`. It uses the same shifted-product correction, then keeps only the low 32 bits. It is not equivalent to 0x1460 over the full input domain. Confidence: high.
- 0x18d0 and 0x1b20: `return (x - y) & 0xffffffff`. Both subtract the second input from the first and zero-extend the low 32 bits. Confidence: high.
- 0x1d70 and 0x1fa0: `return (x + y) & 0xffff`. Both add the inputs and zero-extend the low 16 bits. Confidence: high.
- 0x21d0: `s = x; s += (s == 0 && y == 1); s += (s == 1 && y == 2); s += (s == 2 && y == 3); return s`. Each test uses the current value of `s`. Confidence: high.
- 0x2660: `s = x; s += (s == 0 && y == 1); s += (s == 1 && y == 2); t = y + (y == 2); s += (s == 2 && t == 3); return s`. The final test uses `t`, not the original `y`. Confidence: high.

Basis for the equivalence findings: in 64-bit arithmetic, both `(a ^ b) + 2*(a & b)` and `2*(a | b) - (a ^ b)` equal `a + b`; `~a + 1` gives `-a`. The surrounding constant wrappers reduce to the identity: the left and right rotations cancel, the paired immediate multipliers multiply to 1 modulo 2^64, and the additive offsets sum to zero modulo 2^64. At the width masks, the XOR after the mask cancels the surviving low bits of the XOR before it. The conditional routines reduce their XOR/negation/shift sequences to equality tests via `((v | -v) >> 63)`, which is zero exactly when `v` is zero.

The resulting expressions also distinguish the groups. Inputs (1, 0) and (0, 2) separate the addition, subtraction, clamp, and product families from each other and from the conditional routines. Inputs (65536, 65536) distinguish the full product from the truncated product. At (2, 2), the final predicate is false at 0x21d0 but true at 0x2660. These are static consequences of the instructions, not execution results.

Cited instruction RVAs: 0x1040, 0x104E, 0x11AD, 0x13DD, 0x1587, 0x1595, 0x1767, 0x1775, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2345, 0x2447, 0x2546, 0x28D5, 0x2969, 0x29AD, 0x2A1E

Limitations:
- Static comparison of the ten supplied bodies only; no execution or independent enumeration of the PE export table.

Objective checks:
- Task 14: answered — Compared all ten listed instruction bodies by reducing their fixed-width arithmetic. Identical reduced expressions establish the three equivalent pairs; the other groups have distinguishing inputs. [0x11AD, 0x13DD, 0x1587, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x2969, 0x29AD, 0x2A1E]

## Autonomous follow-up findings

### Does the PE export address table map every non-forwarded export to one of the ten analyzed code bodies?

Yes. The raw table at RVA `0x4028` has ten distinct, nonzero target RVAs. All ten lie outside the export-directory forwarder range and match the ten supplied code entry RVAs exactly. The name-ordinal table covers all ten slots.

Cited instruction RVAs: 0x1000, 0x1230, 0x1460, 0x1640, 0x18D0, 0x1B20, 0x1D70, 0x1FA0, 0x21D0, 0x2660, 0x11AD, 0x13DD, 0x15BA, 0x1832, 0x1A8B, 0x1CDB, 0x1F0E, 0x213E, 0x2546, 0x29AD

## Evidence acquisition
- Raw file offset 0x2200: Additional evidence — Read the declared 291-byte export directory starting at file offset 0x2200 to verify the export address, name, and ordinal tables against the ten analyzed code bodies.

## Run metrics
Functions: 10
Instruction sites: 1545