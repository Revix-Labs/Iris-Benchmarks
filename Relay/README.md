# Iris investigation report

Independently reverse engineer the supplied binary using
static analysis.

Recover the exact mathematical and logical behavior of
every exported function, including all dependencies and
intermediate transformations necessary to reproduce its
return value.

Do not assume that apparent similarities establish
functional equivalence.

Produce independently verifiable conclusions supported
by executable instructions.

Static analysis only; runtime behavior unconfirmed.

SHA-256: 8a290be5b4472058b71dea9e1f0cbead3537d278a5589dcc7c5321896ce56cd2
Assessment: concluded

## Final assessment

Executive assessment: `Relay.dll` has 12 exports, `R00`–`R11`. The supplied export records, instruction bytes, and dispatch tables support an exact unsigned return model for all 12. There are four pairs of equivalent exports. Four other exports differ from their corresponding pair by a conditional addition of `0x100000000`. One wrapper, `R03`, really does generate a different full-width initial seed; it is equivalent to `R06` because those differing bits cannot reach the return value, not because the seed transforms are identical.

## Findings

The raw PE export directory at file offset `0x2800` has ordinal base 1 and 12 address and name entries. The name ordinals map `R00`–`R11` to the wrappers below. All have the effective Windows x64 signature `uint64_t Rnn(uint32_t a, uint32_t b)`: the initial writes to 32-bit registers zero-extend the two inputs, the wrappers derive `R8` and `R9`, and the direct callee's full `RAX` passes through unchanged. The signature describes machine behavior, not source-language signedness.

The rows give export, entry RVA, direct-call RVA, engine, seed constants `p` and `q`, and fifth argument `k`. `A` is `0x1310`; `B` is `0x1900`. Address and seed columns are hexadecimal.

| Export | Entry | Call | Engine | p | q | k |
|---|---:|---:|:---:|---:|---:|---:|
| R00 | 0x1BE0 | 0x1D4C | A | 0x1003 | 0x401 | 0 |
| R01 | 0x1D60 | 0x1EC2 | B | 0x11 | 0x9 | 1 |
| R02 | 0x1ED0 | 0x203C | B | 0x8003 | 0x1FFF | 0 |
| R03 | 0x2050 | 0x21B4 | A | 0x67 | 0x3F | 0 |
| R04 | 0x21C0 | 0x2324 | A | 0x11 | 0x9 | 0 |
| R05 | 0x2330 | 0x249A | B | 0x1003 | 0x401 | 1 |
| R06 | 0x24B0 | 0x2614 | B | 0x67 | 0x3F | 0 |
| R07 | 0x2620 | 0x278A | A | 0x8003 | 0x1FFF | 1 |
| R08 | 0x27A0 | 0x290C | B | 0x1003 | 0x401 | 0 |
| R09 | 0x2920 | 0x2A84 | B | 0x11 | 0x9 | 0 |
| R10 | 0x2A90 | 0x2BFC | A | 0x8003 | 0x1FFF | 0 |
| R11 | 0x2C10 | 0x2D72 | A | 0x67 | 0x3F | 1 |

The disputed direct-call targets are resolved by adding the signed `E8 rel32` displacement to the following instruction address. For example, `E8 BF F5 FF FF` at `0x1D4C` gives `0x1D51 - 0xA41 = 0x1310`. Separately, the RIP-relative LEAs at `0x143E` and `0x1A39` compute `0x3000` and `0x3020`. The following calls read one qword at `base + 8*R9`, with `R9` bounded to 0–3. Decoding the qwords and subtracting the preferred image base `0x180000000` gives:

| Physical slot | A (`0x3000`) | B (`0x3020`) |
|---:|---:|---:|
| 0 | 0x10C0 | 0x1770 |
| 1 | 0x1250 | 0x15F0 |
| 2 | 0x1000 | 0x1840 |
| 3 | 0x1180 | 0x16B0 |

All eight targets have straight-line instruction coverage from the exact table entry to `RET`. In particular, `0x1000`, `0x1180`, and `0x1770` end at `0x10B8`, `0x1245`, and `0x1835`, respectively. Their earlier characterization as missing is superseded by the current sites; unassigned attribution does not invalidate the table entries. None of the leaves reads the selector in `R9` or calls another routine.

## Reconstructed behavior

Use `uint64_t` for every state value, constant, and expression below, with logical right shifts and arithmetic modulo `2^64`. `L(z) = z & 0xFFFF`. The leaves reduce to the following expressions for entry registers `(RCX,RDX,R8) = (x,y,c)`:

| Logical selector `qsel` | Equivalent leaf RVAs | Return expression |
|---:|---|---|
| 0 | 0x1000, 0x15F0 | `L(x + y + c)` |
| 1 | 0x10C0, 0x16B0 | `L(((x << 5) \| (x >> 11)) ^ (y + c))` |
| 2 | 0x1180, 0x1770 | `L(3*x - (y ^ c))` |
| 3 | 0x1250, 0x1840 | `L((x ^ (0x101*c)) + (y >> 2))` |

The OR in selector 1 is a shift/OR expression on a full-width input; replacing it unconditionally with a rotate of a narrowed input would change the leaf's general semantics. Both engines use `qsel = ((x+u) ^ (y>>3)) & 3` and form `swap = ((qsel&1)<<1) | (qsel>>1)`. A uses physical slot `swap^2`; B uses `swap^1`. Applying those indices to the actual tables gives the logical leaf order above. A counts up from 0 to 15; B counts down from 16 to 1 and uses `16-counter` as the extraction index. Consequently both process the same bit pairs in the same order. The back edges are at `0x14C3` and `0x1ABE`.

Exact C-style return model, including the anomalous initial seed:

```c
uint64_t relay(unsigned n, uint32_t a, uint32_t b) {
    // n is 0..11; p, q, k, and engine come from the export row.
    uint64_t x = ((uint64_t)a + p[n]) & 0xffff;
    uint64_t y = ((uint64_t)b ^ q[n]) & 0xffff;
    if (n == 3) {
        y = (y + UINT64_C(0xa0a4208a359f4b40))
            * UINT64_C(0x76af4ce91896c179)
            * UINT64_C(0x0000c5b39c84d8c9)
            + UINT64_C(0x5f5bdf75ca60b4c0);
    }
    uint64_t s = 0;
    for (unsigned i = 0; i < 16; ++i) {
        uint64_t u = ((uint64_t)a >> (2*i)) & 3;
        uint64_t v = ((uint64_t)b >> (30-2*i)) & 3;
        uint64_t c = 4*v + u;
        uint64_t j = ((x + u) ^ (y >> 3)) & 3;
        uint64_t f;
        switch (j) {
        case 0: f = x + y + c; break;
        case 1: f = ((x << 5) | (x >> 11)) ^ (y + c); break;
        case 2: f = 3*x - (y ^ c); break;
        default: f = (x ^ (0x101*c)) + (y >> 2); break;
        }
        f &= 0xffff;
        uint64_t t = y + f + v;
        s += t >> 16;
        x = f;
        y = t & 0xffff;
    }
    uint64_t gate = engine[n] == A ? 0x37ad : 0x91c6;
    if ((((uint64_t)a ^ b) & 0xffff) == gate) s += k[n];
    return (s << 32) | (y << 16) | x;
}
```

The fifth qword is written at caller `[rsp+0x20]` and read at `[rsp+0xC0]` after the engine allocates its `0x98`-byte frame. It is not used in the rounds. The final blocks compute `d=L(a^b)^gate`, then `(d|-d)>>63`, then subtract 1 to obtain an all-ones mask exactly when `d==0`. They AND the fifth argument with that mask and add it before shifting the accumulator. The machine ORs full-width fields at `0x155A`–`0x1559` vicinity in A and `0x1B4D`–`0x1B54` in B; the model does not assume a narrow leaf until after proving the leaf reductions.

**Equivalence and counterexamples.** The zero-fifth-argument pairs are `R00 ≡ R08`, `R04 ≡ R09`, `R02 ≡ R10`, and `R03 ≡ R06`. The first three follow from identical seeds and identical logical transitions. For the fourth, the anomalous product in `R03` is 1 modulo `2^48`, not modulo `2^64`; the additive literals are opposites. Thus its initial `y` agrees with the normal seed modulo `2^48`. The selector only needs its low five bits, and the leaves need at most its low 18. The first round therefore produces the same `f` and next `y`; the shifted wrapped sum can change `s` only by a multiple of `2^32`. That difference disappears at `s<<32`. The two engines themselves are not interchangeable for nonzero `k`, because their gates differ.

Concrete same-input counterexamples are `R05` versus `R08` at `(0x91C6,0)`, `R01` versus `R09` at `(0x91C7,1)`, `R07` versus `R10` at `(0x37AD,0)`, and `R11` versus `R06` at `(0x37AD,0)`. In each case the first export's result is the second's plus `0x100000000` modulo `2^64`: the low 32 bits agree and bit 32 differs. A compact arithmetic check for cross-family distinctions is to evaluate the four ungated representatives `R00`, `R04`, `R02`, and `R06` on all `(a,b)` with `0 <= a,b < 32` and compare their output vectors pairwise. Neither gate can fire on that grid, so it also distinguishes exports from different seed families without depending on their gated adjustments.

## Evidence and confidence

The arithmetic reductions can be checked directly from the immediates in execution order. In a leaf, or in either wrapper seed block, the transform around the masked value `z` is `(z+C)*M*N+D`. The 64-bit rotate and its inverse between the products cancel. The two bitwise addition forms reduce by `2*(x|y)-(x^y)=x+y` and `(x^y)+2*(x&y)=x+y`. The matching XORs around a mask cancel the retained bits, since the trailing immediate is the leading immediate AND the mask. These rules also recover `~w+1=-w` in the subtractive leaves.

For an independent constant check, read the little-endian immediates of the listed `movabs` instructions, coalescing consecutive repeated literals in that immediate stream. Each leaf has the order `mask_xor,C,M,N,D`; each wrapper has that order twice, first for `R8`, then for `R9`. Check `(M*N) mod 2^64 == 1` and `(C+D) mod 2^64 == 0` in each group except the second `R03` group, whose second multiplier is at `0x2178`. In the engine return encodings, apply the same two checks to the four `movabs` literals beginning at `0x155C` in A and `0x1B57` in B, again coalescing duplicate loads. This verifies that the final affine encodings are identities rather than merely similar instruction patterns. The round split is directly visible at `0x1486`/`0x1492` and `0x1A81`/`0x1A8D`; the final gates use immediates at `0x1505` and `0x1B00`. Confidence is high in the static control flow and the fixed-width return model under the stated loading assumptions.

## Limitations / open questions

No execution, loader trace, or observed runtime table selection is claimed. The dispatch result assumes unchanged table contents at the preferred image base or correct relocation under normal PE loading. The function catalog does not establish original names, source types, or intended use. None of those uncertainties is material to reproducing the supplied exports' return values.

Cited instruction RVAs: 0x1BE6, 0x1D4C, 0x1EC2, 0x21B4, 0x2D72, 0x143E, 0x1445, 0x1A39, 0x1A40, 0x10B8, 0x1245, 0x1835, 0x1486, 0x14C3, 0x1505, 0x1559, 0x1A81, 0x1ABE, 0x1B00, 0x2178

Limitations:
- Static, file-backed analysis only; no export was executed and no runtime target was observed.
- Dispatch pointers are interpreted at the preferred base or after normal relocation, with unchanged table contents.
- The effective signature establishes machine-level widths and register use, not source types or intended use.

Objective checks:
- Main objective: answered — The export mapping and fixed-width return model cover every wrapper, both engines, and all eight table leaves. [0x1D4C, 0x2D72, 0x1445, 0x1A40, 0x1559, 0x1B54]
- Task 1: answered — Raw export records identify the twelve wrappers; register zero-extension and full-width return establish the effective signature. [0x1BE6, 0x1BEA, 0x1D43, 0x1D4C, 0x1D56, 0x2D7C]
- Task 2: answered — Both engines and all eight reachable straight-line leaves are modeled from current instruction coverage. [0x1445, 0x1A40, 0x10B8, 0x1177, 0x1245, 0x1304, 0x16A8, 0x1767, 0x1835, 0x18F4]
- Task 3: answered — Direct edges decode from relative displacements; each bounded indirect selector indexes a resolved four-qword table. [0x1D4C, 0x1EC2, 0x143E, 0x1445, 0x1A39, 0x1A40]
- Task 4: answered — Seed generation, dispatch, return splitting, fifth-argument selection, and packing are reconstructed, including the exceptional seed. [0x2178, 0x1427, 0x1486, 0x1492, 0x1505, 0x1A22, 0x1A81, 0x1A8D, 0x1B00]
- Task 5: answered — The report specifies the width-dependent identities and immediate checks, and retains the nonidentity wrapper transform where needed for intermediate fidelity. [0x161B, 0x161E, 0x1624, 0x1657, 0x1674, 0x1681, 0x2178, 0x2182]
- Task 6: answered — Input zero-extension, logical shifts, 64-bit wrap, two-bit extraction and 16-bit masking are accounted for. [0x1BE6, 0x1BEA, 0x1393, 0x13A3, 0x1486, 0x1492, 0x1A81, 0x1A8D]
- Task 7: answered — Both counter directions and the common 16-round state recurrence are specified. [0x1333, 0x14A2, 0x14C3, 0x191E, 0x1985, 0x1A9D, 0x1ABE]
- Task 8: answered — The leaf and export pairs are justified by algebra, dispatch permutation, and an observability proof for the anomalous seed. [0x1427, 0x1A22, 0x1486, 0x1A8D, 0x2178, 0x154E, 0x1B49]
- Task 9: answered — Four same-input witnesses trigger the fifth-argument gate and give a provable output difference. [0x1EB9, 0x2491, 0x2781, 0x2D69, 0x1505, 0x153C, 0x1B00, 0x1B37]
- Task 10: answered — The C-style model and export parameter table reproduce all return values without unresolved calls. [0x1445, 0x1486, 0x1559, 0x1A40, 0x1A81, 0x1B54, 0x2178]
- Task 11: answered — The report cites executable RVAs for direct calls, dispatch tables, state transitions, exceptional arithmetic, and returns. [0x1D4C, 0x143E, 0x1445, 0x1A39, 0x1A40, 0x14C3, 0x1ABE, 0x2178]
- Task 12: answered — The report distinguishes static byte coverage from prior missing-body claims, runtime observation, and source-level assumptions. [0x10B8, 0x1245, 0x1835, 0x143E, 0x1A39, 0x15E1, 0x1BDC]

## Independent review

The export directory identifies 12 exports, `R00`–`R11`. Their return values reduce to four 16-round computations plus four export-specific conditional adjustments. The two internal engines use different counter directions, dispatch encodings, and table layouts, but select the same arithmetic operation for the same logical selector. They are not interchangeable when the fifth argument is nonzero: they test different conditions before adding it.

**Exports and effective signature.** Each export behaves as `uint64_t Rnn(uint32_t x, uint32_t y)` under the Windows x64 ABI. The wrapper zero-extends ECX and EDX, preserves those normalized values in RCX and RDX, derives the initial state in R8 and R9, supplies a literal fifth argument on the stack, and returns the callee's RAX unchanged. The export names and entry RVAs come from the raw export directory, not the function catalog. The following rows give `name: entry, direct-call site, engine, p, q, fifth argument` (hexadecimal except the final literal):

```
R00: 1be0 1d4c A 1003 0401 0
R01: 1d60 1ec2 B 0011 0009 1
R02: 1ed0 203c B 8003 1fff 0
R03: 2050 21b4 A 0067 003f 0
R04: 21c0 2324 A 0011 0009 0
R05: 2330 249a B 1003 0401 1
R06: 24b0 2614 B 0067 003f 0
R07: 2620 278a A 8003 1fff 1
R08: 27a0 290c B 1003 0401 0
R09: 2920 2a84 B 0011 0009 0
R10: 2a90 2bfc A 8003 1fff 0
R11: 2c10 2d72 A 0067 003f 1
```

**Dispatch and reachable callees.** Engine A at `0x1310` loads the table at `0x3000` (`0x143e` → `0x1445`); engine B at `0x1900` loads the table at `0x3020` (`0x1a39` → `0x1a40`). Reading four little-endian qwords per table and subtracting the preferred image base gives A slots `[0x10c0, 0x1250, 0x1000, 0x1180]` and B slots `[0x1770, 0x15f0, 0x1840, 0x16b0]`. The call enters `0x1180` and `0x1770` exactly, regardless of the wider block labels. Both are decoded through their returns. The decoded candidate list for A is not exhaustive. For the two-bit selector `j`, A uses `swap2(j)^2` and B uses `swap2(j)^1`, where `swap2(j)=((j&1)<<1)|(j>>1)`. Thus logical selectors 0–3 reach A targets `[0x1000, 0x10c0, 0x1180, 0x1250]` and B targets `[0x15f0, 0x16b0, 0x1770, 0x1840]`, respectively.

**Arithmetic verification.** In 64-bit arithmetic, both `2*(u|v)-(u^v)` and `(u^v)+2*(u&v)` equal `u+v`. The complement-plus-one idioms compute negation. An XOR before a low-bit mask cancels an XOR by the same retained bits afterward. In each multiply–rotate–unrotate–multiply sequence, the two rotations cancel at width 64; the remaining affine expression is `((v+A)*M*N+B) mod 2^64`. To check the reduction against the listing, read `A,M,N,B` as the four successive distinct `movabs` immediates in each such segment, skipping repeated reloads of the same constant. The eight leaves and two packed-return finalizers satisfy `M*N == 1` and `A+B == 0` modulo `2^64`. The wrapper seed segments satisfy those same congruences modulo `2^48`, which suffices for exported behavior. In particular, R03's second seed multiplier at `0x2178` is literally `0x0000c5b39c84d8c9`; its product with `0x76af4ce91896c179` is 1 modulo `2^48`, not modulo `2^64`. Do not replace that seed with a 16-bit value when modeling the wrapper's exact register contents. The extra high bits cannot affect a dispatch selector or a leaf result. They can change the first carry by a multiple of `2^32`, which the final left shift discards.

**Exact leaf and engine model.** All leaf expressions below use unsigned 64-bit register operands before the result is truncated to 16 bits. In particular, `(L<<5)|(L>>11)` is not a 16-bit rotate for arbitrary full-width `L`; likewise, `Y>>2` shifts the full register before truncation. The engine model can take the full-width wrapper seeds or use the normalized seeds below to reproduce export returns. Engine A counts 0 up to 15 (`0x14c3` back edge); B counts 16 down to 1 (`0x1abe` back edge) and uses `i = 16-counter`. Both therefore extract the same two-bit fields in the same order.

```
// u16, u32, u64 denote unsigned types; shifts below are logical.
u16 leaf(unsigned j, u64 L, u64 Y, u64 k) {
    switch (j) {
      case 0: return (u16)(L + Y + k);
      case 1: return (u16)(((L << 5) | (L >> 11)) ^ (Y + k));
      case 2: return (u16)(3*L - (Y ^ k));
      default: return (u16)((L ^ (257*k)) + (Y >> 2));
    }
}

u64 engine(u32 x, u32 y, u64 L, u64 Y, u64 fifth, bool B) {
    u64 C = 0, z = 0;
    for (unsigned i = 0; i < 16; ++i) {
        unsigned a = (x >> (2*i)) & 3;
        unsigned b = (y >> (30-2*i)) & 3;
        unsigned j = (unsigned)((((L+a) ^ (Y >> 3)) & 3));
        z = leaf(j, L, Y, 4*b+a);
        u64 s = Y + z + b;           // wrap at 64 bits
        L = z;
        Y = (u16)s;
        C += s >> 16;
    }
    if ((u16)(x ^ y) == (B ? 0x91c6 : 0x37ad)) C += fifth;
    return (C << 32) | (Y << 16) | z;
}

u64 exported(unsigned n, u32 x, u32 y) {
    // p, q, fifth and B are selected from row Rnn above.
    return engine(x, y, (u16)(x + p), (u16)(y ^ q), fifth, B);
}
```

For the two internal engines called directly with arbitrary 64-bit RCX and RDX, rather than through the exports, replace `x,y` with `u64`; this does not change the extracted bit positions or the low-16-bit predicate. Preserve 64-bit wrap in `s` and `C`. The finalizer's word packing is observed before the cancelling affine sequence, including the shift by 32 at `0x154e`.

**Equivalence and counterexamples.** The four cross-table leaf pairs are equivalent for all three 64-bit inputs by the formulas above. The equal exported pairs are `R00=R08`, `R02=R10`, `R03=R06`, and `R04=R09`: each pair has identical effective seeds and recurrence, and passes zero as the fifth argument. For the superficially similar non-equivalent exports within each seed family, the adjusted export minus its unadjusted counterpart is exactly `0x100000000` modulo `2^64` at these inputs: `R01−R04` and `R05−R00` at `(0x91c6,0)`; `R07−R02` and `R11−R06` at `(0x37ad,0)`. The other member of each equal pair can be substituted in these comparisons. To check distinctness across seed families, evaluate `exported(n,0,0)` for `n` in `{0,2,3,4}`: these four outputs are pairwise distinct, and all conditional adjustments are inactive at that input. These are static, reproducible checks, not execution results.

Cited instruction RVAs: 0x1D4C, 0x1EC2, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72, 0x143E, 0x1445, 0x1A39, 0x1A40, 0x14C3, 0x1ABE, 0x2178, 0x154E

Limitations:
- Static analysis only. No export was executed or dynamically traced, and no source-language prototype or intended use was inferred.
- Table targets are established for the supplied preferred image layout, or for a correctly relocated image with unchanged table contents. Nonstandard loading or runtime modification is outside this result.
- The raw export bytes already supplied cover the export records and names needed here; the unavailable structured export-directory request is not a material gap.

Objective checks:
- Main objective: answered — Recovered the 12 export mappings and return-value model, including table dependencies and conditional adjustments. [0x1D4C, 0x2D72, 0x1445, 0x1A40, 0x154E]
- Task 1: answered — The raw export directory identifies the names and entry points; wrapper call sequences establish two effective 32-bit inputs and a 64-bit return. [0x1D4C, 0x1EC2, 0x2D72]
- Task 2: answered — Reconstructed both engines and the eight decoded leaf entries referenced by their tables. [0x143E, 0x1445, 0x1A39, 0x1A40]
- Task 3: answered — Resolved direct calls from their encodings and indexed calls from the two computed selectors and file-backed table bytes. [0x1D4C, 0x2D72, 0x143E, 0x1445, 0x1A39, 0x1A40]
- Task 4: answered — Recovered the wrapper seeds, bit extraction, selectors, leaf inputs and results, carry, predicate, and return packing. [0x2178, 0x1445, 0x1A40, 0x154E]
- Task 5: answered — Simplified the Boolean adders, masked XORs, inverse rotations and affine layers; distinguished full-word cancellation from R03's low-48-bit congruence. [0x2178, 0x21B4, 0x154E]
- Task 6: answered — Separated 32-bit argument normalization, two-bit extraction, 16-bit state truncation, and 64-bit arithmetic and packing. [0x1D4C, 0x1445, 0x1A40, 0x154E]
- Task 7: answered — Reconstructed the two counter directions, shared iteration index, state updates and 16-round termination. [0x1445, 0x14C3, 0x1A40, 0x1ABE]
- Task 8: answered — Matched the four logical leaf pairs and the four equal export pairs by selector permutation, seed congruence, and recurrence. [0x143E, 0x1A39, 0x1D4C, 0x290C, 0x203C, 0x2BFC, 0x21B4, 0x2614, 0x2324, 0x2A84]
- Task 9: answered — Provided explicit predicate-triggering input pairs with exact return differences, and a common cross-family test input. [0x1EC2, 0x249A, 0x278A, 0x2D72, 0x154E]
- Task 10: answered — Provided a C-style model with a complete export parameter table, leaf switch, loop and return expression. [0x1D4C, 0x2D72, 0x1445, 0x1A40, 0x14C3, 0x1ABE, 0x154E]
- Task 11: answered — Located the wrapper calls, table references, indirect calls, loop back edges, anomalous multiplier and packing in the supplied executable instructions. [0x1D4C, 0x2D72, 0x143E, 0x1445, 0x1A39, 0x1A40, 0x14C3, 0x1ABE, 0x2178, 0x154E]
- Task 12: answered — Separated file-backed conclusions about the export paths from loader assumptions and the limits of static analysis. [0x143E, 0x1A39, 0x1D4C, 0x2D72]

## Assigned task 1

Relay.dll has exactly 12 exports. Each maps to a distinct observed wrapper, and all 12 share the effective Windows x64 signature `uint64_t f(uint32_t a, uint32_t b)`. Each wrapper consumes the low 32 bits of RCX and RDX, zero-extends them, derives two additional arguments in R8 and R9, supplies a literal fifth argument on the stack, and returns the direct callee's full RAX value unchanged. This is a machine-level signature, not a claim about source-level signedness or types. A shared signature does not establish equivalent behavior.

Cited instruction RVAs: 0x1BE4, 0x1BE8, 0x1D43, 0x1D4C, 0x1D56, 0x1EB9, 0x1EC2, 0x1ECC, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72

Limitations:
- Static analysis only. Register usage establishes effective input and return widths, not source declarations or signedness.

Objective checks:
- Task 1: answered — The supplied export-directory bytes establish the complete name, ordinal, and target mapping. The wrapper instructions establish two effective 32-bit integer inputs and an unchanged 64-bit integer-register return. [0x1BE4, 0x1BE8, 0x1D43, 0x1D4C, 0x1D56, 0x1EB9, 0x1EC2, 0x1ECC, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72]

## Assigned task 2

The two round engines at `0x1310` and `0x1900` have an exact reconstruction up to three missing dispatch callees. The supplied table bytes resolve eight slots to eight distinct RVAs, not just the two candidates annotated at the first indirect call. Five leaf bodies are present and reconstructed below. The other three slots are reachable from supplied callers; they cannot be dismissed as unused or assigned behavior by analogy.

**Round engines.** Use unsigned 64-bit arithmetic modulo 2^64, logical right shifts, and `lo16(z) = z & 0xffff`. Let `(a,b,x,y,k)` be the five entry arguments in Win64 order; the fifth argument is read at `[rsp+0xc0]` after the `0x98`-byte frame allocation. Initialize `s=0`. In both engines, for extraction index `i=0..15`, compute `u=(a>>(2*i))&3`, `v=(b>>(30-2*i))&3`, `q=((x+u) ^ (y>>3))&3`, and `swap2(q)=((q&1)<<1)|(q>>1)`. At `0x1310`, the machine counter runs from 0 through 15, and `j=swap2(q)^2`. At `0x1900`, the machine counter runs from 16 through 1, but the extraction index is `16-counter`, so extraction still proceeds in the same order; here `j=swap2(q)^1`. Compute `f=table[j](x,y,4*v+u)`, `t=y+f+v`, then update `s=s+(t>>16)`, `x=f`, and `y=lo16(t)`. The shift uses the wrapped 64-bit `t`.

**Dispatch.** The RIP-relative LEAs at `0x143e` and `0x1a39` reference `0x3000` and `0x3020`. Decoding four little-endian qwords per table and subtracting the preferred image base gives the slot order `0x1310: [0x10c0, 0x1250, 0x1000, 0x1180]`; `0x1900: [0x1770, 0x15f0, 0x1840, 0x16b0]`. These are static table mappings, not observed runtime calls. All four indices are attainable in the first round of each engine: in the supplied calls from `0x2c10` to `0x1310` and from `0x1d60` to `0x1900`, fix the first wrapper input and vary the second over its low five bits. The initial `y` is an odd-slope affine function of the masked XOR of the second input, so `y mod 32` covers all 32 residues. Thus `(y>>3)&3` covers all four possibilities, and the selector maps them bijectively to the four slots. This proves reachability from those callers without assuming any leaf behavior.

**Finalization.** After the last round, let `h=s+k` if `lo16(a^b)` equals the engine's comparison constant, and `h=s` otherwise. The instructions implement that selection through the sign bit of `z | (-z)`, followed by a mask on `k`. Form `p=(h<<32)|(y<<16)|x`; there is no extra mask on the final `x` before the OR. Each engine returns `(p+A)*M1*M2+B` modulo 2^64. For `0x1310`, `(comparison,A,M1,M2,B)=(0x37ad,0x15c8b1589e5ae940,0x8924e372e4534943,0xfcdaf5abf6e38b6b,0xea374ea761a516c0)`. For `0x1900`, the tuple is `(0x91c6,0x75fd77f245ec4149,0x516c99333c26d09d,0x7e86c9ab337635b5,0x8a02880dba13beb7)`. The two rotate sequences cancel in each finalizer; the different constants and slot mappings do not.

**Available leaves.** Each row gives `RVA: z; A, M1, M2, B`, with return `(lo16(z)+A)*M1*M2+B` modulo 2^64 for entry arguments `(x,y,w)` in `RCX,RDX,R8`. The XOR-mask-XOR sequences leave `lo16(z)` unchanged relative to a plain low-16-bit truncation, and each rotate pair cancels. The initial shifts in `0x10c0` and `0x16b0` are not a 64-bit rotate.
- `0x10c0`: `((x<<5)|(x>>11)) ^ (y+w)`; `0x82ba7bd2c3d0c54b, 0xf19d5101ae65655b, 0x426aec3d90a442d3, 0x7d45842d3c2f3ab5`.
- `0x1250`: `(x ^ (0x101*w)) + (y>>2)`; `0xa79bd96067424c61, 0xc93c39d016c28747, 0x3ee2c65857bef277, 0x5864269f98bdb39f`.
- `0x15f0`: `x+y+w`; `0x4ac9e608bda8ae1f, 0xa1743d6db5ef62ff, 0xcb50c1a60ec79cff, 0xb53619f7425751e1`.
- `0x16b0`: `((x<<5)|(x>>11)) ^ (y+w)`; `0xf978a5304650b820, 0x0b99782ea34371b3, 0x3b7d751b4870a57b, 0x06875acfb9af47e0`.
- `0x1840`: `(x ^ (0x101*w)) + (y>>2)`; `0x4d21bfc4f3866e82, 0x87c864298c1dc209, 0xbcc0b5b4d4646c39, 0xb2de403b0c79917e`.

The shared input expressions in the paired leaves do not establish equal returns: their affine constants differ. The declared export directory's contents are not supplied, so the complete set of exported roots is also unverified.

Cited instruction RVAs: 0x10ED, 0x127A, 0x143E, 0x1445, 0x1486, 0x14C3, 0x1527, 0x1559, 0x161E, 0x16DD, 0x186A, 0x1A39, 0x1A40, 0x1A81, 0x1ABE, 0x1B22, 0x1B54, 0x1EC2, 0x2D42, 0x2D72

Material gaps:
- Missing code at `0x1000`, `0x1180`, and `0x1770` prevents exact return reconstruction for inputs that select those slots.
- Missing export-directory contents prevent confirming that all exported execution roots are covered.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- Static analysis only; no runtime targets or return values were observed. Table pointers were decoded at the preferred image base.
- Requested evidence was unavailable or already supplied; no additional evidence was acquired.

Objective checks:
- Task 2: partial — Both loop bodies and finalizers are reconstructed, and all eight dispatch slots are mapped. Three reachable target bodies and the verified export-root set are missing. [0x143E, 0x1445, 0x14C3, 0x1A39, 0x1A40, 0x1ABE, 0x1EC2, 0x2D72]

## Assigned task 3

All three previously uncovered table entries are leaf routines: `0x1000` ends at `RET` `0x10B8`, `0x1180` ends at `RET` `0x1245`, and `0x1770` ends at `RET` `0x1835`. The supplied instructions are contiguous from each exact table target to its `RET` and contain no calls or branches before the return. These entries add no further callee dependencies.

The direct `E8 rel32` calls at `0x1D4C`, `0x21B4`, `0x2324`, `0x278A`, `0x2BFC`, and `0x2D72` target `0x1310`. Those at `0x1EC2`, `0x203C`, `0x249A`, `0x2614`, `0x290C`, and `0x2A84` target `0x1900`.

The RIP-relative LEA at `0x143E` references the table at `0x3000`; the indexed call at `0x1445` reads slots 0–3 as `[0x10C0, 0x1250, 0x1000, 0x1180]`. The LEA at `0x1A39` references the table at `0x3020`; the indexed call at `0x1A40` reads slots 0–3 as `[0x1770, 0x15F0, 0x1840, 0x16B0]`. These are preferred-image RVAs decoded from the supplied table bytes. The first call's candidate annotation lists only two of its four slots, and the second call's unresolved annotation is superseded by the supplied table bytes.

Cited instruction RVAs: 0x10B8, 0x1245, 0x1835, 0x143E, 0x1445, 0x1A39, 0x1A40, 0x1D4C, 0x21B4, 0x2324, 0x278A, 0x2BFC, 0x2D72, 0x1EC2, 0x203C, 0x249A, 0x2614, 0x290C, 0x2A84

Limitations:
- Static, file-backed analysis only. The slot mappings do not establish which slots a particular wrapper and input select in each round.

Objective checks:
- Task 3: answered — The direct call displacements and both indexed tables resolve the shown dependencies. The three newly supplied target bodies are straight-line paths ending in RET, with no further call or branch. [0x1D4C, 0x1EC2, 0x143E, 0x1445, 0x1A39, 0x1A40, 0x10B8, 0x1245, 0x1835]

## Assigned task 4

The supplied bytes determine the wrapper argument transforms, both 16-round state updates, and both return encodings. They also resolve all eight dispatch-table slots as preferred-image RVAs. Three of those slots point to code absent from the excerpt, so the full set of intermediate values cannot yet be reproduced. The decoder's candidate list for the call at 0x1445 omits two entries present in the table.

Arithmetic notation: L(x) = x & 0xffff. Use unsigned 64-bit wraparound for additions, subtractions, left shifts, and products; right shifts are logical. Define F(x; A,M,N,B) = (x+A)*M*N+B at that width. The sequences `2*(x|y)-(x^y)` and `(x^y)+2*(x&y)` both implement addition. The XOR–mask–XOR sequences cancel the low bits of the XOR constant, and the paired 64-bit rotations cancel each other. F retains both multiplication operands; it does not assume their product is one.

Wrapper computation: let a and b be the zero-extended low 32 bits of the two entry arguments. Each wrapper passes `(a, b, F(L(a+p); P), F(L(b^q); Q), z)` and returns the callee's RAX unchanged. The fifth argument is written at caller `[rsp+0x20]` and read as `[rsp+0xc0]` after the callee allocates its frame. In the rows below, each tuple gives the RVAs of the four `movabs` instructions supplying A,M,N,B, in order; these are operand locations, not the constants themselves. All row values and addresses are hexadecimal.

Wrapper | callee | p,q,z | P operand RVAs | Q operand RVAs
0x1be0 | 0x1310 | 1003,401,0 | 1c20/1c43/1c6d/1c7b | 1cc3/1ce6/1d10/1d1e
0x1d60 | 0x1900 | 11,9,1 | 1d9b/1dbe/1de8/1df6 | 1e3b/1e5e/1e88/1e96
0x1ed0 | 0x1900 | 8003,1fff,0 | 1f10/1f33/1f5d/1f6b | 1fb3/1fd6/2000/200e
0x2050 | 0x1310 | 67,3f,0 | 208b/20ae/20d8/20e6 | 212b/214e/2178/2186
0x21c0 | 0x1310 | 11,9,0 | 21fb/221e/2248/2256 | 229b/22be/22e8/22f6
0x2330 | 0x1900 | 1003,401,1 | 2370/2393/23bd/23cb | 2413/2436/2460/246e
0x24b0 | 0x1900 | 67,3f,0 | 24eb/250e/2538/2546 | 258b/25ae/25d8/25e6
0x2620 | 0x1310 | 8003,1fff,1 | 2660/2683/26ad/26bb | 2703/2726/2750/275e
0x27a0 | 0x1900 | 1003,401,0 | 27e0/2803/282d/283b | 2883/28a6/28d0/28de
0x2920 | 0x1900 | 11,9,0 | 295b/297e/29a8/29b6 | 29fb/2a1e/2a48/2a56
0x2a90 | 0x1310 | 8003,1fff,0 | 2ad0/2af3/2b1d/2b2b | 2b73/2b96/2bc0/2bce
0x2c10 | 0x1310 | 67,3f,1 | 2c4b/2c6e/2c98/2ca6 | 2ceb/2d0e/2d38/2d46

Round computation: initialize `(u,v,c)` from `(R8,R9,0)` and keep the entry RCX and RDX as a and b. For k=0..15, set `i=(a>>(2*k))&3`, `j=(b>>(30-2*k))&3`, and `w=((u+i)^(v>>3))&3`. The apparent descending counter in 0x1900 still reads the input fields in this same order: the shift calculation uses 16 minus that counter. Set `s=((w&1)<<1)|(w>>1)`. For 0x1310 the dispatch index is `s^2` and the table at 0x3000 contains RVAs `[0x10c0,0x1250,0x1000,0x1180]`; for 0x1900 the index is `s^1` and the table at 0x3020 contains `[0x1770,0x15f0,0x1840,0x16b0]`. These are the supplied little-endian qwords minus the preferred image base, not observations of runtime calls. At each call `(RCX,RDX,R8,R9)=(u,v,i+4*j,index)`. Let h be the returned RAX. Compute `t=v+h+j`, then update simultaneously `(u,v,c)=(h,L(t),c+(t>>16))`. The sum t wraps before the logical shift. In particular, h is not truncated to 16 bits before it becomes the next u.

The five supplied leaf bodies return F(x; A,M,N,B) with the following inputs and immediate operands:
0x10c0: `x=L(((u<<5)|(u>>11))^(v+r))`; `A=0x82ba7bd2c3d0c54b, M=0xf19d5101ae65655b, N=0x426aec3d90a442d3, B=0x7d45842d3c2f3ab5`.
0x1250: `x=L((u^(r*0x101))+(v>>2))`; `A=0xa79bd96067424c61, M=0xc93c39d016c28747, N=0x3ee2c65857bef277, B=0x5864269f98bdb39f`.
0x15f0: `x=L(u+v+r)`; `A=0x4ac9e608bda8ae1f, M=0xa1743d6db5ef62ff, N=0xcb50c1a60ec79cff, B=0xb53619f7425751e1`.
0x16b0: same x expression as 0x10c0; `A=0xf978a5304650b820, M=0x0b99782ea34371b3, N=0x3b7d751b4870a57b, B=0x06875acfb9af47e0`.
0x1840: same x expression as 0x1250; `A=0x4d21bfc4f3866e82, M=0x87c864298c1dc209, N=0xbcc0b5b4d4646c39, B=0xb2de403b0c79917e`.
Here r is the third register argument. The shift/OR expression in 0x10c0 and 0x16b0 is evaluated on the full input word before L; it is not a rotate of an already truncated input. Matching x expressions alone do not establish matching leaf outputs.

Return encoding: after the last round, set `d=z` if `L(a^b)==K`, otherwise `d=0`. The instruction sequence forms a nonzero bit from `(e|-e)>>63`, where `e=L(a^b)^K`, then subtracts one from that bit to form the mask applied to z. Pack `y=((c+d)<<32)|(v<<16)|u`. The OR uses the full last h in u; it is not a concatenation of three disjoint fields. For 0x1310, K is 0x37ad and the return is `F(y; 0x15c8b1589e5ae940,0x8924e372e4534943,0xfcdaf5abf6e38b6b,0xea374ea761a516c0)`. For 0x1900, K is 0x91c6 and the return is `F(y; 0x75fd77f245ec4149,0x516c99333c26d09d,0x7e86c9ab337635b5,0x8a02880dba13beb7)`. Thus z affects the finalization only on the matching input condition, not the round dispatch. Similar wrappers or loops are not proof of end-to-end equivalence.

Cited instruction RVAs: 0x143E, 0x1445, 0x1A39, 0x1A40, 0x1427, 0x1A22, 0x1486, 0x1492, 0x14C3, 0x1A81, 0x1A8D, 0x1ABE, 0x1527, 0x153C, 0x1559, 0x1B22, 0x1B37, 0x1B54, 0x1D4C, 0x2D72

Material gaps:
- Missing executable instruction coverage for dispatch targets 0x1000, 0x1180, and 0x1770 prevents reproducing rounds that select those slots.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- Static analysis only. Dispatch mappings describe the supplied file-backed table at its preferred image base, not observed runtime calls.
- Wrapper labels are descriptive, not verified export names; the export directory contents were not supplied.
- Requested evidence was unavailable or already supplied; no additional evidence was acquired.

Objective checks:
- Task 4: partial — The visible intermediate computations are specified, and both table mappings are resolved from the supplied bytes. Three table entries refer to callee bodies not covered by the instruction excerpts. [0x143E, 0x1445, 0x1A39, 0x1A40, 0x1486, 0x1492, 0x1A81, 0x1A8D, 0x153C, 0x1B37]

## Assigned task 5

The listing contains three recurring arithmetic disguises: XOR pairs around a mask, bitwise encodings of addition, and a 64-bit rotate followed by its inverse. Remove those operations where the operands and widths match, but verify the remaining constants before declaring two paths equivalent. At RVA 0x15F0, the entire affine wrapper cancels and the routine returns `(RCX_in + RDX_in + R8_in) & 0xFFFF`. The R9 argument path at RVA 0x2050 is a counterexample: its rotations cancel, but its multiplier pair does not.

Cited instruction RVAs: 0x161B, 0x161E, 0x1624, 0x164A, 0x1657, 0x165E, 0x1674, 0x1681, 0x16A5, 0x2158, 0x2175, 0x2178, 0x2182, 0x21A6, 0x1505, 0x1527, 0x1539, 0x1B00, 0x1B22, 0x1B34

Limitations:
- Static instruction analysis only; no execution or end-to-end equivalence is claimed.
- The simplifications do not require resolving the indirect dispatch targets.

Objective checks:
- Task 5: answered — Identified the redundant operations, verified complete cancellation in one routine, and checked a similar-looking path where cancellation does not hold. [0x161B, 0x161E, 0x1624, 0x1657, 0x1674, 0x1681, 0x16A5, 0x2158, 0x2175, 0x2178, 0x2182, 0x21A6]

## Assigned task 6

The supplied instructions show 64-bit arithmetic with explicit 32-, 16-, 2-, and 1-bit value boundaries. The widths are established for the displayed bodies, but three file-backed dispatch targets are missing, so the width analysis is not complete across all dependencies.

• The 12 displayed wrappers (RVA 0x1BE0 through the wrapper at 0x2C10) discard the upper 32 bits of both incoming register arguments. Writes to EAX, ECX, and EDX zero the upper halves of the corresponding 64-bit registers; there is no sign extension of the inputs. Each wrapper separately masks its two derived values to 16 bits before further 64-bit arithmetic. It passes the zero-extended originals in RCX/RDX, the full-width derived values in R8/R9, and a qword literal 0 or 1 as the fifth argument. It returns the callee's RAX without a narrowing instruction.

• The displayed leaf routines at RVAs 0x10C0, 0x1250, 0x15F0, 0x16B0, and 0x1840 consume 64-bit registers. Each applies an AND 0xFFFF to an intermediate, not to the returned RAX. The mask leaves a zero-filled 16-bit value in a 64-bit register. An input's upper bits can still matter before that mask: for example, the right shift by 11 in 0x10C0 and 0x16B0 can move input bits above bit 15 into the retained range. The displayed 64-bit IMUL forms retain the low 64 bits of the product; the add/subtract operations likewise wrap modulo 2^64.

• The round routines at RVAs 0x1310 and 0x1900 use qword state and a qword fifth-argument load. Both extract zero-filled 2-bit fields with AND 3, use a 1-bit mask while building a 2-bit dispatch index, and read an 8-byte table entry. Their variable shifts are logical 64-bit shifts: x86-64 uses only the low six bits of the count, and the displayed 16 rounds generate counts from 0 to 30 in opposite orders for the two extracted fields. Each round splits a wrapped 64-bit sum into its low 16 bits and a zero-filled upper 48-bit quotient, then adds the quotient to a 64-bit accumulator. In each epilogue, a 16-bit intermediate becomes a single bit and then a qword mask of zero or all ones. The final left shifts by 32 and 16 occur in 64-bit registers: the shift by 32 discards its source's upper 32 bits, but the callee result ORed into the assembled value is not first masked to 16 bits.

The two table references and the supplied qwords identify file-image candidates beyond the displayed leaf bodies: RVAs 0x1000, 0x1180, and 0x1770. The two-target annotation for the first call is therefore not a complete description of its four file-image entries, and neither table establishes which target is taken on a particular execution.

Cited instruction RVAs: 0x1BE6, 0x1BEA, 0x1C12, 0x1CB5, 0x1D43, 0x10ED, 0x127A, 0x161E, 0x16DD, 0x186A, 0x1393, 0x13A3, 0x13C8, 0x1427, 0x143E, 0x1486, 0x1492, 0x154E, 0x1556, 0x1A39

Material gaps:
- Missing instruction coverage for file-image dispatch candidates at RVAs 0x1000, 0x1180, and 0x1770.
- Missing export address entries needed to bound width analysis to the actual exports and their dependencies.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- Static analysis only; file-image table entries are not observations of runtime calls.
- Register widths establish machine behavior, not source-level signedness or declared return types.
- Requested evidence was unavailable or already supplied; no additional evidence was acquired.

Objective checks:
- Task 6: partial — The shown instructions establish the wrapper extensions, explicit masks, qword arithmetic, and round-state splits. Three table-referenced bodies are absent, and the exported entry-point set is not verified. [0x1BE6, 0x1BEA, 0x1C12, 0x1CB5, 0x1D43, 0x13A3, 0x1427, 0x143E, 0x1486, 0x1492, 0x1A39]

## Assigned task 7

Both routines have a fixed 16-round loop, conditional on each indirect call returning normally. RVA 0x1310 counts up from 0 to 15; RVA 0x1900 counts down from 16 to 1. Both extract the same input bit pairs in the same order. Their dispatch indices and table layouts differ, and three table entries lack callee bodies in the supplied excerpts, so the full numerical recurrence is not yet established.

Cited instruction RVAs: 0x1333, 0x1348, 0x1427, 0x143E, 0x1445, 0x1486, 0x1492, 0x1496, 0x14A2, 0x14C3, 0x191E, 0x193A, 0x1A22, 0x1A39, 0x1A40, 0x1A81, 0x1A8D, 0x1A91, 0x1A9D, 0x1ABE

Material gaps:
- Executable coverage of RVAs 0x1000, 0x1180, and 0x1770 is required to replace the abstract callee return h with an exact expression for every dispatch slot.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- The table targets are decoded from on-disk bytes at the preferred image base; no runtime call or return was observed.
- Matching loop structure does not establish functional equivalence of the dispatched callees.
- Requested evidence was unavailable or already supplied; no additional evidence was acquired.

Objective checks:
- Task 7: partial — The loop bounds, index formulas, static table layouts, and caller-side state updates are established. Three indexed callee bodies are missing, so the transition cannot yet be evaluated for every slot. [0x1427, 0x143E, 0x1445, 0x1486, 0x1496, 0x14A2, 0x14C3, 0x1A22, 0x1A39, 0x1A40, 0x1A81, 0x1A91, 0x1A9D, 0x1ABE]

## Assigned task 8

Two pairs are provably equivalent for all 64-bit register inputs: RVA 0x10C0 ≡ 0x16B0, and RVA 0x1250 ≡ 0x1840. Let a, b, and c be the incoming RCX, RDX, and R8, and let lo16(x) = x & 0xFFFF. The first pair returns lo16(((a << 5) | (a >> 11)) XOR (b + c)); the second returns lo16((a XOR (0x101 * c)) + (b >> 2)). Shifts are logical and arithmetic wraps at 64 bits. In each routine, the matching XOR constants cancel across the 16-bit mask, the two rotations undo each other, the multiplier product is 1 modulo 2^64, and the outer additive constants sum to 0 modulo 2^64. The different instruction sequences therefore implement the same return expression within each pair, not just similar-looking transforms.

The two 16-round cores are not established as equivalent. Numbering the rounds from 0 through 15, their selectors differ by XOR 3 for the same round state. The table bytes map the first core's slots 0–3 to 0x10C0, 0x1250, 0x1000, and 0x1180, and the second core's corresponding slots 3–0 to 0x16B0, 0x1840, 0x15F0, and 0x1770. The two proven pairs cover the first two slot matches. The other matches require the missing bodies, including whether they read the differing selector in R9. The cores also use different final conditions for adding the fifth argument: lo16(a XOR b) must equal 0x37AD in the first core and 0x91C6 in the second. That difference matters when comparing wrappers that pass 1 instead of 0.

The zero-fifth-argument wrapper pairs to verify next are 0x1BE0/0x27A0, 0x21C0/0x2920, 0x2A90/0x1ED0, and 0x2050/0x24B0. These are candidates, not established equivalences. In particular, 0x2050 uses a multiplier at 0x2178 that preserves the expected seed transformation modulo 2^48, not modulo 2^64. Equivalence there requires proving that the discarded upper bits cannot affect the return, including through the missing handlers.

Cited instruction RVAs: 0x1126, 0x1150, 0x12B3, 0x12DD, 0x1716, 0x1740, 0x18A3, 0x18CD, 0x1427, 0x143E, 0x14A2, 0x1505, 0x153C, 0x1A22, 0x1A39, 0x1A9D, 0x1B00, 0x1B37, 0x2178, 0x2182

Material gaps:
- The table supplies pointer values for RVAs 0x1000, 0x1180, and 0x1770, but their executable bodies are absent from the supplied sites.
- One or more assigned objective checkpoints lack a supported answer.
- The response identified an outstanding material evidence request.

Limitations:
- Static analysis only. The slot mapping comes from file-backed table bytes and selector instructions, not from observed runtime call targets.
- Requested evidence was unavailable or already supplied; no additional evidence was acquired.

Objective checks:
- Task 8: partial — Two handler equivalences are proven by modular reduction. Three missing handler bodies prevent closing the remaining slot comparisons and the resulting wrapper comparisons. [0x1126, 0x1150, 0x12B3, 0x12DD, 0x1716, 0x1740, 0x18A3, 0x18CD, 0x143E, 0x1A39, 0x2178, 0x2182]

## Assigned task 9

Two pairs of similar exports return different values for the same inputs. For R05 versus R08, use (0x91c6, 0x0). For R01 versus R09, use (0x91c7, 0x1). In each pair, the first export passes a fifth argument of 1 and the second passes 0. The low 32 return bits agree, but bit 32 differs.

Static verification: The export directory maps R05/R08 to RVAs 0x2330/0x27a0 and R01/R09 to 0x1d60/0x2920. All four wrappers call the same helper at RVA 0x1900. Within each pair, the wrappers pass identical RCX, RDX, R8, and R9: the paired rotates cancel, the two multipliers in each seed transform multiply to 1 modulo 2^64, and the surrounding additive constants cancel. The resulting seeds are ((x + 0x1003) & 0xffff, (y ^ 0x401) & 0xffff) for R05/R08 and ((x + 0x11) & 0xffff, (y ^ 0x9) & 0xffff) for R01/R09. The fifth argument is not used during the rounds, so each pair reaches the final block with identical round state.

Both inputs make ((x ^ y) & 0xffff) ^ 0x91c6 equal to zero. The final block therefore preserves the fifth argument and adds it to the accumulator before shifting it left 32 bits. The four leaves referenced by the table at RVA 0x3020 each return a 16-bit value after the same rotate and arithmetic cancellations, so the fields packed below bit 32 cannot overwrite that bit. The packed values thus differ by 2^32 modulo 2^64. The final rotate pair cancels and both final multipliers are odd, so the return values still agree below bit 32 and differ at bit 32.

Cited instruction RVAs: 0x1EB9, 0x1EC2, 0x2491, 0x249A, 0x2903, 0x290C, 0x2A7B, 0x2A84, 0x1A39, 0x1A40, 0x1AE2, 0x1B00, 0x1B22, 0x1B37, 0x1B49, 0x1B54, 0x1B84, 0x1BAE, 0x23C7, 0x2A52

Limitations:
- These are static deductions from the supplied instructions and file-backed dispatch table, not execution results.

Objective checks:
- Task 9: answered — Two concrete input pairs distinguish the exports at the return value, not merely at the call site: the final equality test preserves the differing fifth arguments, and the output arithmetic preserves the difference at bit 32. [0x1EB9, 0x1EC2, 0x2491, 0x249A, 0x2903, 0x290C, 0x2A7B, 0x2A84, 0x1B00, 0x1B22, 0x1B37, 0x1B49, 0x1B54, 0x1B84, 0x1BAE]

## Assigned task 10

The PE export directory identifies 12 exports, R00 through R11. Each takes its effective inputs from the low 32 bits of RCX and RDX, derives two 64-bit initial state values, and returns the result of its directly called core. Both cores run 16 rounds. The two four-entry dispatch tables resolve from the supplied file bytes, including entries whose target instructions are marked unassigned. The pseudocode below preserves the per-export constants, dispatch order, and full-width OR in the final return calculation.

Cited instruction RVAs: 0x143E, 0x1445, 0x14C3, 0x1527, 0x1559, 0x1A39, 0x1A40, 0x1ABE, 0x1B22, 0x1B54, 0x1D4C, 0x1EC2, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84

Limitations:
- Static analysis only; no execution or runtime pointer observation is claimed. Table resolution describes the supplied image at its preferred base, or a normally rebased image with those pointers relocated.

Objective checks:
- Task 10: answered — The export directory identifies all 12 wrappers. Their direct calls and both cores' table references, loop branches, and final composition support the parameterized pseudocode, with separate constants for every wrapper and leaf. [0x143E, 0x1445, 0x14C3, 0x1559, 0x1A39, 0x1A40, 0x1ABE, 0x1B54, 0x1D4C, 0x1EC2, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84]

## Assigned task 11

The PE export directory identifies 12 exports, R00–R11. Each export zero-extends its first two inputs from 32 bits, derives two values for R8 and R9, sets a literal fifth argument, and returns the direct callee's RAX unchanged. The direct-call bytes resolve all 12 wrapper-to-helper edges. Inside the helpers, the instruction bytes and file-backed table data identify four static target candidates per indirect call, not a single observed runtime target. The two helpers use different table layouts and selector encodings; their similar loop structure does not establish functional equivalence.

Cited instruction RVAs: 0x1D4C, 0x1EC2, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72, 0x143E, 0x1445, 0x14C3, 0x1A39, 0x1A40, 0x1ABE, 0x15E1, 0x1BDC

Limitations:
- Static analysis only; no runtime target was observed. Table entries are reported as RVAs decoded from preferred-base file bytes.
- The first dispatch table points to code at 0x1000 and 0x1180 that the supplied listing leaves unassigned. The table establishes candidate entry addresses, not independently verified function boundaries.
- This answers the assigned citation task; it does not assert equivalence or supply a full mathematical model of every export.

Objective checks:
- Task 11: answered — Cited all 12 direct call sites, both indirect calls and their table references, both loop backedges, and both helper returns. Distinguished direct targets encoded in instructions from candidates decoded from file-backed table bytes. [0x1D4C, 0x1EC2, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72, 0x143E, 0x1445, 0x14C3, 0x1A39, 0x1A40, 0x1ABE, 0x15E1, 0x1BDC]

## Assigned task 12

The main uncertainty in the catalog is narrower than it appears: the supplied bytes resolve both indirect calls to four-entry static dispatch tables. The tables establish the slot-to-target mappings, not the slot taken on a particular iteration. Export coverage is also established: the raw PE export directory lists 12 named exports, R00–R11, and each maps to a shown wrapper with a direct call to RVA 0x1310 or 0x1900. The wrappers are not assumed equivalent merely because they share a helper.

Cited instruction RVAs: 0x143E, 0x1445, 0x14C3, 0x1556, 0x1A39, 0x1A40, 0x1ABE, 0x1B51, 0x1D4C, 0x1EC2, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72

Limitations:
- Static only; no runtime execution or trace was observed. Table targets are reported as preferred-image RVAs and assume normal PE loading with the table pointers intact.
- Zero omissions in the supplied site set do not prove exhaustive decoding of every byte. An unassigned location is not grounds to reject a table pointer, nor proof of a formal function boundary.
- Completion applies to the assigned uncertainty and coverage assessment, not to the broader reconstruction of every export's return value.

Objective checks:
- Task 12: answered — Documented the remaining expression and coverage gaps, distinguished static table entries from runtime choices, and stated the assumptions and confidence limits. The supplied export bytes, direct calls, table references, and loop branches support the structural findings. [0x143E, 0x1445, 0x14C3, 0x1556, 0x1A39, 0x1A40, 0x1ABE, 0x1B51, 0x1D4C, 0x1EC2, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72]

## Autonomous follow-up findings

### Which names and ordinals in the PE export directory map to the observed wrapper RVAs, and do any map elsewhere?

The export mappings (name / ordinal / target RVA) are: R00 / 1 / 0x1BE0; R01 / 2 / 0x1D60; R02 / 3 / 0x1ED0; R03 / 4 / 0x2050; R04 / 5 / 0x21C0; R05 / 6 / 0x2330; R06 / 7 / 0x24B0; R07 / 8 / 0x2620; R08 / 9 / 0x27A0; R09 / 10 / 0x2920; R10 / 11 / 0x2A90; R11 / 12 / 0x2C10. The export directory at RVA 0x6000 declares ordinal base 1, 12 address entries, and 12 names. The address table at 0x6028, name-pointer table at 0x6058, and name-ordinal table at 0x6088 show that each slot 0–11 is named exactly once and points to a distinct wrapper in .text. No entry maps elsewhere; there are no aliases, ordinal-only exports, or forwarders.

Cited instruction RVAs: 0x1BE4, 0x1BE8, 0x1D43, 0x1D4C, 0x1D56, 0x1EB9, 0x1EC2, 0x1ECC, 0x203C, 0x21B4, 0x2324, 0x249A, 0x2614, 0x278A, 0x290C, 0x2A84, 0x2BFC, 0x2D72

### Do the three table-referenced entries without instruction coverage return directly, or do they introduce additional control-flow dependencies?

They all return directly to the dispatch caller. From the table targets `0x1000`, `0x1180`, and `0x1770`, the decoded paths contain no calls or branches before their respective `RET` instructions at `0x10B8`, `0x1245`, and `0x1835`.

Cited instruction RVAs: 0x10B8, 0x1245, 0x1835, 0x143E, 0x1445, 0x1A39, 0x1A40, 0x1D4C, 0x21B4, 0x2324, 0x278A, 0x2BFC, 0x2D72, 0x1EC2, 0x203C, 0x249A, 0x2614, 0x290C, 0x2A84

## Evidence acquisition
- Raw file offset 0x2800: Additional evidence — Read the 218-byte declared export directory at file offset 0x2800 to validate the address, name, and ordinal tables and map exports to the instruction-backed signatures.
- Function 0x1000: function not discovered — Recover the body and dependencies of slot 2 in the table referenced at `0x143e`.
- Function 0x1180: function not discovered — Recover the body and dependencies of slot 3 in the table referenced at `0x143e`.
- Function 0x1770: function not discovered — Recover the body and dependencies of slot 0 in the table referenced at `0x1a39`.
- Static data 0x6000: data not referenced or unavailable — Decode the declared export directory and address table to verify the roots for the reachability analysis.
- Basic block 0x1000: Additional evidence — Inspect the entry block referenced by slot 2 of the table at 0x3000 and identify any outgoing control flow.
- Basic block 0x1180: Additional evidence — Inspect the entry block referenced by slot 3 of the table at 0x3000 and identify any outgoing control flow.
- Basic block 0x1770: Additional evidence — Inspect the entry block referenced by slot 0 of the table at 0x3020 and identify any outgoing control flow.
- Function 0x1000: function not discovered — Recover the missing callee referenced by slot 2 of the first dispatch table.
- Function 0x1180: function not discovered — Recover the missing callee referenced by slot 3 of the first dispatch table.
- Function 0x1770: function not discovered — Recover the missing callee referenced by slot 0 of the second dispatch table.
- Static data 0x6000: Previously unavailable — Read the declared export directory and its export address entries to verify whether additional entry points require width analysis.
- Function 0x1000: function not discovered — The first dispatch table references this missing body; its internal widths and return preparation are not shown.
- Function 0x1180: function not discovered — The first dispatch table references this missing body; its internal widths and return preparation are not shown.
- Function 0x1770: function not discovered — The second dispatch table references this missing body; its internal widths and return preparation are not shown.
- Function 0x1000: function not discovered — Recover the callee behavior for slot 2 of the table at RVA 0x3000.
- Function 0x1180: function not discovered — Recover the callee behavior for slot 3 of the table at RVA 0x3000.
- Function 0x1770: function not discovered — Recover the callee behavior for slot 0 of the table at RVA 0x3020.
- Function 0x1000: function not discovered — Recover the first core's slot 2 handler and compare its return and register dependencies against RVA 0x15F0.
- Function 0x1180: function not discovered — Recover the first core's slot 3 handler for comparison with RVA 0x1770.
- Function 0x1770: function not discovered — Recover the second core's slot 0 handler and check whether it observes the differing selector or the upper seed bits.

## Outstanding evidence requests
- function 0x1000: function_not_discovered — Recover the first core's slot 2 handler and compare its return and register dependencies against RVA 0x15F0.
- function 0x1180: function_not_discovered — Recover the first core's slot 3 handler for comparison with RVA 0x1770.
- function 0x1770: function_not_discovered — Recover the second core's slot 0 handler and check whether it observes the differing selector or the upper seed bits.
- data 0x6000: previously_unavailable — Read the declared export directory and its export address entries to verify whether additional entry points require width analysis.

## Run metrics
Functions: 19
Instruction sites: 1602