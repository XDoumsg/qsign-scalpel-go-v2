# Dynarmic ARM64 CheckBit optimization

Local macOS arm64, same protocol payload wtlogin.login/buffer0a0b, sequential same-session requests with seq1..101, first request excluded. No concurrent benchmark clients. Default dual engine build policy unchanged.

Initial warm medians (100 samples each): 9.3.70 284ms, 9.3.15 129.5ms. Native sample /tmp/dyn-profile.txt mostly shows generated JIT addresses; callback/register-read samples are sparse. This does not identify the exact guest hotspot.

Experiment 1: reuse page offset calculated for boundary detection. First medians 270.5/121ms, repeat 280/127ms; matching rebuild control282/129ms. Benefit was not consistently large enough; source reverted and vendor library never updated with this experiment.

Retained change: final A64SetCheckBit passes its allocated W register directly to the top-level CheckBit terminal, removing STRB/LDRB via StackLayout.check_bit. Restricted to last IR, nonverbose output and both terminal successors LinkBlock. Block tail FPSR and cycle bookkeeping uses reserved registers outside allocation order. Immediate operands and all other cases retain original path. Halt checks and block linking are unchanged.

Same binary ABBA benchmark, 100 warm requests per version per process:

| Mode | 9.3.70 median ms | 9.3.15 median ms |
|---|---:|---:|
| off A1 | 284 | 158 |
| on B1 | 274 | 124 |
| on B2 | 273 | 128 |
| off A2 | 281 | 124 |

All 808 requests succeeded, sign/extra/token nonempty. A1 9.3.15 had heavy latency outliers (mean241.9ms); do not claim improvement from that sample. 9.3.70 shows approximately3–4% improvement, 9.3.15 no demonstrated improvement. Raw ABBA /tmp/dyn-checkbit-abba.json.

Final optimization defaults on. GONIDBG_DYNARMIC_CHECKBIT_REG=0 disables it for diagnostic comparison; read once during code generation. Rebuilt local vendor static library from project sources; generated artifacts not committed. Other platform vendor libraries have not been rebuilt.

Independent tests/A64/checkbit_register_smoke.cpp passes 480cases with enabled/disabled versions, including W/X CBZ/CBNZ, TBZ/TBNZ bits0/31/32/63, taken/not-taken, cycle counting, FPSR spill, Step/Run, linked destinations, NZCV/FPSR and register preservation. Final default-on library also passes both modes. go -C gonidbg test ./... and go -C qsign test ./... pass. No changes to previous indirect-dispatch optimization.
