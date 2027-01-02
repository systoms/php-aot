<?php

namespace Aot\Backend;

/**
 * Minimal x86-64 machine-code encoder written in pure PHP.
 *
 * Emits raw instruction bytes using the Windows x64 ABI (RCX,RDX,R8,R9 for
 * the first four integer arguments; 32-byte shadow space; 16-byte stack
 * alignment at call sites). Supports label-based relative branches that are
 * resolved in link().
 *
 * This is intentionally a small, auditable encoder: only the instructions
 * needed by the AOT compiler are implemented.
 */
final class X64
{
    // 64-bit registers
    const RAX = 0; const RCX = 1; const RDX = 2; const RBX = 3;
    const RSP = 4; const RBP = 5; const RSI = 6; const RDI = 7;
    const R8 = 8; const R9 = 9; const R10 = 10; const R11 = 11;
    const R12 = 12; const R13 = 13; const R14 = 14; const R15 = 15;

    /** @var Buffer */
    public $buf;

    // Label table stored as parallel lists indexed by a small open-addressing
    // hash: in the AOT runtime a string-keyed PHP array assignment is a linear
    // duplicate scan, so `$this->labels[$name] = $off` for ~36k labels was
    // O(n^2). Host-side callers still use labels() to get a plain map.
    /** @var array<int,string> label names (id = index) */
    private $labelNames = [];
    /** @var array<int,int> label offsets (parallel to $labelNames) */
    private $labelOffsets = [];
    /** @var array<int,int> hash slots: index+1 into names/offsets, 0 = empty */
    private $labelSlots = [];
    /** @var int */
    private $labelMask = -1;

    /** @var array<int,string> label name for each disp32 fixup */
    private $fixupNames = [];
    /** @var array<int,int> displacement-field offset (parallel to $fixupNames) */
    private $fixupOffsets = [];

    public function __construct()
    {
        $this->buf = new Buffer();
    }

    public function offset(): int
    {
        return $this->buf->offset();
    }

    public function label(string $name): self
    {
        $off = $this->buf->offset();
        if ($this->labelMask < 0) {
            $this->labelInit(1024);
        }
        $h = self::hashKey($name) & $this->labelMask;
        while (true) {
            $si = $this->labelSlots[$h];
            if ($si === 0) {
                // Only grow for a genuinely new label. Re-defining an
                // existing label updates its offset without rebuilding the
                // hash table when the load-factor threshold has been reached.
                if (count($this->labelNames) * 10 >= ($this->labelMask + 1) * 6) {
                    $this->labelInit(($this->labelMask + 1) * 2);
                    $h = self::hashKey($name) & $this->labelMask;
                    continue;
                }
                $this->labelNames[] = $name;
                $this->labelOffsets[] = $off;
                $this->labelSlots[$h] = count($this->labelNames);
                return $this;
            }
            if ($this->labelNames[$si - 1] === $name) {
                $this->labelOffsets[$si - 1] = $off;
                return $this;
            }
            $h = ($h + 1) & $this->labelMask;
        }
    }

    /** (Re)allocate the label hash table with the given capacity (power of two). */
    private function labelInit(int $cap): void
    {
        // Release the old table before allocating its replacement so resize
        // does not transiently retain both full slot vectors.
        $this->labelSlots = [];
        $this->labelSlots = array_fill(0, $cap, 0);
        $this->labelMask = $cap - 1;
        $n = count($this->labelNames);
        for ($j = 0; $j < $n; $j++) {
            $name = $this->labelNames[$j];
            $h = self::hashKey($name) & $this->labelMask;
            while ($this->labelSlots[$h] !== 0) {
                $h = ($h + 1) & $this->labelMask;
            }
            $this->labelSlots[$h] = $j + 1;
        }
    }

    /**
     * O(1) label offset lookup; -1 when the label does not exist.
     * Native code should use this instead of labels()[$name].
     */
    public function labelOffset(string $name): int
    {
        if ($this->labelMask < 0) return -1;
        $h = self::hashKey($name) & $this->labelMask;
        while (true) {
            $si = $this->labelSlots[$h];
            if ($si === 0) return -1;
            if ($this->labelNames[$si - 1] === $name) return $this->labelOffsets[$si - 1];
            $h = ($h + 1) & $this->labelMask;
        }
        return -1;
    }

    public function hasLabel(string $name): bool
    {
        return $this->labelOffset($name) >= 0;
    }

    // ---------------------------------------------------------------------
    // REX / ModRM helpers
    // ---------------------------------------------------------------------

    private function rex(int $reg, int $rm, bool $w = true, bool $indexExt = false): int
    {
        // REX = 0100 W R X B
        $r = ($reg >> 3) & 1;
        $b = ($rm >> 3) & 1;
        $x = $indexExt ? 1 : 0;
        return 0x40 | ($w ? 8 : 0) | ($r << 2) | ($x << 1) | $b;
    }

    /** Emit ModRM/SIB for a register-direct operand (mod=11). */
    private function modrmReg(int $reg, int $rm): int
    {
        return (0xC0 | (($reg & 7) << 3) | ($rm & 7));
    }

    // ---------------------------------------------------------------------
    // mov / lea
    // ---------------------------------------------------------------------

    /** mov r64, imm64  (register encoded by REX.B + opcode B8+rd) */
    public function movImm(int $reg, int $imm): self
    {
        // REX = 0100 W R X B ; for B8+rd the reg extension is REX.B, not REX.R.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xB8 + ($reg & 7))->u64($imm);
        return $this;
    }

    /** mov r/m64, r64   (dst <- src) */
    public function movRR(int $dst, int $src): self
    {
        $this->buf->byte($this->rex($src, $dst))->byte(0x89)->byte($this->modrmReg($src, $dst));
        return $this;
    }

    /** lea r64, [rip + disp32] ; disp target is a label */
    public function leaRip(int $reg, string $label): self
    {
        $this->buf->byte($this->rex($reg, 0))->byte(0x8D);
        // mod=00, reg=reg, rm=101 (RIP-relative)
        $this->buf->byte((($reg & 7) << 3) | 0x05);
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    /** mov rax, [rip + disp32] (load qword from label address) */
    public function movRaxLoadRip(string $label): self
    {
        $this->buf->byte(0x48)->byte(0x8B)->byte(0x05); // mov rax,[rip+disp32]
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    // ---------------------------------------------------------------------
    // Stack memory: [rsp + disp8] and [rbp + disp32]
    // ---------------------------------------------------------------------

    /** lea reg, [base + disp32] */
    public function lea(int $reg, int $base, int $disp32): self
    {
        $this->buf->byte($this->rex($reg, $base))->byte(0x8D)
                  ->byte(0x80 | (($reg & 7) << 3) | ($base & 7));
        // RSP/R12 require a SIB byte (scale=1, index=none, base=RSP).
        if (($base & 7) === self::RSP) $this->buf->byte(0x24);
        $this->buf->i32($disp32);
        return $this;
    }

    /** mov r64, [base + disp8] */
    public function movRFromMem(int $reg, int $base, int $disp8): self
    {
        $this->buf->byte($this->rex($reg, $base))->byte(0x8B)
                  ->byte(0x40 | (($reg & 7) << 3) | ($base & 7))->byte($disp8 & 0xFF);
        return $this;
    }

    /** mov [base + disp8], r64 */
    public function movMemFromR(int $base, int $disp8, int $reg): self
    {
        $this->buf->byte($this->rex($reg, $base))->byte(0x89)
                  ->byte(0x40 | (($reg & 7) << 3) | ($base & 7))->byte($disp8 & 0xFF);
        return $this;
    }

    /** mov r64, [base + disp32] */
    public function movRFromMem32(int $reg, int $base, int $disp32): self
    {
        $this->buf->byte($this->rex($reg, $base))->byte(0x8B);
        if (($base & 7) === 4) {
            // RSP/R12 base requires the SIB byte (base=100, no index).
            $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x04)->byte(0x24)->i32($disp32);
        } else {
            $this->buf->byte(0x80 | (($reg & 7) << 3) | ($base & 7))->i32($disp32);
        }
        return $this;
    }

    /** mov r64, [base] (no displacement, mod=00) */
    public function movRFromMem0(int $reg, int $base): self
    {
        // mod=00 rm=base; special case base=RSP/R12 needs SIB
        if (($base & 7) === 4) {
            $this->buf->byte($this->rex($reg, $base))->byte(0x8B)
                      ->byte((($reg & 7) << 3) | 0x04)->byte(0x24);
        } else {
            $this->buf->byte($this->rex($reg, $base))->byte(0x8B)
                      ->byte((($reg & 7) << 3) | ($base & 7));
        }
        return $this;
    }

    /** mov byte [base + disp32], al (store the low byte of RAX) */
    public function movByteFromAl(int $base, int $disp32): self
    {
        // 88 /r with reg = AL(0); REX.B comes from base, REX.R must stay 0.
        $this->buf->byte($this->rex(0, $base, false))->byte(0x88)
                  ->byte(0x80 | ($base & 7))->i32($disp32);
        return $this;
    }

    /** mov byte [base + disp32], imm8 */
    public function movByteImm(int $base, int $disp32, int $imm8): self
    {
        // C6 /0 ib : MOV r/m8, imm8. reg field = 0 (the /0 opcode extension),
        // r/m = base, so REX.B comes from base and REX.R must be 0.
        $this->buf->byte($this->rex(0, $base, false))->byte(0xC6)
                  ->byte(0x80 | ($base & 7))->i32($disp32)->byte($imm8 & 0xFF);
        return $this;
    }

    /** mov [base + disp32], r64 */
    public function movMem32FromR(int $base, int $disp32, int $reg): self
    {
        $this->buf->byte($this->rex($reg, $base))->byte(0x89);
        if (($base & 7) === 4) {
            $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x04)->byte(0x24)->i32($disp32);
        } else {
            $this->buf->byte(0x80 | (($reg & 7) << 3) | ($base & 7))->i32($disp32);
        }
        return $this;
    }

    /** mov r32, [base + disp32] (zero-extends into the 64-bit register) */
    public function movR32FromMem32(int $reg, int $base, int $disp32): self
    {
        $this->buf->byte($this->rex($reg, $base, false))->byte(0x8B);
        if (($base & 7) === 4) {
            $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x04)->byte(0x24)->i32($disp32);
        } else {
            $this->buf->byte(0x80 | (($reg & 7) << 3) | ($base & 7))->i32($disp32);
        }
        return $this;
    }

    /** mov dword [base + disp32], r32 */
    public function movMem32FromR32(int $base, int $disp32, int $reg): self
    {
        $this->buf->byte($this->rex($reg, $base, false))->byte(0x89);
        if (($base & 7) === 4) {
            $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x04)->byte(0x24)->i32($disp32);
        } else {
            $this->buf->byte(0x80 | (($reg & 7) << 3) | ($base & 7))->i32($disp32);
        }
        return $this;
    }

    /** mov [base], r64 (no displacement) */
    public function movMem0FromR(int $base, int $reg): self
    {
        if (($base & 7) === 4) {
            $this->buf->byte($this->rex($reg, $base))->byte(0x89)
                      ->byte((($reg & 7) << 3) | 0x04)->byte(0x24);
        } else {
            $this->buf->byte($this->rex($reg, $base))->byte(0x89)
                      ->byte((($reg & 7) << 3) | ($base & 7));
        }
        return $this;
    }

    /** mov r64, [base + index*scale + disp32] (SIB), scale in {1,2,4,8} */
    public function movRScaled(int $reg, int $base, int $index, int $scale, int $disp32): self
    {
        $ss = [1 => 0, 2 => 1, 4 => 2, 8 => 3][$scale];
        $this->buf->byte($this->rex($reg, $base, true, ($index >> 3) & 1))->byte(0x8B);
        // mod=10, reg, rm=100 (SIB)
        $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x04);
        $this->buf->byte(($ss << 6) | (($index & 7) << 3) | ($base & 7))->i32($disp32);
        return $this;
    }

    /** mov r64, [base + index*scale] (SIB, mod=00) */
    public function movRScaled0(int $reg, int $base, int $index, int $scale): self
    {
        $ss = [1 => 0, 2 => 1, 4 => 2, 8 => 3][$scale];
        $this->buf->byte($this->rex($reg, $base, true, ($index >> 3) & 1))->byte(0x8B);
        $this->buf->byte((($reg & 7) << 3) | 0x04);
        $this->buf->byte(($ss << 6) | (($index & 7) << 3) | ($base & 7));
        return $this;
    }

    /** mov r64, [rbp + disp32] */
    public function movRFromBp(int $reg, int $disp32): self
    {
        $this->buf->byte($this->rex($reg, self::RBP))->byte(0x8B);
        // mod=10, reg, rm=101
        $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x05)->i32($disp32);
        return $this;
    }

    /** mov [rbp + disp32], r64 */
    public function movToBp(int $disp32, int $reg): self
    {
        $this->buf->byte($this->rex($reg, self::RBP))->byte(0x89);
        $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x05)->i32($disp32);
        return $this;
    }

    /** mov r64, [rsp + disp8]  (disp must fit signed 8-bit) */
    public function movRFromRsp(int $reg, int $disp8): self
    {
        $this->buf->byte($this->rex($reg, self::RSP))->byte(0x8B);
        // mod=01, reg, rm=100 (SIB follows), SIB base=rsp
        $this->buf->byte(0x40 | (($reg & 7) << 3) | 0x04)->byte(0x24)->byte($disp8 & 0xFF);
        return $this;
    }

    /** mov [rsp + disp8], r64 */
    public function movToRsp(int $disp8, int $reg): self
    {
        $this->buf->byte($this->rex($reg, self::RSP))->byte(0x89);
        $this->buf->byte(0x40 | (($reg & 7) << 3) | 0x04)->byte(0x24)->byte($disp8 & 0xFF);
        return $this;
    }

    /** mov [rsp + disp32], r64 (no 8-bit displacement limit) */
    public function movToRsp32(int $disp32, int $reg): self
    {
        $this->buf->byte($this->rex($reg, self::RSP))->byte(0x89);
        $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x04)->byte(0x24)->i32($disp32);
        return $this;
    }

    /** mov r64, [rsp + disp32] (no 8-bit displacement limit) */
    public function movRFromRsp32(int $reg, int $disp32): self
    {
        $this->buf->byte($this->rex($reg, self::RSP))->byte(0x8B);
        $this->buf->byte(0x80 | (($reg & 7) << 3) | 0x04)->byte(0x24)->i32($disp32);
        return $this;
    }

    // ---------------------------------------------------------------------
    // Arithmetic / logic (register-register)
    // ---------------------------------------------------------------------

    /**
     * Emit a two-operand ALU op with the result written to $dst.
     * We deliberately use the "r/m <- r" opcode forms (01,29,31,09,21,39)
     * because ModRM puts $src in reg and $dst in r/m. Using the "r <- r/m"
     * forms (03,2B,...) would write the result into $src instead.
     */
    private function arithRR(int $opcode, int $dst, int $src): self
    {
        $this->buf->byte($this->rex($src, $dst))->byte($opcode)->byte($this->modrmReg($src, $dst));
        return $this;
    }

    public function addRR(int $dst, int $src): self { return $this->arithRR(0x01, $dst, $src); } // add r/m,r
    public function subRR(int $dst, int $src): self { return $this->arithRR(0x29, $dst, $src); } // sub r/m,r
    public function imulRR(int $dst, int $src): self
    {
        // imul r64, r/m64 : reg is destination, r/m is source -> swap operands.
        $this->buf->byte($this->rex($dst, $src))->byte(0x0F)->byte(0xAF)->byte($this->modrmReg($dst, $src));
        return $this;
    }
    /** bsr r64, r/m64 (bit scan reverse; dst = highest set bit index of src) */
    public function bsrRR(int $dst, int $src): self
    {
        $this->buf->byte($this->rex($dst, $src))->byte(0x0F)->byte(0xBD)->byte($this->modrmReg($dst, $src));
        return $this;
    }
    public function cmpRR(int $dst, int $src): self { return $this->arithRR(0x39, $dst, $src); } // cmp r/m,r
    public function xorRR(int $dst, int $src): self { return $this->arithRR(0x31, $dst, $src); } // xor r/m,r
    public function orRR(int $dst, int $src): self  { return $this->arithRR(0x09, $dst, $src); } // or r/m,r
    public function andRR(int $dst, int $src): self { return $this->arithRR(0x21, $dst, $src); } // and r/m,r

    /** xor r64, r64 (zero a register) */
    public function zero(int $reg): self
    {
        $this->buf->byte($this->rex($reg, $reg))->byte(0x33)->byte($this->modrmReg($reg, $reg));
        return $this;
    }

    /** add r64, imm32 (sign-extended) */
    public function addImm(int $reg, int $imm32): self
    {
        // Group-1 opcode extension occupies ModRM.reg; REX.R must be clear.
        $this->buf->byte(0x48 | (($reg >> 3) & 1))->byte(0x81)->byte(0xC0 | ($reg & 7))->i32($imm32);
        return $this;
    }

    /** sub r64, imm32 */
    public function subImm(int $reg, int $imm32): self
    {
        // Group-1 opcode extension occupies ModRM.reg; REX.R must be clear.
        $this->buf->byte(0x48 | (($reg >> 3) & 1))->byte(0x81)->byte(0xE8 | ($reg & 7))->i32($imm32);
        return $this;
    }

    /** cmp r64, imm32 */
    public function cmpImm(int $reg, int $imm32): self
    {
        // Group-1 opcode extension /7 occupies the ModRM reg field. REX.R
        // must remain clear; only REX.B extends the r/m register operand.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0x81)->byte(0xF8 | ($reg & 7))->i32($imm32);
        return $this;
    }

    /** shl r64, cl */
    public function shlCL(int $reg): self
    {
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xD3)->byte(0xE0 | ($reg & 7));
        return $this;
    }

    /** sar r64, cl (arithmetic right shift, sign-preserving) */
    public function sarCL(int $reg): self
    {
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xD3)->byte(0xF8 | ($reg & 7));
        return $this;
    }

    /** shr r64, cl (logical right shift) */
    public function shrCL(int $reg): self
    {
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xD3)->byte(0xE8 | ($reg & 7));
        return $this;
    }

    /** sar r64, imm8 (arithmetic right shift) */
    public function sarImm(int $reg, int $imm8): self
    {
        // Group-2 opcode extension /7 occupies ModRM.reg; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xC1)->byte(0xF8 | ($reg & 7))->byte($imm8 & 0xFF);
        return $this;
    }

    /** shl r64, imm8 */
    public function shlImm(int $reg, int $imm8): self
    {
        // Group-2 opcode extension /4 occupies ModRM.reg; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xC1)->byte(0xE0 | ($reg & 7))->byte($imm8 & 0xFF);
        return $this;
    }

    /** shr r64, imm8 (logical right shift) */
    public function shrImm(int $reg, int $imm8): self
    {
        // Group-2 opcode extension /5 occupies ModRM.reg; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xC1)->byte(0xE8 | ($reg & 7))->byte($imm8 & 0xFF);
        return $this;
    }

    /** or r64, imm32 (sign-extended) */
    public function orImm(int $reg, int $imm32): self
    {
        // Group-1 opcode extension occupies ModRM.reg; REX.R must be clear.
        $this->buf->byte(0x48 | (($reg >> 3) & 1))->byte(0x81)->byte(0xC8 | ($reg & 7))->i32($imm32);
        return $this;
    }

    /** and r64, imm32 */
    public function andImm(int $reg, int $imm32): self
    {
        // Group-1 opcode extension occupies ModRM.reg; REX.R must be clear.
        $this->buf->byte(0x48 | (($reg >> 3) & 1))->byte(0x81)->byte(0xE0 | ($reg & 7))->i32($imm32);
        return $this;
    }

    /** movzx eax, byte ptr [label] — load one byte from a data label */
    public function movzxByteRip(string $label): self
    {
        $this->buf->byte(0x0F)->byte(0xB6)->byte(0x05);
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    /** test r64, r64 */
    public function testRR(int $a, int $b): self
    {
        $this->buf->byte($this->rex($b, $a))->byte(0x85)->byte($this->modrmReg($b, $a));
        return $this;
    }

    /** setcc al (cc byte pushed directly, e.g. 0x94 = sete) */
    public function setccAL(int $cc): self
    {
        $this->buf->byte(0x0F)->byte($cc)->byte(0xC0);
        return $this;
    }

    /** movzx r64, al */
    public function movzxRAXfromAL(): self
    {
        $this->buf->byte(0x48)->byte(0x0F)->byte(0xB6)->byte(0xC0);
        return $this;
    }

    /** dec r64 (FF /1) */
    public function dec(int $reg): self
    {
        // FF /1 uses ModRM.reg as an opcode extension; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xFF)->byte(0xC8 | ($reg & 7));
        return $this;
    }

    /** mov byte [base], dl   (88 /r : r/m8 <- r8, reg=DL=2) */
    public function movByteFromDL(int $base): self
    {
        $rex = 0x40 | (($base >> 3) & 1);
        $this->buf->byte($rex)->byte(0x88)->byte((2 << 3) | ($base & 7));
        return $this;
    }

    /** movzx r64, byte [base + disp32]  (REX.W 0F B6 /r) */
    public function movzxByteFromMem(int $reg, int $base, int $disp32 = 0): self
    {
        // REX = 0100 W R X B ; R from reg, B from base.
        $rex = 0x48 | ((($reg >> 3) & 1) << 2) | (($base >> 3) & 1);
        $this->buf->byte($rex)->byte(0x0F)->byte(0xB6)
                  ->byte(0x80 | (($reg & 7) << 3) | ($base & 7))->i32($disp32);
        return $this;
    }

    /** neg r64 */
    public function neg(int $reg): self
    {
        // F7 /3 uses ModRM.reg as an opcode extension; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xF7)->byte(0xD8 | ($reg & 7));
        return $this;
    }

    /** not r64 */
    public function not(int $reg): self
    {
        // F7 /2 uses ModRM.reg as an opcode extension; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xF7)->byte(0xD0 | ($reg & 7));
        return $this;
    }

    // ---------------------------------------------------------------------
    // idiv (signed divide edx:eax / r/m), cqo to sign-extend
    // ---------------------------------------------------------------------

    /** cqo: sign-extend RAX into RDX */
    public function cqo(): self
    {
        $this->buf->byte(0x48)->byte(0x99);
        return $this;
    }

    /** idiv r64 (signed divide RDX:RAX by reg) */
    public function idiv(int $reg): self
    {
        // F7 /7 uses ModRM.reg as an opcode extension; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xF7)->byte(0xF8 | ($reg & 7));
        return $this;
    }

    /** div r64 (unsigned divide RDX:RAX by reg) */
    public function div(int $reg): self
    {
        // F7 /6 uses ModRM.reg as an opcode extension; REX.R must be clear.
        $rex = 0x48 | (($reg >> 3) & 1);
        $this->buf->byte($rex)->byte(0xF7)->byte(0xF0 | ($reg & 7));
        return $this;
    }

    // ---------------------------------------------------------------------
    // SSE2 scalar double instructions (xmm registers 0..15)
    // ---------------------------------------------------------------------

    const XMM0 = 0; const XMM1 = 1; const XMM2 = 2; const XMM3 = 3;
    const XMM4 = 4; const XMM5 = 5; const XMM6 = 6; const XMM7 = 7;

    /** Common REX prefix for an SSE instruction (returns null when unnecessary). */
    private function sseRex(int $reg, int $rm, bool $w = false): ?int
    {
        $r = ($reg >> 3) & 1;
        $b = ($rm >> 3) & 1;
        if (!$w && $r === 0 && $b === 0) return null;
        return 0x40 | ($w ? 8 : 0) | ($r << 2) | $b;
    }

    /** Emit prefix + optional REX + 0F opcode + ModRM for xmm,xmm instructions. */
    private function sseXmmXmm(int $prefix, int $opcode, int $dst, int $src): self
    {
        $this->buf->byte($prefix);
        $rex = $this->sseRex($dst, $src);
        if ($rex !== null) $this->buf->byte($rex);
        $this->buf->byte(0x0F)->byte($opcode)
                  ->byte(0xC0 | (($dst & 7) << 3) | ($src & 7));
        return $this;
    }

    /** movq xmm, r64 (66 REX.W 0F 6E /r) */
    public function movqXmmFromR(int $xmm, int $gpr): self
    {
        $this->buf->byte(0x66);
        $rex = 0x48 | ((($xmm >> 3) & 1) << 2) | (($gpr >> 3) & 1);
        $this->buf->byte($rex)->byte(0x0F)->byte(0x6E)
                  ->byte(0xC0 | (($xmm & 7) << 3) | ($gpr & 7));
        return $this;
    }

    /** movq r64, xmm (66 REX.W 0F 7E /r) */
    public function movqRFromXmm(int $gpr, int $xmm): self
    {
        $this->buf->byte(0x66);
        $rex = 0x48 | ((($xmm >> 3) & 1) << 2) | (($gpr >> 3) & 1);
        $this->buf->byte($rex)->byte(0x0F)->byte(0x7E)
                  ->byte(0xC0 | (($xmm & 7) << 3) | ($gpr & 7));
        return $this;
    }

    /** movsd xmm_dst, xmm_src (F2 0F 10 /r) */
    public function movsdXmmXmm(int $dst, int $src): self
    {
        return $this->sseXmmXmm(0xF2, 0x10, $dst, $src);
    }

    /** movsd xmm, [rip + disp32] (F2 0F 10 /r, mod=00 rm=101) */
    public function movsdXmmFromRip(int $xmm, string $label): self
    {
        $this->buf->byte(0xF2);
        $rex = $this->sseRex($xmm, 0);
        if ($rex !== null) $this->buf->byte($rex);
        $this->buf->byte(0x0F)->byte(0x10)
                  ->byte((($xmm & 7) << 3) | 0x05);
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    /** addsd xmm_dst, xmm_src */
    public function addsd(int $dst, int $src): self
    {
        return $this->sseXmmXmm(0xF2, 0x58, $dst, $src);
    }

    /** subsd xmm_dst, xmm_src */
    public function subsd(int $dst, int $src): self
    {
        return $this->sseXmmXmm(0xF2, 0x5C, $dst, $src);
    }

    /** mulsd xmm_dst, xmm_src */
    public function mulsd(int $dst, int $src): self
    {
        return $this->sseXmmXmm(0xF2, 0x59, $dst, $src);
    }

    /** divsd xmm_dst, xmm_src */
    public function divsd(int $dst, int $src): self
    {
        return $this->sseXmmXmm(0xF2, 0x5E, $dst, $src);
    }

    /** sqrtsd xmm_dst, xmm_src */
    public function sqrtsd(int $dst, int $src): self
    {
        return $this->sseXmmXmm(0xF2, 0x51, $dst, $src);
    }

    /** xorpd xmm_dst, xmm_src */
    public function xorpd(int $dst, int $src): self
    {
        return $this->sseXmmXmm(0x66, 0x57, $dst, $src);
    }

    /** ucomisd xmm_a, xmm_b: sets ZF/PF/CF from unordered ordered compare. */
    public function ucomisd(int $a, int $b): self
    {
        return $this->sseXmmXmm(0x66, 0x2E, $a, $b);
    }

    /** comisd xmm_a, xmm_b (signals on NaN) */
    public function comisd(int $a, int $b): self
    {
        return $this->sseXmmXmm(0x66, 0x2F, $a, $b);
    }

    /** cvtsi2sd xmm, r64 (F2 REX.W 0F 2A /r) */
    public function cvtsi2sd(int $xmm, int $gpr): self
    {
        $this->buf->byte(0xF2);
        $rex = 0x48 | ((($xmm >> 3) & 1) << 2) | (($gpr >> 3) & 1);
        $this->buf->byte($rex)->byte(0x0F)->byte(0x2A)
                  ->byte(0xC0 | (($xmm & 7) << 3) | ($gpr & 7));
        return $this;
    }

    /** cvttsd2si r64, xmm (F2 REX.W 0F 2C /r) */
    public function cvttsd2si(int $gpr, int $xmm): self
    {
        $this->buf->byte(0xF2);
        $rex = 0x48 | ((($gpr >> 3) & 1) << 2) | (($xmm >> 3) & 1);
        $this->buf->byte($rex)->byte(0x0F)->byte(0x2C)
                  ->byte(0xC0 | (($gpr & 7) << 3) | ($xmm & 7));
        return $this;
    }

    // ---------------------------------------------------------------------
    // push / pop
    // ---------------------------------------------------------------------

    public function push(int $reg): self
    {
        if ($reg >= 8) {
            $this->buf->byte(0x41)->byte(0x50 + ($reg - 8));
        } else {
            $this->buf->byte(0x50 + $reg);
        }
        return $this;
    }

    public function pop(int $reg): self
    {
        if ($reg >= 8) {
            $this->buf->byte(0x41)->byte(0x58 + ($reg - 8));
        } else {
            $this->buf->byte(0x58 + $reg);
        }
        return $this;
    }

    // ---------------------------------------------------------------------
    // Control flow
    // ---------------------------------------------------------------------

    private function emitNearJcc(int $cc, string $label): self
    {
        // 0F 8x cd
        $this->buf->byte(0x0F)->byte(0x80 + $cc);
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    public function jmp(string $label): self
    {
        $this->buf->byte(0xE9);
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    public function jo(string $l): self  { return $this->emitNearJcc(0x0, $l); }  // OF=1
    public function je(string $l): self  { return $this->emitNearJcc(0x4, $l); }  // ZF=1
    public function jne(string $l): self { return $this->emitNearJcc(0x5, $l); }  // ZF=0
    public function jl(string $l): self  { return $this->emitNearJcc(0xC, $l); }  // SF!=OF
    public function jle(string $l): self { return $this->emitNearJcc(0xE, $l); }  // ZF or SF!=OF
    public function jg(string $l): self  { return $this->emitNearJcc(0xF, $l); }  // ZF=0 and SF=OF
    public function jge(string $l): self { return $this->emitNearJcc(0xD, $l); }  // SF=OF
    public function jb(string $l): self  { return $this->emitNearJcc(0x2, $l); }  // CF=1 (unsigned <)
    public function jae(string $l): self { return $this->emitNearJcc(0x3, $l); }  // CF=0 (unsigned >=)
    public function jbe(string $l): self { return $this->emitNearJcc(0x6, $l); }  // CF=1 or ZF=1
    public function ja(string $l): self  { return $this->emitNearJcc(0x7, $l); }  // CF=0,ZF=0
    public function jp(string $l): self  { return $this->emitNearJcc(0xA, $l); }  // PF=1 (unordered)
    public function jnp(string $l): self { return $this->emitNearJcc(0xB, $l); }  // PF=0 (ordered)

    /** call rel32 to an internal label */
    public function call(string $label): self
    {
        $this->buf->byte(0xE8);
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    /** call [rip + disp32] — used to call through an IAT slot (PE imports) */
    public function callIndirectRip(string $label): self
    {
        $this->buf->byte(0xFF)->byte(0x15);
        $dispOffset = $this->buf->offset();
        $this->buf->i32(0);
        $this->fixupNames[] = $label;
        $this->fixupOffsets[] = $dispOffset;
        return $this;
    }

    /** call qword ptr [reg + disp8]  (FF /2, mod=01) */
    public function callMem(int $base, int $disp8 = 0): self
    {
        // REX.W with B from base; reg field = 2 (call /2).
        $this->buf->byte($this->rex(2, $base))->byte(0xFF)
                  ->byte(0x40 | (2 << 3) | ($base & 7))->byte($disp8 & 0xFF);
        return $this;
    }

    /** call r/m64 through a register: call reg (FF /2, mod=11) */
    public function callReg(int $reg): self
    {
        $this->buf->byte($this->rex(2, $reg))->byte(0xFF)
                  ->byte(0xC0 | (2 << 3) | ($reg & 7));
        return $this;
    }

    /** jmp r/m64 through a register: jmp reg (FF /4, mod=11) */
    public function jmpReg(int $reg): self
    {
        $this->buf->byte($this->rex(4, $reg))->byte(0xFF)
                  ->byte(0xC0 | (4 << 3) | ($reg & 7));
        return $this;
    }

    public function ret(): self
    {
        $this->buf->byte(0xC3);
        return $this;
    }

    public function int3(): self
    {
        $this->buf->byte(0xCC);
        return $this;
    }

    // ---------------------------------------------------------------------
    // Linux syscall: syscall instruction = 0F 05, args in RDI,RSI,RDX,...
    // ---------------------------------------------------------------------

    public function syscall(): self
    {
        $this->buf->byte(0x0F)->byte(0x05);
        return $this;
    }

    // ---------------------------------------------------------------------
    // Raw bytes (escape hatch)
    // ---------------------------------------------------------------------

    public function raw(string $bytes): self
    {
        $this->buf->append($bytes);
        return $this;
    }

    public function byte(int $b): self
    {
        $this->buf->byte($b);
        return $this;
    }

    // ---------------------------------------------------------------------
    // Linking
    // ---------------------------------------------------------------------

    /**
     * Resolve all label fixups using RVA (virtual address) arithmetic.
     *
     *   disp32 = targetRva - (codeBaseRva + dispFieldOffset + 4)
     *
     * Internal labels live in the code section, so their RVA is
     * codeBaseRva + localOffset. External targets (e.g. IAT slots, string
     * literals) are supplied via $rvaOverrides with absolute RVAs.
     *
     * @param int                $codeBaseRva  RVA where this code buffer is placed
     * @param array<string,int>  $rvaOverrides absolute RVA for named external targets
     */
    /**
     * djb2-style string hash used by the fixup lookup index.
     */
    private static function hashKey(string $s): int
    {
        $h = 5381;
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            $h = (($h * 33) + ord($s[$i])) & 0x3FFFFFFF;
        }
        return $h;
    }

    /**
     * Resolve all label fixups using RVA (virtual address) arithmetic.
     *
     *   disp32 = targetRva - (codeBaseRva + dispFieldOffset + 4)
     *
     * Internal labels live in the code section, so their RVA is
     * codeBaseRva + localOffset. External targets (e.g. IAT slots, string
     * literals) are supplied via $rvaOverrides, or as two parallel lists
     * $dataNames/$dataOffsets (label => dataBaseRva + offset) which avoids
     * building a big string-keyed map in native code.
     *
     * @param int                $codeBaseRva  RVA where this code buffer is placed
     * @param array<string,int>  $rvaOverrides absolute RVA for named external targets
     * @param array<int,string>  $dataNames    data label names (parallel to $dataOffsets)
     * @param array<int,int>     $dataOffsets  data label offsets
     * @param int                $dataBaseRva  RVA of the data section
     */
    public function link(int $codeBaseRva, array $rvaOverrides = [], array $dataNames = [], array $dataOffsets = [], int $dataBaseRva = 0): self
    {
        // Data labels are parallel vectors. Reject a malformed pair before building
        // the temporary lookup table; otherwise an absent offset is silently read
        // as null and can produce a plausible but invalid relocation.
        if (count($dataNames) !== count($dataOffsets)) {
            throw new \InvalidArgumentException('X64::link dataNames and dataOffsets must have equal lengths');
        }
        // Build a flat open-addressing index over external overrides and
        // data labels. Internal labels already have a persistent index and are
        // checked as a fallback, avoiding a second copy of every code label.
        // Data entries replace same-name override entries, preserving the
        // established insertion precedence.
        $keys = [];
        $vals = [];
        $count = 0;
        $dataCount = count($dataNames);
        // Internal labels already have a persistent index on this assembler.
        // Keep the temporary link index limited to external overrides/data.
        $total = count($rvaOverrides) + $dataCount;
        $cap = 64;
        while ($cap < $total * 2 + 16) {
            $cap = $cap + $cap;
        }
        $slots = array_fill(0, $cap, 0);
        $mask = $cap - 1;
        foreach ($rvaOverrides as $name => $rva) {
            $h = self::hashKey($name) & $mask;
            while ($slots[$h] !== 0) {
                $h = ($h + 1) & $mask;
            }
            $keys[] = $name;
            $vals[] = $rva;
            $count++;
            $slots[$h] = $count;
        }
        for ($j = 0; $j < $dataCount; $j++) {
            $name = $dataNames[$j];
            $rva = $dataBaseRva + $dataOffsets[$j];
            $h = self::hashKey($name) & $mask;
            while (true) {
                $si = $slots[$h];
                if ($si === 0) {
                    $keys[] = $name;
                    $vals[] = $rva;
                    $count++;
                    $slots[$h] = $count;
                    break;
                }
                if ($keys[$si - 1] === $name) {
                    $vals[$si - 1] = $rva;
                    break;
                }
                $h = ($h + 1) & $mask;
            }
        }
        $fixupCount = count($this->fixupNames);
        for ($fixupIndex = 0; $fixupIndex < $fixupCount; $fixupIndex++) {
            $name = $this->fixupNames[$fixupIndex];
            $h = self::hashKey($name) & $mask;
            $targetRva = -1;
            while (true) {
                $si = $slots[$h];
                if ($si === 0) {
                    break;
                }
                $k = $keys[$si - 1];
                if ($k === $name) {
                    $targetRva = $vals[$si - 1];
                    break;
                }
                $h = ($h + 1) & $mask;
            }
            if ($targetRva < 0) {
                $labelOffset = $this->labelOffset($name);
                if ($labelOffset < 0) {
                    throw new \RuntimeException("Unresolved label: {$name}");
                }
                $targetRva = $codeBaseRva + $labelOffset;
            }
            $at = $this->fixupOffsets[$fixupIndex];
            $disp = $targetRva - ($codeBaseRva + $at + 4);
            $this->buf->patchI32($at, $disp);
        }
        return $this;
    }

    public function code(): string
    {
        return $this->buf->raw();
    }

    public function labelCount(): int
    {
        return count($this->labelNames);
    }

    /** @return array<string,int> */
    public function labels(): array
    {
        // Plain name => offset map for host-side callers (bin/aot, tests).
        // Native code must use labelOffset(): assembling/writing this map is
        // O(n^2) in the AOT runtime.
        $out = [];
        $n = count($this->labelNames);
        for ($i = 0; $i < $n; $i++) {
            $out[$this->labelNames[$i]] = $this->labelOffsets[$i];
        }
        return $out;
    }
}
