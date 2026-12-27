import Std

-- Standalone Lean 4.36.0 runtime prelude for cargo-hax (Aeneas) extracted
-- GateHouse decision kernels. Uses only pure Lean 4 standard library types
-- and models checked `u128` multiplication faithfully as a fallible `RustM`
-- operation so Lean proofs establish overflow-freedom in addition to functional
-- correctness.

abbrev Std.U32 := UInt32
abbrev Std.U64 := UInt64
abbrev Std.I64 := Int64
abbrev Std.U128 := BitVec 128

syntax:max num "#u32" : term
syntax:max num "#u64" : term
syntax:max num "#i64" : term
syntax:max num "#u128" : term

macro_rules
  | `($n:num#u32) => `(UInt32.ofNat $n)
  | `($n:num#u64) => `(UInt64.ofNat $n)
  | `($n:num#i64) => `(Int64.ofInt $n)
  | `($n:num#u128) => `(BitVec.ofNat 128 $n)

abbrev RustM := Except Unit

def ok {α : Type} (x : α) : RustM α := .ok x
def lift {α : Type} (x : α) : RustM α := .ok x

inductive UScalarTy where
  | U128 : UScalarTy

def UScalar.cast : UScalarTy → Std.U64 → Std.U128
  | .U128, x => BitVec.ofNat 128 x.toNat

/-- Checked `u128` multiplication matching Rust's overflow-checked semantics. -/
instance : HMul Std.U128 Std.U128 (RustM Std.U128) where
  hMul a b :=
    if a.toNat * b.toNat < 2 ^ 128 then
      .ok (BitVec.ofNat 128 (a.toNat * b.toNat))
    else
      .error ()

namespace core.option
inductive Option (α : Type) where
  | None : Option α
  | Some : α → Option α
  deriving DecidableEq
end core.option
