-- Protected shared specification helpers for `gatehouse_verified_kernels`.
-- Included in `Model.lean` and hash-pinned by `formal-contract.toml` and host
-- baseline verification so candidate proofs cannot redefine or weaken shared
-- specification definitions.

section SpecHelpers

open gatehouse_verified_kernels

/-- Exact mathematical ordering of two natural numbers. -/
def natCmpOrder (x y : Nat) : comparison.CmpOrder :=
  if x < y then comparison.CmpOrder.Less
  else if x > y then comparison.CmpOrder.Greater
  else comparison.CmpOrder.Equal

/-- Flipping a total ordering swaps `Less` and `Greater`. -/
def flipCmpOrder : comparison.CmpOrder → comparison.CmpOrder
  | comparison.CmpOrder.Less => comparison.CmpOrder.Greater
  | comparison.CmpOrder.Equal => comparison.CmpOrder.Equal
  | comparison.CmpOrder.Greater => comparison.CmpOrder.Less

end SpecHelpers
