namespace AisEngineSoundness

inductive PalletKind where
  | core | sovereignSrv | freshCredit | research | agents
  deriving DecidableEq, Repr

structure CompiledFeatures where
  srv : Bool
  fc : Bool
  res : Bool
  ag : Bool
  deriving DecidableEq, Repr

def isCompiledIn (f : CompiledFeatures) : PalletKind -> Bool
  | .core => true
  | .sovereignSrv => f.srv
  | .freshCredit => f.fc
  | .research => f.res
  | .agents => f.ag

def activePallets (f : CompiledFeatures) (req : List PalletKind) : List PalletKind :=
  .core :: req.filter (isCompiledIn f)

theorem core_only_features_excludes_commercial (req : List PalletKind) :
    .freshCredit ∉ activePallets ⟨false, false, false, false⟩ req ∧
    .sovereignSrv ∉ activePallets ⟨false, false, false, false⟩ req := by
  simp [activePallets, isCompiledIn, List.mem_filter]

def convergeSignals (preserved live : List Nat) : List Nat :=
  preserved ++ live.filter (fun x => !preserved.contains x)

theorem converge_idempotent (p l : List Nat) :
    convergeSignals (convergeSignals p l) l = convergeSignals p l := by
  dsimp [convergeSignals]
  rw [List.append_assoc]
  have hnil : l.filter (fun x => !(p ++ l.filter (fun y => !p.contains y)).contains x) = [] := by
    rw [List.filter_eq_nil_iff]
    intro a ha
    by_cases hp : a ∈ p <;> simp [ha, hp]
  rw [hnil, List.append_nil]

def verifyPowerGate (rulesEdited holdoutEdited : Bool) (tp total fp : Nat) : Bool :=
  !(rulesEdited && holdoutEdited) && fp == 0 && tp == total

theorem holdout_lock_blocks_coadaptation (tp total fp : Nat) :
    verifyPowerGate true true tp total fp = false := by
  simp [verifyPowerGate]

#print axioms core_only_features_excludes_commercial
#print axioms converge_idempotent
#print axioms holdout_lock_blocks_coadaptation
end AisEngineSoundness
