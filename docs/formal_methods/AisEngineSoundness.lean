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

def r159InvariantsGate (cniAllowed embedNorm hermeticCanary postDeduct cohortOk customInputs arxiv3s ocisPersistent : Bool) : Bool :=
  cniAllowed && embedNorm && hermeticCanary && postDeduct && cohortOk && customInputs && arxiv3s && ocisPersistent

theorem r159_all_invariants_required_for_pass :
    r159InvariantsGate true true true true true true true true = true ∧
    r159InvariantsGate false true true true true true true true = false ∧
    r159InvariantsGate true true true false true true true true = false := by
  decide

#print axioms r159_all_invariants_required_for_pass

def r160InvariantsGate (jailOk visitorDayOk rfc8601Ok chassisOk singleImapOk : Bool) : Bool :=
  jailOk && visitorDayOk && rfc8601Ok && chassisOk && singleImapOk

theorem r160_all_invariants_required_for_pass :
    r160InvariantsGate true true true true true = true ∧
    r160InvariantsGate false true true true true = false ∧
    r160InvariantsGate true false true true true = false ∧
    r160InvariantsGate true true false true true = false := by
  decide

#print axioms r160_all_invariants_required_for_pass

def r161InvariantsGate (terminalDraftClaim gpuRetryAndHistory cliCargoPath : Bool) : Bool :=
  terminalDraftClaim && gpuRetryAndHistory && cliCargoPath

theorem r161_all_invariants_required_for_pass :
    r161InvariantsGate true true true = true ∧
    r161InvariantsGate false true true = false ∧
    r161InvariantsGate true false true = false ∧
    r161InvariantsGate true true false = false := by
  decide

#print axioms r161_all_invariants_required_for_pass

def r162InvariantsGate (capRoute seatTotal cleanGit auditDiff mailSent sqliteHardened : Bool) : Bool :=
  capRoute && seatTotal && cleanGit && auditDiff && mailSent && sqliteHardened

theorem r162_all_invariants_required_for_pass :
    r162InvariantsGate true true true true true true = true ∧
    r162InvariantsGate false true true true true true = false ∧
    r162InvariantsGate true true false true true true = false ∧
    r162InvariantsGate true true true true true false = false := by
  decide

#print axioms r162_all_invariants_required_for_pass

-- Wave-107 Theorem: Anchored File Rules Are Orthogonal Under Partial Fixtures
def anchoredRuleFires (hasAnchor violated : Bool) : Bool :=
  hasAnchor && violated

theorem anchored_file_rules_orthogonal_under_partial_fixtures (violated : Bool) :
    anchoredRuleFires false violated = false := by
  cases violated <;> decide

#print axioms anchored_file_rules_orthogonal_under_partial_fixtures

-- Wave-108 Theorem: Pigeonhole 4-Bar Flame Requires Idle SLA Headroom Denominator
theorem pigeonhole_four_bar_flame_requires_idle_headroom
    (w1 w2 w3 w4 : Nat) (hSum : w1 + w2 + w3 + w4 = 100) :
    max (max w1 w2) (max w3 w4) ≥ 25 := by
  omega

theorem idle_sla_headroom_prevents_false_p0_hotspot
    (activeUs idleUs : Nat) (hActive : activeUs ≤ 1000) (hTotal : activeUs + idleUs = 1000000) :
    (activeUs * 100) / (activeUs + idleUs) < 15 := by
  rw [hTotal]
  omega

#print axioms pigeonhole_four_bar_flame_requires_idle_headroom
#print axioms idle_sla_headroom_prevents_false_p0_hotspot

-- Wave-109 Theorem: Conjunction Completeness of Wave-109 Invariants
def w109Gate (leaseDigestOk nvdCacheOk wsLowCcnOk : Bool) : Bool :=
  leaseDigestOk && nvdCacheOk && wsLowCcnOk

theorem w109_invariants_gate_and_tier_soundness
    (a b c : Bool) (hOk : w109Gate a b c = true) :
    a = true ∧ b = true ∧ c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [w109Gate]

#print axioms w109_invariants_gate_and_tier_soundness

-- Wave-110 Theorem: Conjunction Completeness of Wave-110 Invariants
def w110Gate (vfSchmittOk walTieredOk k3sPgOk edgeCcnOk toolHealthOk : Bool) : Bool :=
  vfSchmittOk && walTieredOk && k3sPgOk && edgeCcnOk && toolHealthOk

theorem w110_invariants_gate_and_tier_soundness
    (a b c d e : Bool) (hOk : w110Gate a b c d e = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true ∧ e = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> simp_all [w110Gate]

#print axioms w110_invariants_gate_and_tier_soundness

-- Wave-111 Theorem: Conjunction Completeness of Wave-111 Invariants
def w111Gate (psiOk gcOk botOk govOk : Bool) : Bool :=
  psiOk && gcOk && botOk && govOk

theorem w111_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w111Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w111Gate]

#print axioms w111_invariants_gate_and_tier_soundness

-- Wave-112 Theorem: Conjunction Completeness of Wave-112 Invariants
def w112Gate (stonithOk audioOk : Bool) : Bool :=
  stonithOk && audioOk

theorem w112_invariants_gate_and_tier_soundness
    (a b : Bool) (hOk : w112Gate a b = true) :
    a = true ∧ b = true := by
  cases a <;> cases b <;> simp_all [w112Gate]

#print axioms w112_invariants_gate_and_tier_soundness

-- Wave-113 Theorem: Conjunction Completeness of Wave-113 Invariants
def w113Gate (containerdOk iotMacOk tfoOrconfOk wanRecoveryOk : Bool) : Bool :=
  containerdOk && iotMacOk && tfoOrconfOk && wanRecoveryOk

theorem w113_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w113Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w113Gate]

#print axioms w113_invariants_gate_and_tier_soundness

-- Wave-114 Theorem: Conjunction Completeness of Wave-114 Invariants
def w114Gate (psiFloorOk stonithCloudOk sys1CancelOk hostCfgOk : Bool) : Bool :=
  psiFloorOk && stonithCloudOk && sys1CancelOk && hostCfgOk

theorem w114_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w114Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w114Gate]

#print axioms w114_invariants_gate_and_tier_soundness

-- Wave-115 Theorem: Conjunction Completeness of Wave-115 Invariants
def w115Gate (fourPackMacOk routerGuard5001Ok asoundParityOk : Bool) : Bool :=
  fourPackMacOk && routerGuard5001Ok && asoundParityOk

theorem w115_invariants_gate_and_tier_soundness
    (a b c : Bool) (hOk : w115Gate a b c = true) :
    a = true ∧ b = true ∧ c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [w115Gate]

#print axioms w115_invariants_gate_and_tier_soundness

-- Wave-116 Theorem: Conjunction Completeness of Wave-116 Invariants
def w116Gate (semverOk singlePassOk nonEmptyOmOk : Bool) : Bool :=
  semverOk && singlePassOk && nonEmptyOmOk

theorem w116_invariants_gate_and_tier_soundness
    (a b c : Bool) (hOk : w116Gate a b c = true) :
    a = true ∧ b = true ∧ c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [w116Gate]

#print axioms w116_invariants_gate_and_tier_soundness

-- Wave-117 Theorem: Conjunction Completeness of Wave-117 Invariants
def w117Gate (aesAllowlistOk softGainOk bootWarmupOk : Bool) : Bool :=
  aesAllowlistOk && softGainOk && bootWarmupOk

theorem w117_invariants_gate_and_tier_soundness
    (a b c : Bool) (hOk : w117Gate a b c = true) :
    a = true ∧ b = true ∧ c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [w117Gate]

#print axioms w117_invariants_gate_and_tier_soundness

-- Wave-118 Theorem: Conjunction Completeness of Wave-118 Invariants
def w118Gate (rtxSystemOneMutexOk flipperIrRearmOk speakerNormalOnOk pgNullsFirstOk : Bool) : Bool :=
  rtxSystemOneMutexOk && flipperIrRearmOk && speakerNormalOnOk && pgNullsFirstOk

theorem w118_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w118Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w118Gate]

#print axioms w118_invariants_gate_and_tier_soundness

-- Wave-119 Theorem: Conjunction Completeness of Wave-119 Invariants
def w119Gate (pstQuietOk colorimetryOk stopFramedRgbOk lingerOk : Bool) : Bool :=
  pstQuietOk && colorimetryOk && stopFramedRgbOk && lingerOk

theorem w119_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w119Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w119Gate]

#print axioms w119_invariants_gate_and_tier_soundness

-- Wave-120/121 Theorem: Conjunction Completeness of Wave-120/121 Invariants
def w120Gate (blackwell0x75Ok officeHueOk edgeDoO1Ok pgPosReportOk agtSys1McpDelegOk : Bool) : Bool :=
  blackwell0x75Ok && officeHueOk && edgeDoO1Ok && pgPosReportOk && agtSys1McpDelegOk

theorem w120_invariants_gate_and_tier_soundness
    (a b c d e : Bool) (hOk : w120Gate a b c d e = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true ∧ e = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> simp_all [w120Gate]

#print axioms w120_invariants_gate_and_tier_soundness

-- Wave-122 Theorem: Conjunction Completeness of Wave-122 Invariants
def w122Gate (coldEnclaveEodOk toolHealthNoopOk multiManifestOk doCcnBoundOk : Bool) : Bool :=
  coldEnclaveEodOk && toolHealthNoopOk && multiManifestOk && doCcnBoundOk

theorem w122_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w122Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w122Gate]

#print axioms w122_invariants_gate_and_tier_soundness

-- Wave-123 Theorem: Conjunction Completeness of Wave-123 Invariants
def w123Gate (gzipOk routerCompOk gqlProjOk batchEmbedOk sablierReentrantOk : Bool) : Bool :=
  gzipOk && routerCompOk && gqlProjOk && batchEmbedOk && sablierReentrantOk

theorem w123_invariants_gate_and_tier_soundness
    (a b c d e : Bool) (hOk : w123Gate a b c d e = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true ∧ e = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> simp_all [w123Gate]

#print axioms w123_invariants_gate_and_tier_soundness

-- Wave-125 Theorem: Conjunction Completeness & BREACH Partition of Wave-125 Invariants
def w125Gate (universalRouterGzipOk breachGuardOk apolloProjOk stepJournalWalOk pgCascadeTtlOk traefikCompressOk : Bool) : Bool :=
  universalRouterGzipOk && breachGuardOk && apolloProjOk && stepJournalWalOk && pgCascadeTtlOk && traefikCompressOk

theorem w125_invariants_gate_and_tier_soundness
    (a b c d e f : Bool) (hOk : w125Gate a b c d e f = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true ∧ e = true ∧ f = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> simp_all [w125Gate]

#print axioms w125_invariants_gate_and_tier_soundness

-- Wave-126 Theorem: Conjunction Completeness of Wave-126 Invariants
def w126Gate (staggeredHedgeOk geminiSpendIdxOk agentStoreWalOk finopsCounterweightOk ontologyFreshOk : Bool) : Bool :=
  staggeredHedgeOk && geminiSpendIdxOk && agentStoreWalOk && finopsCounterweightOk && ontologyFreshOk

theorem w126_invariants_gate_and_tier_soundness
    (a b c d e : Bool) (hOk : w126Gate a b c d e = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true ∧ e = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> simp_all [w126Gate]

#print axioms w126_invariants_gate_and_tier_soundness

-- Wave-127 Theorem: Conjunction Completeness of Wave-127 Invariants
def w127Gate (xBearerCanonOk traefikMeetApiCompressOk kubepodsSoftReclaimOk paidCfFastDrainOk : Bool) : Bool :=
  xBearerCanonOk && traefikMeetApiCompressOk && kubepodsSoftReclaimOk && paidCfFastDrainOk

theorem w127_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w127Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w127Gate]

#print axioms w127_invariants_gate_and_tier_soundness

-- Wave-128 Theorem: Conjunction Completeness of Wave-128 Invariants
def w128Gate (meetAuthOk autocodeFrontierRiceOk ocisDocHygieneOk teamPortalIsoOk pgDocumensoPruneOk : Bool) : Bool :=
  meetAuthOk && autocodeFrontierRiceOk && ocisDocHygieneOk && teamPortalIsoOk && pgDocumensoPruneOk

theorem w128_invariants_gate_and_tier_soundness
    (a b c d e : Bool) (hOk : w128Gate a b c d e = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true ∧ e = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> simp_all [w128Gate]

#print axioms w128_invariants_gate_and_tier_soundness

-- Wave-129 Theorem: Conjunction Completeness of Wave-129 Invariants
def w129Gate (mediaDocEnvOk custodyPlaneOk vlmMmapCniOk cfRouteSyncOk : Bool) : Bool :=
  mediaDocEnvOk && custodyPlaneOk && vlmMmapCniOk && cfRouteSyncOk

theorem w129_invariants_gate_and_tier_soundness
    (a b c d : Bool) (hOk : w129Gate a b c d = true) :
    a = true ∧ b = true ∧ c = true ∧ d = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp_all [w129Gate]

#print axioms w129_invariants_gate_and_tier_soundness

end AisEngineSoundness
