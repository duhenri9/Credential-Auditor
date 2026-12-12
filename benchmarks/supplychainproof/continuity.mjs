// SupplyChainProof feasibility slice: continuity checks over already authenticated receipts.
// This module DOES NOT authenticate signatures, verifier outputs, or caller-provided digests.
export function checkContinuity(input) {
  const result=(status,reason)=>({status,reason,scope:"structural continuity only; trusted receipt acquisition is external"});
  const sha256=v=>typeof v==="string"&&/^[0-9a-f]{64}$/.test(v);
  const commit=v=>typeof v==="string"&&/^[0-9a-f]{40}$/.test(v);
  const identity=v=>typeof v==="string"&&v.length>0&&v.length<=256;
  if (!input || typeof input!=="object" || input.schema!=="supplychainproof.continuity.v1") return result("INDETERMINATE","invalid_schema");
  const {policy,acceptance,verification,artifact}=input;
  if (!policy || !acceptance || !verification || !artifact) return result("INDETERMINATE","missing_receipt");
  if (![policy.repository,policy.ref,policy.reviewer,policy.verifier,policy.builder].every(identity)) return result("INDETERMINATE","invalid_policy");
  if (!commit(policy.sourceCommit)||!sha256(policy.policyDigest)||!sha256(artifact.observedDigest)) return result("INDETERMINATE","invalid_expected_identity");
  if (acceptance.status==="REJECTED"||verification.status==="FAIL") return result("MISMATCH","upstream_rejection");
  if (acceptance.status!=="ACCEPTED"||verification.status!=="PASS") return result("INDETERMINATE","upstream_not_established");
  // These flags are meaningful ONLY when supplied by an independently trusted adapter.
  if (acceptance.authenticated!==true||verification.signatureVerified!==true||verification.signerBound!==true||verification.builderBound!==true) return result("INDETERMINATE","unestablished_trust");
  if (![acceptance.repository,acceptance.ref,acceptance.producer,acceptance.reviewer,verification.repository,verification.ref,verification.verifier,verification.builder].every(identity)||!commit(acceptance.sourceCommit)||!commit(verification.sourceCommit)||!sha256(acceptance.policyDigest)||!sha256(verification.subjectDigest)) return result("INDETERMINATE","invalid_receipt_identity");
  if (acceptance.reviewer===acceptance.producer||acceptance.reviewer!==policy.reviewer) return result("MISMATCH","acceptance_authority");
  if (verification.verifier!==policy.verifier||verification.builder!==policy.builder) return result("MISMATCH","verification_authority");
  if (acceptance.policyDigest!==policy.policyDigest) return result("MISMATCH","stale_acceptance_policy");
  if (acceptance.repository!==policy.repository||verification.repository!==policy.repository||acceptance.ref!==policy.ref||verification.ref!==policy.ref) return result("MISMATCH","source_namespace");
  if (acceptance.sourceCommit!==policy.sourceCommit||verification.sourceCommit!==policy.sourceCommit) return result("MISMATCH","source_commit");
  if (artifact.observedDigest!==verification.subjectDigest) return result("MISMATCH","artifact_digest");
  return result("CONSISTENT","identities_match_under_external_trust_assumptions");
}
