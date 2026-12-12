// Fixture adapter: trusted caller supplies pinned executable, expected policy and public keys.
// No trust-on-first-use, production identity discovery or certification.
import {createHash,createPublicKey,verify} from "node:crypto";
import {mkdtempSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {spawnSync} from "node:child_process";
import {checkContinuity} from "./continuity.mjs";
const sha=b=>createHash("sha256").update(b).digest("hex");
const fingerprint=key=>sha(createPublicKey(key).export({type:"spki",format:"der"}));
const bounded=b=>Buffer.isBuffer(b)&&b.length>0&&b.length<=8*1024*1024;

export function evaluateSignedFixture({policy,trust,provenance,artifact,receipt,receiptSignature}) {
  const result=(status,reason,extra={})=>({status,reason,...extra});
  if (![provenance,artifact,receipt,receiptSignature].every(bounded)) return result("INDETERMINATE","invalid_input");
  let dir;
  try {
    if (fingerprint(trust.builderPEM)===fingerprint(trust.reviewerPEM)) return result("MISMATCH","shared_authority_key");
    if (!verify("sha256",receipt,trust.reviewerPEM,receiptSignature)) return result("INDETERMINATE","acceptance_signature");
    const accepted=JSON.parse(receipt.toString("utf8"));
    if (accepted.status!=="ACCEPTED") return result(accepted.status==="REJECTED"?"MISMATCH":"INDETERMINATE","acceptance_status");
    dir=mkdtempSync(join(tmpdir(),"supplychain-adapter-"));
    const write=(n,b)=>{const p=join(dir,n);writeFileSync(p,b,{mode:0o600});return p;};
    const keyPath=write("builder.pem",trust.builderPEM);
    const attPath=write("attestation.json",provenance),artifactPath=write("artifact",artifact);
    const run=spawnSync(trust.verifier,["build","--require-signatures","--key",keyPath,"--signer",trust.signer,"--param","expected_source:"+policy.repository,"--param","trusted_builders:["+policy.builder+"]","--verbose",attPath,artifactPath],{encoding:"utf8",timeout:30000,maxBuffer:1024*1024});
    const meta={verifierExit:run.status,verifierOutput:(run.stdout??"").slice(0,10000)};
    if (run.status===1) return result("MISMATCH","verifier_rejection",meta);
    if (run.status!==0||!/^PASS\b/.test(run.stdout)||!/\[PASS\].*builder-identity-bound/.test(run.stdout)) return result("INDETERMINATE","verifier_not_established",meta);
    const env=JSON.parse(provenance.toString("utf8"));
    if (env.payloadType!=="application/vnd.in-toto+json"||!Array.isArray(env.signatures)||env.signatures.length!==1) return result("INDETERMINATE","unsupported_envelope",meta);
    const att=JSON.parse(Buffer.from(env.payload,"base64").toString("utf8"));
    if (att.predicateType!=="https://slsa.dev/provenance/v1"||att._type!=="https://in-toto.io/Statement/v1") return result("INDETERMINATE","unsupported_statement",meta);
    const def=att.predicate.buildDefinition;
    const deps=def.resolvedDependencies.filter(x=>x.uri===policy.repository);
    if(deps.length!==1||att.subject.length!==1) return result("INDETERMINATE","ambiguous_subject_or_source",meta);
    const verification={status:"PASS",signatureVerified:true,signerBound:true,builderBound:true,repository:def.externalParameters.source,ref:def.externalParameters.ref,sourceCommit:deps[0].digest.gitCommit,subjectDigest:att.subject[0].digest.sha256,verifier:trust.verifierId,builder:att.predicate.runDetails.builder.id};
    const checked=checkContinuity({schema:"supplychainproof.continuity.v1",policy,acceptance:{...accepted,authenticated:true},verification,artifact:{observedDigest:sha(artifact)}});
    return {...checked,...meta};
  } catch {return result("INDETERMINATE","unreadable_or_unsupported_evidence");}
  finally {if(dir)rmSync(dir,{recursive:true,force:true});}
}
