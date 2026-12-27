//! Cross-contract intent digest binding (issue #354).
//!
//! `register_proof` binds itself to its dependencies before any of them is
//! read. The binding is a [`CrossContractIntentDigest`] over the caller
//! (proof-registry), the callee (the bound protocol-config address), the
//! operation name, a commitment over the exact registration arguments, the
//! network id, and a single-ledger expiry window. Verification runs inside the
//! same invocation, so nothing is written and the registration footprint stays
//! byte-for-byte what it was.
//!
//! Coverage in this module:
//!
//! - **Positive**: a valid registration passes the binding end-to-end, and the
//!   digest the contract returns for the same arguments verifies.
//! - **Authorization / caller binding**: a digest does not verify for a
//!   different caller address.
//! - **Callee binding**: a digest does not verify against a different callee.
//! - **Operation binding**: a digest for one operation does not verify for a
//!   different operation symbol.
//! - **Payload binding**: altering any registration argument invalidates the
//!   payload commitment.
//! - **Expiry boundary**: an expiry at or before the current ledger is
//!   rejected; one ledger ahead is accepted (stale-state / replay guard).
//! - **No-replay / atomicity**: a registration that fails after the binding
//!   still leaves the complete footprint unchanged, and two registrations with
//!   different arguments carry different payload commitments.
//! - **Regression**: shared-library determinism and divergence across callee,
//!   operation, payload, expiry, and a mutated digest field.
//!
//! Privacy note: every fixture uses synthetic hashes and generated addresses.
//! No wallet, proof identifier, or private payload appears in this file.

use earnproof_shared::{
    cross_contract_intent_digest, cross_contract_payload_commitment,
    verify_cross_contract_intent, ProofError, CROSS_CONTRACT_INTENT_DIGEST_VERSION,
};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{BytesN, Env, Symbol};

use crate::harness::{commitment, hash, Deployment, APPROVED_SCHEMA};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Rebuilds the payload commitment exactly as `register_proof` builds it, so a
/// test can assert what the binding committed without duplicating contract
/// internals beyond the documented argument tuple.
fn reg_payload_commitment(
    env: &Env,
    proof_id: &BytesN<32>,
    commitment_hash: &BytesN<32>,
    issuer: &soroban_sdk::Address,
    schema: u32,
    expires_at: u64,
    proof_type: &BytesN<32>,
) -> BytesN<32> {
    use soroban_sdk::xdr::ToXdr;
    let xdr = (
        proof_id.clone(),
        commitment_hash.clone(),
        issuer.clone(),
        schema,
        expires_at,
        proof_type.clone(),
    )
        .to_xdr(env);
    cross_contract_payload_commitment(env, &xdr)
}

/// Default proof-type used by registration helpers throughout this module.
fn proof_type(env: &Env) -> BytesN<32> {
    BytesN::from_array(env, &[1u8; 32])
}

/// A registration against the real dependencies, expected to succeed.
fn register(deployment: &Deployment, proof_id: &BytesN<32>, commitment_hash: &BytesN<32>) {
    deployment.proofs.register_proof_typed(
        proof_id,
        commitment_hash,
        &deployment.issuer,
        &APPROVED_SCHEMA,
        &deployment.expiry(),
        &proof_type(&deployment.env),
    );
}

// ---------------------------------------------------------------------------
// Positive: the binding passes end-to-end and commits the exact arguments
// ---------------------------------------------------------------------------

#[test]
fn a_valid_registration_passes_the_intent_binding() {
    let deployment = Deployment::new();
    let proof_id = hash(&deployment.env, 0xA1);

    register(&deployment, &proof_id, &commitment(&deployment.env, 0xA1));

    // The binding ran inside the registration: the record exists and the
    // issuer's authorization carried the invocation.
    let record = deployment.proofs.get_proof(&proof_id);
    assert_eq!(record.proof_id_hash, proof_id);
}

#[test]
fn the_contract_digest_for_the_registration_arguments_verifies() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let proof_id = hash(env, 0xA2);
    let commitment_hash = commitment(env, 0xA2);
    let expires_at = deployment.expiry();
    let pt = proof_type(env);

    let payload = reg_payload_commitment(
        env,
        &proof_id,
        &commitment_hash,
        &deployment.issuer,
        APPROVED_SCHEMA,
        expires_at,
        &pt,
    );

    let intent = deployment
        .proofs
        .get_cross_contract_intent_digest(
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "register_proof"),
            &payload,
            &(env.ledger().sequence() + 1),
        )
        .expect("a future expiry must produce a digest");

    assert_eq!(
        intent.version,
        CROSS_CONTRACT_INTENT_DIGEST_VERSION,
        "the digest must carry the current encoding version"
    );
    assert_eq!(
        intent.caller,
        deployment.proofs.address,
        "the caller must be the proof-registry contract"
    );
    assert_eq!(
        intent.callee,
        deployment.proofs.get_protocol_config(),
        "the callee must be the bound protocol-config dependency"
    );
    assert_eq!(
        intent.operation,
        Symbol::new(env, "register_proof"),
        "the operation must be register_proof"
    );
    assert_eq!(
        intent.payload_commitment,
        payload,
        "the digest must commit the payload commitment it was given"
    );
    assert_eq!(
        intent.network_id,
        env.ledger().network_id(),
        "the digest must bind the current network id"
    );

    assert!(
        verify_cross_contract_intent(
            env,
            &intent,
            &deployment.proofs.address,
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "register_proof"),
            &payload,
            env.ledger().sequence(),
        ),
        "the contract-issued digest must verify against its own preimage"
    );
}

// ---------------------------------------------------------------------------
// Caller binding (authorization): a digest does not verify for another caller
// ---------------------------------------------------------------------------

#[test]
fn the_digest_does_not_verify_for_a_different_caller() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let payload = reg_payload_commitment(
        env,
        &hash(env, 0xA3),
        &commitment(env, 0xA3),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &proof_type(env),
    );

    let intent = deployment
        .proofs
        .get_cross_contract_intent_digest(
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "register_proof"),
            &payload,
            &(env.ledger().sequence() + 1),
        )
        .unwrap();

    let other_caller = soroban_sdk::Address::generate(env);
    assert!(
        !verify_cross_contract_intent(
            env,
            &intent,
            &other_caller,
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "register_proof"),
            &payload,
            env.ledger().sequence(),
        ),
        "a digest issued to proof-registry must not verify for a different caller"
    );
}

// ---------------------------------------------------------------------------
// Callee binding: a digest does not verify against a different callee
// ---------------------------------------------------------------------------

#[test]
fn the_digest_does_not_verify_for_a_different_callee() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let payload = reg_payload_commitment(
        env,
        &hash(env, 0xA4),
        &commitment(env, 0xA4),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &proof_type(env),
    );

    let intent = deployment
        .proofs
        .get_cross_contract_intent_digest(
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "register_proof"),
            &payload,
            &(env.ledger().sequence() + 1),
        )
        .unwrap();

    let substitute_callee = soroban_sdk::Address::generate(env);
    assert!(
        !verify_cross_contract_intent(
            env,
            &intent,
            &deployment.proofs.address,
            &substitute_callee,
            &Symbol::new(env, "register_proof"),
            &payload,
            env.ledger().sequence(),
        ),
        "a digest for the bound dependency must not verify against a substitute callee"
    );
}

// ---------------------------------------------------------------------------
// Operation binding: a digest does not verify for a different operation
// ---------------------------------------------------------------------------

#[test]
fn the_digest_does_not_verify_for_a_different_operation() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let payload = reg_payload_commitment(
        env,
        &hash(env, 0xA5),
        &commitment(env, 0xA5),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &proof_type(env),
    );

    let intent = deployment
        .proofs
        .get_cross_contract_intent_digest(
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "register_proof"),
            &payload,
            &(env.ledger().sequence() + 1),
        )
        .unwrap();

    assert!(
        !verify_cross_contract_intent(
            env,
            &intent,
            &deployment.proofs.address,
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "revoke_proof"),
            &payload,
            env.ledger().sequence(),
        ),
        "a digest for register_proof must not verify for a different operation"
    );
}

// ---------------------------------------------------------------------------
// Payload binding: altering any registration argument invalidates the
// commitment, so the digest that committed the true arguments fails
// ---------------------------------------------------------------------------

#[test]
fn swapping_the_proof_id_invalidates_the_payload_commitment() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let pt = proof_type(env);

    let true_payload = reg_payload_commitment(
        env,
        &hash(env, 0xA6),
        &commitment(env, 0xA6),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &pt,
    );
    let swapped_payload = reg_payload_commitment(
        env,
        &hash(env, 0xBB),
        &commitment(env, 0xA6),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &pt,
    );

    assert_ne!(
        true_payload, swapped_payload,
        "a different proof id must change the payload commitment"
    );

    let intent = cross_contract_intent_digest(
        env,
        &deployment.proofs.address,
        &deployment.proofs.get_protocol_config(),
        &Symbol::new(env, "register_proof"),
        &true_payload,
        env.ledger().sequence() + 1,
    );
    assert!(
        !verify_cross_contract_intent(
            env,
            &intent,
            &deployment.proofs.address,
            &deployment.proofs.get_protocol_config(),
            &Symbol::new(env, "register_proof"),
            &swapped_payload,
            env.ledger().sequence(),
        ),
        "a digest bound to one payload must not verify for a swapped proof id"
    );
}

#[test]
fn swapping_the_schema_version_invalidates_the_payload_commitment() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let pt = proof_type(env);

    let true_payload = reg_payload_commitment(
        env,
        &hash(env, 0xA7),
        &commitment(env, 0xA7),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &pt,
    );
    let swapped_payload = reg_payload_commitment(
        env,
        &hash(env, 0xA7),
        &commitment(env, 0xA7),
        &deployment.issuer,
        APPROVED_SCHEMA + 1,
        deployment.expiry(),
        &pt,
    );

    assert_ne!(true_payload, swapped_payload);
}

#[test]
fn swapping_the_issuer_invalidates_the_payload_commitment() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let pt = proof_type(env);
    let other_issuer = soroban_sdk::Address::generate(env);

    let true_payload = reg_payload_commitment(
        env,
        &hash(env, 0xA8),
        &commitment(env, 0xA8),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &pt,
    );
    let swapped_payload = reg_payload_commitment(
        env,
        &hash(env, 0xA8),
        &commitment(env, 0xA8),
        &other_issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &pt,
    );

    assert_ne!(true_payload, swapped_payload);
}

// ---------------------------------------------------------------------------
// Expiry boundary (stale-state / replay guard)
// ---------------------------------------------------------------------------

#[test]
fn an_expiry_at_or_before_the_current_ledger_is_rejected() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let current = env.ledger().sequence();

    let args = (
        &deployment.proofs.get_protocol_config(),
        &Symbol::new(env, "register_proof"),
        &BytesN::from_array(env, &[1u8; 32]),
    );

    let at_boundary = deployment
        .proofs
        .try_get_cross_contract_intent_digest(args.0, args.1, args.2, &current);
    assert_eq!(
        at_boundary,
        Err(Ok(ProofError::IntentBindingFailed)),
        "an expiry equal to the current ledger must be rejected"
    );

    if current > 0 {
        let before_boundary = deployment
            .proofs
            .try_get_cross_contract_intent_digest(args.0, args.1, args.2, &(current - 1));
        assert_eq!(
            before_boundary,
            Err(Ok(ProofError::IntentBindingFailed)),
            "an expiry before the current ledger must be rejected"
        );
    }
}

#[test]
fn an_expiry_one_ledger_ahead_is_accepted() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let current = env.ledger().sequence();

    let accepted = deployment.proofs.try_get_cross_contract_intent_digest(
        &deployment.proofs.get_protocol_config(),
        &Symbol::new(env, "register_proof"),
        &BytesN::from_array(env, &[1u8; 32]),
        &(current + 1),
    );
    assert!(
        matches!(accepted, Ok(Ok(_))),
        "an expiry strictly after the current ledger must be accepted"
    );
}

#[test]
fn verification_fails_at_the_exact_expiry_boundary() {
    // The registration path sets `expires_at_ledger = current + 1`, so the
    // binding is usable for exactly the invoking ledger. Assert both sides of
    // that boundary through the shared verifier.
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");
    let payload = BytesN::from_array(&env, &[0x07u8; 32]);
    let expiry = env.ledger().sequence() + 1;

    let intent = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, expiry);

    assert!(
        verify_cross_contract_intent(
            &env,
            &intent,
            &caller,
            &callee,
            &operation,
            &payload,
            expiry - 1,
        ),
        "verification must succeed one ledger before the expiry"
    );
    assert!(
        !verify_cross_contract_intent(
            &env,
            &intent,
            &caller,
            &callee,
            &operation,
            &payload,
            expiry,
        ),
        "verification must fail when current_ledger == expires_at_ledger"
    );
    assert!(
        !verify_cross_contract_intent(
            &env,
            &intent,
            &caller,
            &callee,
            &operation,
            &payload,
            expiry + 1,
        ),
        "verification must fail after the expiry"
    );
}

// ---------------------------------------------------------------------------
// No-replay / atomicity: a failure after the binding changes nothing
// ---------------------------------------------------------------------------

#[test]
fn a_registration_rejected_after_the_binding_leaves_the_footprint_unchanged() {
    // An unregistered issuer address fails at the issuer boundary, which the
    // binding precedes. The harness asserts the rejection published no event
    // and moved nothing observable.
    let deployment = Deployment::new();
    let env = &deployment.env;
    let inactive_issuer = soroban_sdk::Address::generate(env);

    let rejection = deployment.assert_rejected_and_atomic_with(
        &hash(env, 0xA9),
        &inactive_issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
    );

    assert_eq!(
        rejection,
        crate::harness::Rejection::Typed(ProofError::IssuerInactive),
        "the rejection must remain the issuer verdict, not a binding verdict"
    );
}

#[test]
fn two_registrations_carry_different_payload_commitments() {
    let deployment = Deployment::new();
    let env = &deployment.env;
    let pt = proof_type(env);

    let first = reg_payload_commitment(
        env,
        &hash(env, 0xB1),
        &commitment(env, 0xB1),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &pt,
    );
    let second = reg_payload_commitment(
        env,
        &hash(env, 0xB2),
        &commitment(env, 0xB2),
        &deployment.issuer,
        APPROVED_SCHEMA,
        deployment.expiry(),
        &pt,
    );

    assert_ne!(
        first, second,
        "different registration arguments must commit differently, so one registration's \
         binding can never be replayed for another"
    );
}

// ---------------------------------------------------------------------------
// Shared-library regression tests
// ---------------------------------------------------------------------------

#[test]
fn the_digest_is_deterministic_for_identical_inputs() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");
    let payload = BytesN::from_array(&env, &[0x42u8; 32]);
    let expiry: u32 = 100;

    let a = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, expiry);
    let b = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, expiry);

    assert_eq!(a, b, "the digest must be deterministic");
}

#[test]
fn the_digest_differs_for_a_different_callee() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee_a = soroban_sdk::Address::generate(&env);
    let callee_b = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");
    let payload = BytesN::from_array(&env, &[0x01u8; 32]);

    let a = cross_contract_intent_digest(&env, &caller, &callee_a, &operation, &payload, 100);
    let b = cross_contract_intent_digest(&env, &caller, &callee_b, &operation, &payload, 100);

    assert_ne!(a.digest, b.digest);
}

#[test]
fn the_digest_differs_for_a_different_operation() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let payload = BytesN::from_array(&env, &[0x02u8; 32]);

    let a =
        cross_contract_intent_digest(&env, &caller, &callee, &Symbol::new(&env, "register_proof"), &payload, 100);
    let b =
        cross_contract_intent_digest(&env, &caller, &callee, &Symbol::new(&env, "revoke_proof"), &payload, 100);

    assert_ne!(a.digest, b.digest);
}

#[test]
fn the_digest_differs_for_a_different_payload_commitment() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");

    let a = cross_contract_intent_digest(
        &env,
        &caller,
        &callee,
        &operation,
        &BytesN::from_array(&env, &[0x03u8; 32]),
        100,
    );
    let b = cross_contract_intent_digest(
        &env,
        &caller,
        &callee,
        &operation,
        &BytesN::from_array(&env, &[0x04u8; 32]),
        100,
    );

    assert_ne!(a.digest, b.digest);
}

#[test]
fn the_digest_differs_for_a_different_expiry_ledger() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");
    let payload = BytesN::from_array(&env, &[0x05u8; 32]);

    let a = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, 50);
    let b = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, 51);

    assert_ne!(a.digest, b.digest);
}

#[test]
fn a_mutated_digest_field_fails_verification() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");
    let payload = BytesN::from_array(&env, &[0x06u8; 32]);

    let mut intent = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, 100);

    // Flip one byte of the committed digest. Every declared field still
    // matches, so only the recomputation-digest comparison can catch it.
    let mut raw = intent.digest.to_array();
    raw[0] ^= 0xFF;
    intent.digest = BytesN::from_array(&env, &raw);

    assert!(
        !verify_cross_contract_intent(&env, &intent, &caller, &callee, &operation, &payload, 0),
        "a mutated digest field must fail verification"
    );
}

#[test]
fn a_wrong_version_fails_verification() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");
    let payload = BytesN::from_array(&env, &[0x08u8; 32]);

    let mut intent = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, 100);
    intent.version = CROSS_CONTRACT_INTENT_DIGEST_VERSION + 1;

    assert!(
        !verify_cross_contract_intent(&env, &intent, &caller, &callee, &operation, &payload, 0),
        "an unknown encoding version must fail verification"
    );
}

#[test]
fn a_wrong_network_id_fails_verification() {
    let env = Env::default();
    let caller = soroban_sdk::Address::generate(&env);
    let callee = soroban_sdk::Address::generate(&env);
    let operation = Symbol::new(&env, "register_proof");
    let payload = BytesN::from_array(&env, &[0x09u8; 32]);

    let mut intent = cross_contract_intent_digest(&env, &caller, &callee, &operation, &payload, 100);
    let mut other_network = intent.network_id.to_array();
    other_network[0] ^= 0xFF;
    intent.network_id = BytesN::from_array(&env, &other_network);

    assert!(
        !verify_cross_contract_intent(&env, &intent, &caller, &callee, &operation, &payload, 0),
        "a network id the ledger did not report must fail verification"
    );
}
