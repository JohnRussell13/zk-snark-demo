use ark_bls12_377::Bls12_377;
use ark_bls12_377::Fr;
use ark_ff::{Field, PrimeField};
use ark_groth16::Groth16;
use ark_r1cs_std::{alloc::AllocVar, eq::EqGadget, fields::fp::FpVar};
use ark_relations::r1cs::ConstraintSystem;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_std::rand::rngs::StdRng;
use ark_std::{
    rand::{Rng, RngCore, SeedableRng},
    test_rng,
};

use ark_crypto_primitives::snark::SNARK;

fn addition<F: Field>(mut a: F, b: F) -> F {
    a.add_assign(&b);
    a
}

#[derive(Copy, Clone)]
struct AdditionDemo<F: Field> {
    a: Option<F>,
    b: Option<F>,
    c: Option<F>,
}

impl<F: PrimeField> ConstraintSynthesizer<F> for AdditionDemo<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let mut a = FpVar::new_witness(cs.clone(), || {
            self.a.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let b = FpVar::new_witness(cs.clone(), || {
            self.b.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let c = FpVar::new_input(cs.clone(), || {
            self.c.ok_or(SynthesisError::AssignmentMissing)
        })?;

        a = a + b;
        c.enforce_equal(&a)?;
        Ok(())
    }
}

fn main() {
    let mut rng = StdRng::seed_from_u64(test_rng().next_u64());
    let (pk, vk) = {
        let circ = AdditionDemo::<Fr> {
            a: None,
            b: None,
            c: None,
        };

        Groth16::<Bls12_377>::circuit_specific_setup(circ, &mut rng).unwrap()
    };

    let pvk = Groth16::<Bls12_377>::process_vk(&vk).unwrap();

    let a = rng.r#gen();
    let b = rng.r#gen();
    let c = addition(a, b);
    let circ = AdditionDemo {
        a: Some(a),
        b: Some(b),
        c: Some(c),
    };

    let cs = ConstraintSystem::new_ref();
    circ.generate_constraints(cs.clone()).unwrap();
    cs.finalize();
    assert!(cs.is_satisfied().unwrap());

    let proof = Groth16::<Bls12_377>::prove(&pk, circ, &mut rng).unwrap();
    assert!(Groth16::<Bls12_377>::verify_with_processed_vk(&pvk, &[c], &proof).unwrap());
}
