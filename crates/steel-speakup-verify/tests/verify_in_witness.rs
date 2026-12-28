// Copyright 2026 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The SpeakUp spike's proof of concept: an honest mpz transcript verifies in-witness; a
//! corrupted gate key or a corrupted assertion hash is rejected.
//!
//! The setup mirrors mpz's own `zk-core` test fixture (`inputs` / `prove_compress`), except the
//! verifier is handed its secret material as a `Transcript` and run by
//! [`steel_speakup_verify::mpz_verify::Transcript::verify`] — the same thing the in-zkVM guest
//! does, with `Δ`/keys kept in the witness.

#![cfg(feature = "mpz")]

use mpz_circuits::{
    Context,
    sha256::{AND_PER_BLOCK, H0, compress},
};
use mpz_fields::{gf2::Gf2, gf2_128::Gf2_128};
use mpz_zk_core::{Accumulate, Proof, ProverOutput, Witness, vope_receiver, vope_sender};
use rand::{Rng, SeedableRng, rngs::StdRng};
use rand_chacha::ChaCha12Rng;
use steel_speakup_verify::mpz_verify::Transcript;

struct Fixture {
    delta: Gf2_128,
    msg_keys: [Gf2_128; 512],
    state_keys: [Gf2_128; 256],
    gate_keys: Vec<Gf2_128>,
    gate_masks: Vec<bool>,
    proof: Proof,
    vope_keys: [Gf2_128; 128],
    chi: [u8; 32],
}

fn build(seed: u64) -> Fixture {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut delta = Gf2_128::new(rng.random());
    delta = Gf2_128::new((delta.to_inner() & !1) | 1);
    let chi: [u8; 32] = rng.random();

    let msg_words: [u32; 16] = core::array::from_fn(|_| rng.random());
    let msg_bits: Vec<bool> = msg_words.iter().flat_map(|w| lsb0(*w)).collect();
    let state_bits: Vec<bool> = H0.iter().flat_map(|w| lsb0(*w)).collect();

    // input correlations: (bit, mac, key); the key has its LSB cleared.
    let mut msg_keys = [Gf2_128::new(0); 512];
    let mut msg_macs = [Gf2_128::new(0); 512];
    for i in 0..512 {
        let (m, k) = input(&mut rng, msg_bits[i], delta);
        msg_macs[i] = m;
        msg_keys[i] = k;
    }
    let mut state_keys = [Gf2_128::new(0); 256];
    let mut state_macs = [Gf2_128::new(0); 256];
    for i in 0..256 {
        let (m, k) = input(&mut rng, state_bits[i], delta);
        state_macs[i] = m;
        state_keys[i] = k;
    }

    // AND-gate correlations: (choice, mac, key)
    let mut gate_masks = Vec::with_capacity(AND_PER_BLOCK);
    let mut gate_macs = Vec::with_capacity(AND_PER_BLOCK);
    let mut gate_keys = Vec::with_capacity(AND_PER_BLOCK);
    for _ in 0..AND_PER_BLOCK {
        let (c, m, k) = corr(&mut rng, delta);
        gate_masks.push(c);
        gate_macs.push(m);
        gate_keys.push(k);
    }

    // VOPE correlations
    let mut vope_choices = [false; 128];
    let mut vope_ev = [Gf2_128::new(0); 128];
    let mut vope_keys = [Gf2_128::new(0); 128];
    for i in 0..128 {
        let (c, e, k) = corr(&mut rng, delta);
        vope_choices[i] = c;
        vope_ev[i] = e;
        vope_keys[i] = k;
    }

    // honest prover: witness pass (mask-only), accumulate pass
    let msg_w: [Gf2; 512] = core::array::from_fn(|i| Gf2(msg_bits[i]));
    let state_w: [Gf2; 256] = core::array::from_fn(|i| Gf2(state_bits[i]));
    // the witness pass XORs the witness bits into the mask tape in place; the committed
    // adjustment tape the verifier receives is the *mutated* one.
    let mut masks = gate_masks.clone();
    let mut commit = Witness::new(&mut masks);
    let _ = compress(&mut commit, msg_w, state_w);
    commit.finish().unwrap();
    let gate_masks = masks;

    let mut prover = Accumulate::new(&gate_macs, ChaCha12Rng::from_seed(chi));
    let _ = compress(&mut prover, msg_macs, state_macs);
    let ProverOutput {
        u, v, assertions, ..
    } = prover.finish().unwrap();
    let (a_0, a_1) = vope_receiver(&vope_choices, &vope_ev);
    let proof = Proof {
        assertions,
        u: u + a_0,
        v: v + a_1,
        coefficients: Vec::new(),
    };

    Fixture {
        delta,
        msg_keys,
        state_keys,
        gate_keys,
        gate_masks,
        proof,
        vope_keys,
        chi,
    }
}

fn input(rng: &mut StdRng, b: bool, delta: Gf2_128) -> (Gf2_128, Gf2_128) {
    let mut key = Gf2_128::new(rng.random());
    key = Gf2_128::new(key.to_inner() & !1);
    let mac = if b { key + delta } else { key };
    (mac, key)
}

fn corr(rng: &mut StdRng, delta: Gf2_128) -> (bool, Gf2_128, Gf2_128) {
    // mpz's own fixture: gate/VOPE correlations do NOT clear the key's LSB
    // (only input wires do). The verifier clears the LSB when consuming.
    let choice: bool = rng.random();
    let key = Gf2_128::new(rng.random());
    let mac = if choice { key + delta } else { key };
    (choice, mac, key)
}

fn lsb0(w: u32) -> impl Iterator<Item = bool> {
    (0..32).map(move |i| (w >> i) & 1 == 1)
}

fn transcript(f: &Fixture) -> Transcript {
    Transcript {
        delta: f.delta,
        msg_wires: f.msg_keys.to_vec(),
        state_wires: f.state_keys.to_vec(),
        gate_keys: f.gate_keys.clone(),
        adjust: f.gate_masks.clone(),
        proof: f.proof.clone(),
        vope_keys: f.vope_keys,
        chi: f.chi,
    }
}

#[test]
fn honest_transcript_verifies_in_witness() {
    let f = build(1);
    transcript(&f)
        .verify()
        .expect("honest SpeakUp transcript must verify");
}

#[test]
fn corrupted_gate_key_is_rejected() {
    let f = build(2);
    let mut t = transcript(&f);
    t.gate_keys[0] = t.gate_keys[0] + Gf2_128::new(0xdead_beef_dead_beef_dead_beef_dead_beef);
    assert!(t.verify().is_err());
}

#[test]
fn corrupted_assertion_is_rejected() {
    let f = build(3);
    let mut t = transcript(&f);
    t.proof.assertions[0] ^= 1;
    assert!(t.verify().is_err());
}

#[test]
fn corrupted_input_wire_is_rejected() {
    let f = build(5);
    let mut t = transcript(&f);
    t.msg_wires[0] = t.msg_wires[0] + Gf2_128::new(1);
    assert!(t.verify().is_err());
}

#[test]
fn vope_sender_binds_the_proof() {
    let f = build(4);
    let b = vope_sender(&f.vope_keys);
    assert_ne!(b, Gf2_128::new(0));
    // the honest transcript's check equation holds with the public mask
    assert_eq!(
        /* recomputed w + b */
        {
            let rng = ChaCha12Rng::from_seed(f.chi);
            let mut v =
                mpz_zk_core::Verifier::new(f.delta, &f.gate_keys, &f.gate_masks, rng).unwrap();
            let _ = compress(&mut v, f.msg_keys, f.state_keys);
            let out = v.finish().unwrap();
            out.w + b
        },
        f.proof.u + f.delta * f.proof.v
    );
}
