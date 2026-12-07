// SPDX-License-Identifier: Apache-2.0
//
// Copyright © 2017 Trust Wallet.

//! Benchmarks of public key derivation, signing and verification on the main curves.

use divan::{black_box, Bencher};
use tw_encoding::hex::DecodeHex;
use tw_keypair::tw::{Curve, PrivateKey, PublicKeyType};

fn main() {
    divan::main();
}

const PRIVATE_KEY: &str = "afeefca74d9a325cf1d6b6911d61a65c32afa8e02bd5e78e2e4ac2910bab45f5";
/// A 32-byte digest, as signed by ECDSA and EdDSA-based chains.
const MESSAGE: &str = "1fcf8ee8c5a4e1b5a0dfde1dd3a8f1c2f9b6e2c7e9b3c8a9d1e0f2a3b4c5d6e7";

const CURVES: [&str; 3] = ["secp256k1", "ed25519", "nist256p1"];

fn curve(name: &str) -> (Curve, PublicKeyType) {
    match name {
        "secp256k1" => (Curve::Secp256k1, PublicKeyType::Secp256k1),
        "ed25519" => (Curve::Ed25519, PublicKeyType::Ed25519),
        "nist256p1" => (Curve::Nist256p1, PublicKeyType::Nist256p1),
        _ => unreachable!(),
    }
}

fn private_key() -> PrivateKey {
    PrivateKey::new(PRIVATE_KEY.decode_hex().unwrap()).unwrap()
}

fn message() -> Vec<u8> {
    MESSAGE.decode_hex().unwrap()
}

#[divan::bench(args = CURVES)]
fn get_public_key(bencher: Bencher, name: &str) {
    let (_, ty) = curve(name);
    let key = private_key();
    bencher.bench_local(|| black_box(&key).get_public_key_by_type(ty).unwrap());
}

#[divan::bench(args = CURVES)]
fn sign(bencher: Bencher, name: &str) {
    let (curve, _) = curve(name);
    let key = private_key();
    let message = message();
    bencher.bench_local(|| black_box(&key).sign(black_box(&message), curve).unwrap());
}

#[divan::bench(args = CURVES)]
fn verify(bencher: Bencher, name: &str) {
    let (curve, ty) = curve(name);
    let key = private_key();
    let message = message();
    let public = key.get_public_key_by_type(ty).unwrap();
    let signature = key.sign(&message, curve).unwrap();
    bencher.bench_local(|| {
        assert!(black_box(&public).verify(black_box(&signature), black_box(&message)));
    });
}
