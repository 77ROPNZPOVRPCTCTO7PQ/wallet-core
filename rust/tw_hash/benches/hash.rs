// SPDX-License-Identifier: Apache-2.0
//
// Copyright © 2017 Trust Wallet.

//! Benchmarks of the hash functions used to derive addresses, compute transaction ids and sign.

use divan::{black_box, Bencher};
use tw_hash::{blake2, hmac, ripemd, sha2, sha3};

fn main() {
    divan::main();
}

/// 32 bytes is the size of a hash or a private key, 1 KiB is a typical transaction payload.
const SIZES: [usize; 2] = [32, 1024];

fn input(size: usize) -> Vec<u8> {
    (0..size).map(|i| i as u8).collect()
}

#[divan::bench(args = SIZES)]
fn keccak256(bencher: Bencher, size: usize) {
    let data = input(size);
    bencher.bench_local(|| sha3::keccak256(black_box(&data)));
}

#[divan::bench(args = SIZES)]
fn sha256(bencher: Bencher, size: usize) {
    let data = input(size);
    bencher.bench_local(|| sha2::sha256(black_box(&data)));
}

#[divan::bench(args = SIZES)]
fn sha256_d(bencher: Bencher, size: usize) {
    let data = input(size);
    bencher.bench_local(|| sha2::sha256_d(black_box(&data)));
}

#[divan::bench(args = SIZES)]
fn sha512(bencher: Bencher, size: usize) {
    let data = input(size);
    bencher.bench_local(|| sha2::sha512(black_box(&data)));
}

#[divan::bench(args = SIZES)]
fn blake2b_256(bencher: Bencher, size: usize) {
    let data = input(size);
    bencher.bench_local(|| blake2::blake2_b(black_box(&data), 32).unwrap());
}

#[divan::bench(args = SIZES)]
fn sha256_ripemd160(bencher: Bencher, size: usize) {
    let data = input(size);
    bencher.bench_local(|| ripemd::sha256_ripemd(black_box(&data)));
}

#[divan::bench(args = SIZES)]
fn hmac_sha256(bencher: Bencher, size: usize) {
    let key = input(32);
    let data = input(size);
    bencher.bench_local(|| hmac::hmac_sha256(black_box(&key), black_box(&data)));
}
