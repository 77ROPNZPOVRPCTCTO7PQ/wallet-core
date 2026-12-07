// SPDX-License-Identifier: Apache-2.0
//
// Copyright © 2017 Trust Wallet.

//! End-to-end benchmarks of the public entry points: signing a transaction with `AnySigner`,
//! and deriving and validating addresses with `AnyAddress`.

use divan::{black_box, Bencher};
use std::borrow::Cow;
use tw_any_coin::any_address::AnyAddress;
use tw_any_coin::any_signer::AnySigner;
use tw_coin_entry::derivation::Derivation;
use tw_coin_registry::coin_type::CoinType;
use tw_coin_registry::registry::get_coin_item;
use tw_encoding::base58::{self, Alphabet};
use tw_encoding::hex::DecodeHex;
use tw_keypair::tw::PrivateKey;
use tw_number::U256;
use tw_proto::serialize;

fn main() {
    divan::main();
}

mod sign {
    use super::*;

    fn bench_sign(bencher: Bencher, coin: CoinType, input: Vec<u8>) {
        // Check once that the input is valid, so that the benchmark does not measure an error path.
        AnySigner::sign(&input, coin).unwrap();
        bencher.bench_local(|| AnySigner::sign(black_box(&input), coin).unwrap());
    }

    #[divan::bench]
    fn ethereum_transfer(bencher: Bencher) {
        use tw_proto::Ethereum::Proto;

        let input = Proto::SigningInput {
            chain_id: U256::encode_be_compact(1),
            nonce: U256::encode_be_compact(9),
            gas_price: U256::encode_be_compact(20_000_000_000),
            gas_limit: U256::encode_be_compact(21_000),
            to_address: "0x3535353535353535353535353535353535353535".into(),
            transaction: Some(Proto::Transaction {
                transaction_oneof: Proto::mod_Transaction::OneOftransaction_oneof::transfer(
                    Proto::mod_Transaction::Transfer {
                        amount: U256::encode_be_compact(1_000_000_000_000_000_000),
                        data: Cow::default(),
                    },
                ),
            }),
            private_key: "4646464646464646464646464646464646464646464646464646464646464646"
                .decode_hex()
                .unwrap()
                .into(),
            ..Proto::SigningInput::default()
        };
        bench_sign(bencher, CoinType::Ethereum, serialize(&input).unwrap());
    }

    #[divan::bench]
    fn ethereum_erc20_transfer_eip1559(bencher: Bencher) {
        use tw_proto::Ethereum::Proto;

        let input = Proto::SigningInput {
            chain_id: U256::encode_be_compact(1),
            nonce: U256::encode_be_compact(0),
            tx_mode: Proto::TransactionMode::Enveloped,
            max_inclusion_fee_per_gas: U256::encode_be_compact(2_000_000_000),
            max_fee_per_gas: U256::encode_be_compact(3_000_000_000),
            gas_limit: U256::encode_be_compact(78_009),
            to_address: "0x6b175474e89094c44da98b954eedeac495271d0f".into(),
            transaction: Some(Proto::Transaction {
                transaction_oneof: Proto::mod_Transaction::OneOftransaction_oneof::erc20_transfer(
                    Proto::mod_Transaction::ERC20Transfer {
                        to: "0x5322b34c88ed0691971bf52a7047448f0f4efc84".into(),
                        amount: U256::encode_be_compact(2_000_000_000_000_000_000),
                    },
                ),
            }),
            private_key: "608dcb1742bb3fb7aec002074e3420e4fab7d00cced79ccdac53ed5b27138151"
                .decode_hex()
                .unwrap()
                .into(),
            ..Proto::SigningInput::default()
        };
        bench_sign(bencher, CoinType::Ethereum, serialize(&input).unwrap());
    }

    #[divan::bench]
    fn bitcoin_p2wpkh(bencher: Bencher) {
        use tw_proto::BitcoinV2::Proto;
        use tw_proto::BitcoinV2::Proto::mod_Input::OneOfclaiming_script as ClaimingScript;
        use tw_proto::BitcoinV2::Proto::mod_Output::OneOfto_recipient as Recipient;
        use tw_proto::Utxo::Proto as UtxoProto;

        let my_address = "bc1qvrt7ukvhvmdny0a3j9k8l8jasx92lrqm30t2u2";
        let utxo = |txid: &str, vout: u32, value: i64| Proto::Input {
            out_point: Some(UtxoProto::OutPoint {
                hash: txid
                    .decode_hex()
                    .unwrap()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .into(),
                vout,
            }),
            value,
            sighash_type: 1,
            claiming_script: ClaimingScript::receiver_address(my_address.into()),
            ..Default::default()
        };

        let builder = Proto::TransactionBuilder {
            version: Proto::TransactionVersion::V1,
            inputs: vec![
                utxo(
                    "b33082a5fad105c1d9712e8d503971fe4d84713065bd323fd1019636ed940e8d",
                    1,
                    30_269,
                ),
                utxo(
                    "1f62c18bfc5f8293a2b7b061587c427bf830fb224289f9a806e6ad48de6a4c7d",
                    1,
                    4_863,
                ),
                utxo(
                    "71c3343dfca5f1914e1bfc04153517d73650cb9c931e8511d24d1f5290120f6f",
                    0,
                    300,
                ),
            ],
            outputs: vec![Proto::Output {
                value: 28_035,
                to_recipient: Recipient::to_address(
                    "bc1q2dsdlq3343vk29runkgv4yc292hmq53jedfjmp".into(),
                ),
            }],
            input_selector: Proto::InputSelector::UseAll,
            dust_policy: Proto::mod_TransactionBuilder::OneOfdust_policy::fixed_dust_threshold(546),
            ..Default::default()
        };

        let input = Proto::SigningInput {
            private_keys: vec![
                "9ea2172511ed73ae0096be8e593c3b75631700edaf729f1abbae607314a20e35"
                    .decode_hex()
                    .unwrap()
                    .into(),
            ],
            chain_info: Some(Proto::ChainInfo {
                p2pkh_prefix: 0,
                p2sh_prefix: 5,
                hrp: "bc".into(),
            }),
            transaction: Proto::mod_SigningInput::OneOftransaction::builder(builder),
            ..Default::default()
        };
        bench_sign(bencher, CoinType::Bitcoin, serialize(&input).unwrap());
    }

    #[divan::bench]
    fn solana_transfer(bencher: Bencher) {
        use tw_proto::Solana::Proto;
        use tw_proto::Solana::Proto::mod_SigningInput::OneOftransaction_type as TransactionType;

        let input = Proto::SigningInput {
            private_key: base58::decode(
                "A7psj2GW7ZMdY4E5hJq14KMeYg7HFjULSsWSrTXZLvYr",
                Alphabet::Bitcoin,
            )
            .unwrap()
            .into(),
            recent_blockhash: "11111111111111111111111111111111".into(),
            transaction_type: TransactionType::transfer_transaction(Proto::Transfer {
                recipient: "EN2sCsJ1WDV8UFqsiTXHcUPUxQ4juE71eCknHYYMifkd".into(),
                value: 42,
                ..Proto::Transfer::default()
            }),
            ..Proto::SigningInput::default()
        };
        bench_sign(bencher, CoinType::Solana, serialize(&input).unwrap());
    }
}

mod address {
    use super::*;

    const COINS: [CoinType; 4] = [
        CoinType::Ethereum,
        CoinType::Bitcoin,
        CoinType::Solana,
        CoinType::Cosmos,
    ];

    fn private_key() -> PrivateKey {
        PrivateKey::new(
            "afeefca74d9a325cf1d6b6911d61a65c32afa8e02bd5e78e2e4ac2910bab45f5"
                .decode_hex()
                .unwrap(),
        )
        .unwrap()
    }

    #[divan::bench(args = COINS)]
    fn derive_from_public_key(bencher: Bencher, coin: CoinType) {
        let ty = get_coin_item(coin).unwrap().public_key_type;
        let public_key = private_key().get_public_key_by_type(ty).unwrap();
        bencher.bench_local(|| {
            AnyAddress::with_public_key(
                coin,
                black_box(public_key.clone()),
                Derivation::Default,
                None,
            )
            .unwrap()
        });
    }

    #[divan::bench(args = COINS)]
    fn validate(bencher: Bencher, coin: CoinType) {
        let ty = get_coin_item(coin).unwrap().public_key_type;
        let public_key = private_key().get_public_key_by_type(ty).unwrap();
        let address = AnyAddress::with_public_key(coin, public_key, Derivation::Default, None)
            .unwrap()
            .description()
            .to_string();
        bencher.bench_local(|| {
            assert!(AnyAddress::is_valid(coin, black_box(&address), None));
        });
    }
}
