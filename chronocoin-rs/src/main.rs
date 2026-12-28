//! Standalone ChronoCoin Rust node CLI (`chronocoin-core`).
//!
//! Subcommands:
//!   status --data-dir <dir>
//!   mine   --data-dir <dir> --miner <addr> [--count <n>]
//!   keygen --version <1|2> [--out <keystore>]
//!   wallet new [--words <12|24>]
//!   wallet verify --mnemonic "<words>"
//!   wallet derive-v1 --mnemonic "<words>" [--out <keystore>] [--passphrase <p>] [--account <n>] [--index <n>]
//!   wallet derive-v2 --mnemonic "<words>" [--out <keystore>] [--passphrase <p>] [--account <n>] [--index <n>]
//!   wallet unlock --file <keystore>
//!   serve  --data-dir <dir> [--bind <host:port>] [--peer <host:port>]
//!   sync   --data-dir <dir> --peer <host:port>

use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chronocoin_core::chain::ChainState;
use chronocoin_core::constants::{
    DEFAULT_RANDOMX_SEED_KEY, TESTNET_HALVING_INTERVAL, TESTNET_RANDOMX_SEED_INTERVAL,
};
use chronocoin_core::crypto::{encode_address, encode_secp256k1_spki_der, verify_address};
use chronocoin_core::native::{MlDsa65, RandomXLight};
use chronocoin_core::p2p::P2pNode;
use chronocoin_core::storage::{load_or_init_chain, BlockStore, StateSnapshot};
use chronocoin_core::wallet::{
    derive_v1_account, derive_v2_account, derive_v2_key_seed, entropy_to_bip39_mnemonic,
    load_keystore_file, save_keystore_file, seed_from_bip39_mnemonic, validate_bip39_mnemonic,
    KeystoreEntry, DEFAULT_KEYSTORE_ITERATIONS,
};
use k256::ecdsa::SigningKey;

fn now_utc() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            out.push(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

fn require_keystore_pass() -> String {
    match std::env::var("CHRONOCOIN_KEYSTORE_PASS") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            eprintln!("CHRONOCOIN_KEYSTORE_PASS env var must be set and non-empty for encrypted keystore files");
            std::process::exit(1);
        }
    }
}

fn print_usage() {
    eprintln!(
        "chronocoin-core (experimental, unaudited testnet prototype)\n\n\
         Usage:\n\
           chronocoin-core status --data-dir <DIR>\n\
           chronocoin-core mine   --data-dir <DIR> --miner <ADDR> [--count <N>]\n\
           chronocoin-core keygen --version <1|2> [--out <KEYSTORE>]\n\
           chronocoin-core wallet new [--words <12|24>]\n\
           chronocoin-core wallet verify --mnemonic \"<WORDS>\"\n\
           chronocoin-core wallet derive-v1 --mnemonic \"<WORDS>\" [--out <KEYSTORE>] [--passphrase <P>] [--account <N>] [--index <N>]\n\
           chronocoin-core wallet derive-v2 --mnemonic \"<WORDS>\" [--out <KEYSTORE>] [--passphrase <P>] [--account <N>] [--index <N>]\n\
           chronocoin-core wallet unlock --file <KEYSTORE>\n\
           chronocoin-core serve  --data-dir <DIR> [--bind <HOST:PORT>] [--peer <HOST:PORT> ...]\n\
           chronocoin-core sync   --data-dir <DIR> --peer <HOST:PORT>"
    );
}

fn os_entropy(buf: &mut [u8]) {
    let rc = unsafe { libc::getentropy(buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    assert_eq!(rc, 0, "OS entropy failed");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];

    match cmd {
        "status" => {
            let data_dir = flag_value(rest, "--data-dir").unwrap_or_else(|| "./rs_data".into());
            let store = BlockStore::open(&data_dir).expect("open BlockStore");
            let mut rx =
                RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY).expect("load native librandomx");
            let mldsa = MlDsa65::load().ok();
            let base = ChainState::testnet(TESTNET_HALVING_INTERVAL, TESTNET_RANDOMX_SEED_INTERVAL);
            let chain = load_or_init_chain(&store, base, now_utc(), &mut rx, mldsa.as_ref())
                .expect("load chain");
            let expected_snap = StateSnapshot::from_chain(&chain);
            let state_status = match store.load_state_snapshot() {
                Ok(Some(saved)) if saved == expected_snap => "ok (matches blocks.bin)",
                Ok(Some(_)) => "stale/mismatch (run mine/sync or re-save)",
                Ok(None) => "missing (will be created on mine/sync)",
                Err(e) => {
                    eprintln!("warning: state.bin check failed: {e}");
                    "corrupt/unreadable"
                }
            };
            println!("chain_id:      {}", chain.chain_id);
            println!("height:        {}", chain.height());
            println!("tip_hash:      {}", hex::encode(chain.tip_hash()));
            println!("total_work:    {}", chain.total_work);
            println!("total_issued:  {} base units", chain.total_issued);
            println!("accounts:      {}", chain.balances.len());
            println!("data_file:     {}", store.path().display());
            println!("state_file:    {} ({state_status})", store.state_path().display());
        }
        "mine" => {
            let data_dir = flag_value(rest, "--data-dir").unwrap_or_else(|| "./rs_data".into());
            let miner = flag_value(rest, "--miner").unwrap_or_else(|| {
                eprintln!("--miner <ADDR> is required");
                std::process::exit(1);
            });
            if verify_address(&miner).is_none() {
                eprintln!("invalid miner address checksum: {miner}");
                std::process::exit(1);
            }
            let count: u64 = flag_value(rest, "--count")
                .map(|s| s.parse().expect("invalid --count"))
                .unwrap_or(1)
                .clamp(1, 20);

            let store = BlockStore::open(&data_dir).expect("open BlockStore");
            let mut rx =
                RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY).expect("load native librandomx");
            let mldsa = MlDsa65::load().ok();
            let base = ChainState::testnet(TESTNET_HALVING_INTERVAL, TESTNET_RANDOMX_SEED_INTERVAL);
            let mut chain = load_or_init_chain(&store, base, now_utc(), &mut rx, mldsa.as_ref())
                .expect("load chain");

            for _ in 0..count {
                let prev_ts = chain.blocks.last().unwrap().header.timestamp;
                let ts = now_utc().max(prev_ts + 1);
                let block = chain
                    .mine_next_block(&miner, vec![], ts, &mut rx)
                    .expect("mine block");
                let h = chain
                    .add_block(block.clone(), ts, &mut rx, mldsa.as_ref())
                    .expect("validate mined block");
                store.append_block(&block).expect("persist block");
                store
                    .save_state_snapshot(&chain)
                    .expect("persist state.bin snapshot");
                println!(
                    "mined height={} hash={} total_work={}",
                    chain.height(),
                    hex::encode(h),
                    chain.total_work
                );
            }
            let bal = chain.balances.get(&miner).copied().unwrap_or(0);
            println!("miner_balance: {} base units", bal);
        }
        "serve" => {
            let data_dir = flag_value(rest, "--data-dir").unwrap_or_else(|| "./rs_data".into());
            let bind_addr =
                flag_value(rest, "--bind").unwrap_or_else(|| "127.0.0.1:18333".into());
            let peers = flag_values(rest, "--peer");

            let store = BlockStore::open(&data_dir).expect("open BlockStore");
            let mut rx =
                RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY).expect("load native librandomx");
            let mldsa = MlDsa65::load().ok();
            let base = ChainState::testnet(TESTNET_HALVING_INTERVAL, TESTNET_RANDOMX_SEED_INTERVAL);
            let chain = load_or_init_chain(&store, base, now_utc(), &mut rx, mldsa.as_ref())
                .expect("load chain");
            store
                .save_state_snapshot(&chain)
                .expect("persist initial state.bin snapshot");
            let start_height = chain.height();
            let start_tip = hex::encode(chain.tip_hash());

            let node = P2pNode::new(chain, store);
            for p in &peers {
                node.add_peer(p);
            }
            let listening = node.spawn_server(&bind_addr).expect("start P2P TCP server");
            println!("chronocoin-core P2P listening on {listening}");
            println!("height={start_height} tip={start_tip}");

            for p in &peers {
                match node.sync_from_peer(p, now_utc(), &mut rx, mldsa.as_ref()) {
                    Ok(n) => {
                        if n > 0 {
                            let c = node.chain.lock().unwrap();
                            node.store
                                .save_state_snapshot(&c)
                                .expect("persist state.bin snapshot");
                        }
                        println!("initial sync from {p}: +{n} blocks");
                    }
                    Err(e) => eprintln!("initial sync from {p} failed: {e}"),
                }
            }
            println!("Press Ctrl+C to stop.");
            loop {
                thread::sleep(Duration::from_secs(10));
                let active_peers: Vec<String> = node.peers.lock().unwrap().iter().cloned().collect();
                for p in active_peers {
                    if let Ok(n) = node.sync_from_peer(&p, now_utc(), &mut rx, mldsa.as_ref()) {
                        if n > 0 {
                            let c = node.chain.lock().unwrap();
                            if let Err(e) = node.store.save_state_snapshot(&c) {
                                eprintln!("warning: save state.bin failed: {e}");
                            }
                            println!(
                                "synced +{n} from {p} -> height={} tip={}",
                                c.height(),
                                hex::encode(c.tip_hash())
                            );
                        }
                    }
                }
            }
        }
        "sync" => {
            let data_dir = flag_value(rest, "--data-dir").unwrap_or_else(|| "./rs_data".into());
            let peer = flag_value(rest, "--peer").unwrap_or_else(|| {
                eprintln!("--peer <HOST:PORT> is required");
                std::process::exit(1);
            });
            let store = BlockStore::open(&data_dir).expect("open BlockStore");
            let mut rx =
                RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY).expect("load native librandomx");
            let mldsa = MlDsa65::load().ok();
            let base = ChainState::testnet(TESTNET_HALVING_INTERVAL, TESTNET_RANDOMX_SEED_INTERVAL);
            let chain = load_or_init_chain(&store, base, now_utc(), &mut rx, mldsa.as_ref())
                .expect("load chain");

            let node = P2pNode::new(chain, store);
            match node.sync_from_peer(&peer, now_utc(), &mut rx, mldsa.as_ref()) {
                Ok(n) => {
                    let c = node.chain.lock().unwrap();
                    if n > 0 {
                        node.store
                            .save_state_snapshot(&c)
                            .expect("persist state.bin snapshot");
                    }
                    println!(
                        "synced={n} height={} tip={} total_work={}",
                        c.height(),
                        hex::encode(c.tip_hash()),
                        c.total_work
                    );
                }
                Err(e) => {
                    eprintln!("sync failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "wallet" => {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("");
            let sub_args = if rest.len() > 1 { &rest[1..] } else { &[] };
            match sub {
                "new" => {
                    let words: usize = flag_value(sub_args, "--words")
                        .map(|s| s.parse().expect("invalid --words"))
                        .unwrap_or(12);
                    let entropy_len = match words {
                        12 => 16,
                        15 => 20,
                        18 => 24,
                        21 => 28,
                        24 => 32,
                        other => {
                            eprintln!("unsupported --words {other} (use 12, 15, 18, 21, or 24)");
                            std::process::exit(1);
                        }
                    };
                    let mut entropy = vec![0u8; entropy_len];
                    os_entropy(&mut entropy);
                    let phrase =
                        entropy_to_bip39_mnemonic(&entropy).expect("encode BIP-39 mnemonic");
                    println!("words:         {words}");
                    println!("entropy_bits:  {}", entropy_len * 8);
                    println!("mnemonic:      {phrase}");
                    eprintln!("WARNING: Store this mnemonic securely offline. Never commit or share it.");
                }
                "verify" => {
                    let phrase = flag_value(sub_args, "--mnemonic").unwrap_or_else(|| {
                        eprintln!("--mnemonic \"<WORDS>\" is required");
                        std::process::exit(1);
                    });
                    match validate_bip39_mnemonic(&phrase) {
                        Ok(entropy) => {
                            let count = phrase.split_whitespace().count();
                            println!("valid:         true");
                            println!("words:         {count}");
                            println!("entropy_bytes: {}", entropy.len());
                        }
                        Err(e) => {
                            eprintln!("valid:         false ({e})");
                            std::process::exit(1);
                        }
                    }
                }
                "derive-v1" => {
                    let phrase = flag_value(sub_args, "--mnemonic").unwrap_or_else(|| {
                        eprintln!("--mnemonic \"<WORDS>\" is required");
                        std::process::exit(1);
                    });
                    let passphrase = flag_value(sub_args, "--passphrase").unwrap_or_default();
                    let account: u32 = flag_value(sub_args, "--account")
                        .map(|s| s.parse().expect("invalid --account"))
                        .unwrap_or(0);
                    let index: u32 = flag_value(sub_args, "--index")
                        .map(|s| s.parse().expect("invalid --index"))
                        .unwrap_or(0);
                    let out_path = flag_value(sub_args, "--out");
                    let master_seed = match seed_from_bip39_mnemonic(&phrase, &passphrase) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("invalid mnemonic: {e}");
                            std::process::exit(1);
                        }
                    };
                    let (sk, spki, addr) =
                        derive_v1_account(&master_seed, account, index).expect("derive v1 account");
                    let v2_xi = derive_v2_key_seed(&master_seed, account, index);
                    println!("account:       {account}");
                    println!("index:         {index}");
                    println!("v1_address:    {addr}");
                    println!("v1_public_key: {}", hex::encode(&spki));
                    if let Some(path) = out_path {
                        let ks_pass = require_keystore_pass();
                        let entry = KeystoreEntry {
                            sig_version: 1,
                            address: addr,
                            public_key: spki,
                            secret_key: sk.to_bytes().to_vec(),
                        };
                        save_keystore_file(
                            Path::new(&path),
                            &entry,
                            &ks_pass,
                            DEFAULT_KEYSTORE_ITERATIONS,
                        )
                        .expect("save encrypted keystore");
                        println!("saved_keystore: {path} (CK01, chmod 0600)");
                    } else {
                        println!("v1_secret_key: {}", hex::encode(sk.to_bytes()));
                        println!("v2_seed_xi:    {}", hex::encode(v2_xi));
                        eprintln!("WARNING: Store secret keys securely (or pass --out <FILE> with CHRONOCOIN_KEYSTORE_PASS).");
                    }
                    eprintln!("TIP: Use `wallet derive-v2` to expand the deterministic ML-DSA-65 (FIPS 204) keypair via KeyGen_internal(xi).");
                }
                "derive-v2" => {
                    let phrase = flag_value(sub_args, "--mnemonic").unwrap_or_else(|| {
                        eprintln!("--mnemonic \"<WORDS>\" is required");
                        std::process::exit(1);
                    });
                    let passphrase = flag_value(sub_args, "--passphrase").unwrap_or_default();
                    let account: u32 = flag_value(sub_args, "--account")
                        .map(|s| s.parse().expect("invalid --account"))
                        .unwrap_or(0);
                    let index: u32 = flag_value(sub_args, "--index")
                        .map(|s| s.parse().expect("invalid --index"))
                        .unwrap_or(0);
                    let out_path = flag_value(sub_args, "--out");
                    let master_seed = match seed_from_bip39_mnemonic(&phrase, &passphrase) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("invalid mnemonic: {e}");
                            std::process::exit(1);
                        }
                    };
                    let (pk, sk, addr) = derive_v2_account(&master_seed, account, index);
                    println!("account:          {account}");
                    println!("index:            {index}");
                    println!("sig_version:      2 (ML-DSA-65 / NIST FIPS 204 seeded)");
                    println!("v2_address:       {addr}");
                    println!("public_key_bytes: {}", pk.len());
                    println!("secret_key_bytes: {}", sk.len());
                    if let Some(path) = out_path {
                        let ks_pass = require_keystore_pass();
                        let entry = KeystoreEntry {
                            sig_version: 2,
                            address: addr,
                            public_key: pk,
                            secret_key: sk,
                        };
                        save_keystore_file(
                            Path::new(&path),
                            &entry,
                            &ks_pass,
                            DEFAULT_KEYSTORE_ITERATIONS,
                        )
                        .expect("save encrypted keystore");
                        println!("saved_keystore: {path} (CK01, chmod 0600)");
                    } else {
                        println!("v2_public_key:    {}", hex::encode(&pk));
                        println!("v2_secret_key:    {}", hex::encode(&sk));
                        eprintln!("WARNING: Store secret keys securely (or pass --out <FILE> with CHRONOCOIN_KEYSTORE_PASS).");
                    }
                }
                "unlock" => {
                    let path = flag_value(sub_args, "--file").unwrap_or_else(|| {
                        eprintln!("--file <KEYSTORE> is required");
                        std::process::exit(1);
                    });
                    let ks_pass = require_keystore_pass();
                    match load_keystore_file(Path::new(&path), &ks_pass) {
                        Ok(entry) => {
                            println!("valid:            true");
                            println!("sig_version:      {}", entry.sig_version);
                            println!("address:          {}", entry.address);
                            println!("public_key_bytes: {}", entry.public_key.len());
                            println!("secret_key_bytes: {}", entry.secret_key.len());
                        }
                        Err(e) => {
                            eprintln!("unlock failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                _ => {
                    print_usage();
                    std::process::exit(1);
                }
            }
        }
        "keygen" => {
            let ver: u8 = flag_value(rest, "--version")
                .map(|s| s.parse().expect("invalid --version"))
                .unwrap_or(2);
            let out_path = flag_value(rest, "--out");
            match ver {
                1 => {
                    let mut seed = [0u8; 32];
                    os_entropy(&mut seed);
                    let sk = SigningKey::from_bytes((&seed).into()).expect("valid secp256k1 key");
                    let pt = sk.verifying_key().to_encoded_point(false);
                    let spki = encode_secp256k1_spki_der(pt.as_bytes()).unwrap();
                    let addr = encode_address(1, &spki);
                    println!("sig_version:   1 (ECDSA secp256k1)");
                    println!("address:       {addr}");
                    println!("public_key:    {}", hex::encode(&spki));
                    if let Some(path) = out_path {
                        let ks_pass = require_keystore_pass();
                        let entry = KeystoreEntry {
                            sig_version: 1,
                            address: addr,
                            public_key: spki,
                            secret_key: seed.to_vec(),
                        };
                        save_keystore_file(
                            Path::new(&path),
                            &entry,
                            &ks_pass,
                            DEFAULT_KEYSTORE_ITERATIONS,
                        )
                        .expect("save encrypted keystore");
                        println!("saved_keystore: {path} (CK01, chmod 0600)");
                    } else {
                        println!("secret_key:    {}", hex::encode(seed));
                        eprintln!("WARNING: Store secret_key securely (or pass --out <FILE> with CHRONOCOIN_KEYSTORE_PASS).");
                    }
                }
                2 => {
                    let mldsa = MlDsa65::load().expect("load native liboqs");
                    let (pk, sk) = mldsa.keypair().expect("ML-DSA-65 keypair");
                    let addr = encode_address(2, &pk);
                    println!("sig_version:   2 (ML-DSA-65 / NIST FIPS 204)");
                    println!("address:       {addr}");
                    println!("public_key_bytes: {}", pk.len());
                    println!("secret_key_bytes: {}", sk.len());
                    if let Some(path) = out_path {
                        let ks_pass = require_keystore_pass();
                        let entry = KeystoreEntry {
                            sig_version: 2,
                            address: addr,
                            public_key: pk,
                            secret_key: sk,
                        };
                        save_keystore_file(
                            Path::new(&path),
                            &entry,
                            &ks_pass,
                            DEFAULT_KEYSTORE_ITERATIONS,
                        )
                        .expect("save encrypted keystore");
                        println!("saved_keystore: {path} (CK01, chmod 0600)");
                    } else {
                        println!("public_key:    {}", hex::encode(&pk));
                        println!("secret_key:    {}", hex::encode(&sk));
                        eprintln!("WARNING: Store secret_key securely (or pass --out <FILE> with CHRONOCOIN_KEYSTORE_PASS).");
                    }
                }
                other => {
                    eprintln!("unsupported --version {other} (use 1 or 2)");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            print_usage();
            std::process::exit(1);
        }
    }
}
