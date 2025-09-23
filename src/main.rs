use clap::{Parser, Subcommand};
use frost_core::{Ciphersuite, Signature};
use rand::thread_rng;
use serde_json;
use std::fs;
use std::process;

/// A simple signing verification tool that ingests ZF FROST config files & signatures files
/// to verify signatures made with the ZF FROST CLI tools.
#[derive(Parser)]
#[command(name = "frost-verify")]
#[command(about = "Verify FROST signatures")]
#[command(version = "0.1.0")]
struct Args {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify a FROST signature
    Verify {
        /// Public key package to use. Must be a file with a JSON-encoded package.
        #[arg(short = 'P', long, default_value = "public-key-package.json")]
        public_key_package: String,

        /// The message file to verify against. The raw message bytes will be read from this file.
        #[arg(short = 'm', long)]
        message: String,

        /// The signature file. Must contain the raw binary signature bytes.
        #[arg(short = 's', long)]
        signature: String,

        /// The ciphersuite to use for verification.
        #[arg(short = 'c', long, default_value = "ed25519")]
        ciphersuite: String,

        /// Quiet mode - no output, just exit codes (0 = success, 1 = failure)
        #[arg(short = 'q', long)]
        quiet: bool,
    },
    /// Generate test signature data for verification testing
    TestSign {
        /// The message file to be signed. The raw message bytes will be read from this file.
        #[arg(short = 'm', long)]
        message: String,

        /// The signature file to output. Will contain the raw binary signature bytes.
        #[arg(short = 's', long)]
        signature: String,

        /// Public key package file to output. Will be a JSON-encoded package.
        #[arg(short = 'P', long, default_value = "public-key-package.json")]
        public_key_package: String,

        /// The ciphersuite to use for signing.
        #[arg(short = 'c', long, default_value = "ed25519")]
        ciphersuite: String,

        /// Quiet mode - no output, just exit codes (0 = success, 1 = failure)
        #[arg(short = 'q', long)]
        quiet: bool,
    },
}

fn read_message_file(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let contents = fs::read(path)?;
    Ok(contents)
}

fn read_signature_file(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let contents = fs::read(path)?;
    Ok(contents)
}

fn verify_signature<C: Ciphersuite>(
    public_key_package_path: &str,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<bool, Box<dyn std::error::Error>> {
    // Read and parse the public key package
    let pubkey_json = fs::read_to_string(public_key_package_path)?;
    let public_key_package: frost_core::keys::PublicKeyPackage<C> =
        serde_json::from_str(&pubkey_json)?;

    // Deserialize the signature
    let signature = match Signature::<C>::deserialize(signature_bytes) {
        Ok(sig) => sig,
        Err(e) => {
            return Err(format!("Failed to deserialize signature: {}", e).into());
        }
    };

    // Perform verification
    let verification_result = public_key_package
        .verifying_key()
        .verify(message, &signature);

    Ok(verification_result.is_ok())
}

fn test_sign<C: Ciphersuite>(
    message: &[u8],
    signature_file: &str,
    public_key_package_file: &str,
    quiet: bool,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let mut rng = thread_rng();

    // Generate a 2-of-2 FROST key share but we'll only use one for signing
    // This creates a valid PublicKeyPackage that can be verified
    let (shares, pubkey_package) = frost_core::keys::generate_with_dealer(
        2, // max_signers = 2
        2, // min_signers = 2
        frost_core::keys::IdentifierList::<C>::Default,
        &mut rng,
    )?;

    // Create key packages for both shares
    let key_packages: std::collections::BTreeMap<_, _> = shares
        .iter()
        .map(|(identifier, secret_share)| {
            (*identifier, frost_core::keys::KeyPackage::try_from(secret_share.clone()).unwrap())
        })
        .collect();

    // Generate signing nonces and commitments for both participants
    let mut nonces_map = std::collections::BTreeMap::new();
    let mut commitments_map = std::collections::BTreeMap::new();

    for (identifier, key_package) in &key_packages {
        let (nonces, commitments) = frost_core::round1::commit(key_package.signing_share(), &mut rng);
        nonces_map.insert(*identifier, nonces);
        commitments_map.insert(*identifier, commitments);
    }

    // Create a signing package with all commitments
    let signing_package = frost_core::SigningPackage::new(commitments_map, message);

    // Generate signature shares for both participants
    let mut signature_shares = std::collections::BTreeMap::new();
    for (identifier, key_package) in &key_packages {
        let nonces = &nonces_map[identifier];
        let signature_share = frost_core::round2::sign(&signing_package, nonces, key_package)?;
        signature_shares.insert(*identifier, signature_share);
    }

    // Aggregate the signatures
    let group_signature = frost_core::aggregate(&signing_package, &signature_shares, &pubkey_package)?;

    // Write the signature file as raw bytes
    let signature_bytes = group_signature.serialize()?;
    fs::write(signature_file, signature_bytes)?;

    // Write the public key package as JSON
    let pubkey_json = serde_json::to_string_pretty(&pubkey_package)?;
    fs::write(public_key_package_file, pubkey_json)?;

    if !quiet {
        Ok(Some(format!(
            "✅ Test signature and public key package generated:\n  Signature: {}\n  Public key package: {}",
            signature_file, public_key_package_file
        )))
    } else {
        Ok(None)
    }
}

fn main() {
    let args = Args::parse();

    let result = match &args.command {
        Commands::Verify {
            public_key_package,
            message,
            signature,
            ciphersuite,
            quiet,
        } => run_verify(public_key_package, message, signature, ciphersuite, *quiet),
        Commands::TestSign {
            message,
            signature,
            public_key_package,
            ciphersuite,
            quiet,
        } => run_test_sign(message, signature, public_key_package, ciphersuite, *quiet),
    };

    match result {
        Ok(success_msg) => {
            if let Some(msg) = success_msg {
                println!("{}", msg);
            }
            process::exit(0);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(1);
        }
    }
}

fn run_verify(
    public_key_package: &str,
    message: &str,
    signature: &str,
    ciphersuite: &str,
    quiet: bool,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    // Read the message
    let message_bytes = read_message_file(message)?;

    // Read the signature
    let signature_bytes = read_signature_file(signature)?;

    // Verify based on ciphersuite
    let is_valid = match ciphersuite {
        "ed25519" => verify_signature::<frost_ed25519::Ed25519Sha512>(
            public_key_package,
            &message_bytes,
            &signature_bytes,
        )?,
        "secp256k1-tr" => verify_signature::<frost_secp256k1_tr::Secp256K1Sha256TR>(
            public_key_package,
            &message_bytes,
            &signature_bytes,
        )?,
        _ => {
            return Err(format!("Unsupported ciphersuite: {}", ciphersuite).into());
        }
    };

    if is_valid {
        if !quiet {
            Ok(Some("✅ Signature verification: PASSED".to_string()))
        } else {
            Ok(None)
        }
    } else {
        if !quiet {
            return Err("❌ Signature verification: FAILED".into());
        } else {
            return Err("verification failed".into());
        }
    }
}

fn run_test_sign(
    message: &str,
    signature: &str,
    public_key_package: &str,
    ciphersuite: &str,
    quiet: bool,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    // Read the message
    let message_bytes = read_message_file(message)?;

    // Generate test signature and public key package based on ciphersuite
    match ciphersuite {
        "ed25519" => test_sign::<frost_ed25519::Ed25519Sha512>(
            &message_bytes,
            signature,
            public_key_package,
            quiet,
        ),
        "secp256k1-tr" => test_sign::<frost_secp256k1_tr::Secp256K1Sha256TR>(
            &message_bytes,
            signature,
            public_key_package,
            quiet,
        ),
        _ => Err(format!("Unsupported ciphersuite: {}", ciphersuite).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_files_are_written_and_read_as_binary() -> Result<(), Box<dyn std::error::Error>> {
        let temp_dir = tempfile::tempdir()?;
        let signature_path = temp_dir.path().join("signature.bin");
        let public_key_path = temp_dir.path().join("public-key-package.json");

        test_sign::<frost_ed25519::Ed25519Sha512>(
            b"integration-test-message",
            signature_path.to_str().unwrap(),
            public_key_path.to_str().unwrap(),
            true,
        )?;

        let signature_bytes = std::fs::read(&signature_path)?;
        assert_eq!(signature_bytes.len(), 64, "signature must be 64 bytes");

        let read_back = read_signature_file(signature_path.to_str().unwrap())?;
        assert_eq!(signature_bytes, read_back, "read signature should match bytes on disk");

        Ok(())
    }
}
