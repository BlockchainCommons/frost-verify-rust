use clap::{ArgGroup, Parser, Subcommand};
use frost_core::{Ciphersuite, Signature};
use rand::thread_rng;
use serde::Deserialize;
use serde_json;
use std::collections::BTreeMap;
use std::fs;
use std::process;

/// Represents a FROST credential file with groups.
#[derive(Debug, Deserialize)]
struct CredentialFile {
    pub group: BTreeMap<String, Group>,
}

/// A FROST group containing the public key package.
#[derive(Debug, Deserialize)]
struct Group {
    pub ciphersuite: String,
    pub public_key_package: String,
}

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
    #[command(group(
        ArgGroup::new("pubkey_source")
            .required(true)
            .args(&["public_key_package", "credential"]),
    ))]
    Verify {
        /// Public key package to use. Must be a file with a JSON-encoded package.
        #[arg(short = 'P', long)]
        public_key_package: Option<String>,

        /// Credential file to use. Must be a TOML file with a group containing public_key_package.
        #[arg(short = 'C', long)]
        credential: Option<String>,

        /// The message file to verify against. The raw message bytes will be read from this file.
        #[arg(short = 'm', long)]
        message: String,

        /// The signature file. Must contain the raw binary signature bytes.
        #[arg(short = 's', long)]
        signature: String,

        /// The ciphersuite to use for verification. Auto-detected from credential file if --credential is used.
        #[arg(short = 'c', long)]
        ciphersuite: Option<String>,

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

fn normalize_ciphersuite(ciphersuite: &str) -> &str {
    // Normalize various ciphersuite formats to their canonical short names
    match ciphersuite {
        "FROST-ED25519-SHA512-v1" | "ed25519" => "ed25519",
        "FROST-secp256k1-SHA256-TR-v1" | "secp256k1-tr" => "secp256k1-tr",
        "FROST(Pallas, BLAKE2b-512)" | "redpallas" => "redpallas",
        _ => ciphersuite,
    }
}

fn read_credential_file(path: &str) -> Result<(Vec<u8>, String), Box<dyn std::error::Error>> {
    let contents = fs::read_to_string(path)?;
    let credential: CredentialFile = toml::from_str(&contents)?;

    // Get the first (and typically only) group from the credential file
    let group = credential.group.values().next()
        .ok_or("No group found in credential file")?;

    // Decode the hex-encoded public key package
    let pubkey_bytes = hex::decode(&group.public_key_package)
        .map_err(|e| format!("Failed to decode public_key_package hex: {}", e))?;

    // Normalize the ciphersuite to canonical form
    let normalized_ciphersuite = normalize_ciphersuite(&group.ciphersuite).to_string();

    Ok((pubkey_bytes, normalized_ciphersuite))
}fn verify_signature<C: Ciphersuite>(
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

fn verify_signature_from_bytes<C: Ciphersuite>(
    public_key_package_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<bool, Box<dyn std::error::Error>> {
    // Deserialize the public key package from bytes using postcard
    // (frost-client uses postcard serialization for TOML credential files)
    let public_key_package = postcard::from_bytes::<frost_core::keys::PublicKeyPackage<C>>(public_key_package_bytes)
        .map_err(|e| format!("Failed to deserialize public_key_package: {}", e))?;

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
            credential,
            message,
            signature,
            ciphersuite,
            quiet,
        } => run_verify(public_key_package.as_deref(), credential.as_deref(), message, signature, ciphersuite.as_deref(), *quiet),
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
    public_key_package: Option<&str>,
    credential: Option<&str>,
    message: &str,
    signature: &str,
    ciphersuite: Option<&str>,
    quiet: bool,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    // Read the message
    let message_bytes = read_message_file(message)?;

    // Read the signature
    let signature_bytes = read_signature_file(signature)?;

    // Determine the source of the public key package and ciphersuite
    let (pubkey_bytes, detected_ciphersuite) = if let Some(cred_path) = credential {
        // Read from credential file
        let (bytes, cs) = read_credential_file(cred_path)?;
        (Some(bytes), cs)
    } else if public_key_package.is_some() {
        // Use JSON file - we'll read it in the verify_signature function
        // For now, use the provided ciphersuite or default
        (None, ciphersuite.unwrap_or("ed25519").to_string())
    } else {
        return Err("Either --public-key-package or --credential must be provided".into());
    };

    // Use provided ciphersuite or the one detected from credential
    let final_ciphersuite = ciphersuite.unwrap_or(&detected_ciphersuite);

    // Normalize the ciphersuite to handle different formats
    let normalized = normalize_ciphersuite(final_ciphersuite);

    // Verify based on ciphersuite
    let is_valid = if let Some(bytes) = pubkey_bytes {
        // Verify from credential file bytes
        match normalized {
            "ed25519" => verify_signature_from_bytes::<frost_ed25519::Ed25519Sha512>(
                &bytes,
                &message_bytes,
                &signature_bytes,
            )?,
            "secp256k1-tr" => verify_signature_from_bytes::<frost_secp256k1_tr::Secp256K1Sha256TR>(
                &bytes,
                &message_bytes,
                &signature_bytes,
            )?,
            _ => {
                return Err(format!("Unsupported ciphersuite: {} (normalized: {})", final_ciphersuite, normalized).into());
            }
        }
    } else {
        // Verify from JSON file
        let pkg_path = public_key_package.unwrap(); // Safe because we checked above
        match normalized {
            "ed25519" => verify_signature::<frost_ed25519::Ed25519Sha512>(
                pkg_path,
                &message_bytes,
                &signature_bytes,
            )?,
            "secp256k1-tr" => verify_signature::<frost_secp256k1_tr::Secp256K1Sha256TR>(
                pkg_path,
                &message_bytes,
                &signature_bytes,
            )?,
            _ => {
                return Err(format!("Unsupported ciphersuite: {} (normalized: {})", final_ciphersuite, normalized).into());
            }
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

    #[test]
    fn credential_file_verification_works() -> Result<(), Box<dyn std::error::Error>> {
        let temp_dir = tempfile::tempdir()?;
        let message_path = temp_dir.path().join("message.txt");
        let signature_path = temp_dir.path().join("signature.bin");
        let credential_path = temp_dir.path().join("credential.toml");

        let message = b"Test message for credential verification";
        fs::write(&message_path, message)?;

        // Generate a test signature using secp256k1-tr
        let mut rng = rand::thread_rng();
        let (shares, pubkey_package) = frost_core::keys::generate_with_dealer(
            2, 2,
            frost_core::keys::IdentifierList::<frost_secp256k1_tr::Secp256K1Sha256TR>::Default,
            &mut rng,
        )?;

        // Create key packages and sign
        let key_packages: std::collections::BTreeMap<_, _> = shares
            .iter()
            .map(|(id, share)| (*id, frost_core::keys::KeyPackage::try_from(share.clone()).unwrap()))
            .collect();

        let mut nonces_map = std::collections::BTreeMap::new();
        let mut commitments_map = std::collections::BTreeMap::new();

        for (id, kp) in &key_packages {
            let (nonces, commitments) = frost_core::round1::commit(kp.signing_share(), &mut rng);
            nonces_map.insert(*id, nonces);
            commitments_map.insert(*id, commitments);
        }

        let signing_package = frost_core::SigningPackage::new(commitments_map, message);

        let mut signature_shares = std::collections::BTreeMap::new();
        for (id, kp) in &key_packages {
            let nonces = &nonces_map[id];
            let sig_share = frost_core::round2::sign(&signing_package, nonces, kp)?;
            signature_shares.insert(*id, sig_share);
        }

        let group_signature = frost_core::aggregate(&signing_package, &signature_shares, &pubkey_package)?;
        fs::write(&signature_path, group_signature.serialize()?)?;

        // Serialize the public key package using postcard (as frost-client does)
        let pubkey_bytes = postcard::to_allocvec(&pubkey_package)?;
        let pubkey_hex = hex::encode(&pubkey_bytes);

        // Create a TOML credential file
        let toml_content = format!(
            r#"version = 0

[group.test_group]
description = "Test Group"
ciphersuite = "FROST-secp256k1-SHA256-TR-v1"
public_key_package = "{}"
"#,
            pubkey_hex
        );

        fs::write(&credential_path, toml_content)?;

        // Now test verification using the credential file
        let result = run_verify(
            None, // no JSON public key package
            Some(credential_path.to_str().unwrap()),
            message_path.to_str().unwrap(),
            signature_path.to_str().unwrap(),
            None, // ciphersuite auto-detected from credential
            true, // quiet
        );

        assert!(result.is_ok(), "Verification should succeed");
        Ok(())
    }
}
