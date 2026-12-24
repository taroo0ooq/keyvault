//! Production vault-core builds must not honor the HOME-derived software wrap.
//!
//! Integration tests link the library without `cfg(test)`, which is the same
//! configuration used by the daemon, desktop app, and FFI.

use vault_core::{software_quick_unlock_allowed, Vault, VaultItem, WrappedKeyBlob};

#[test]
fn production_build_refuses_software_quick_unlock() {
    if cfg!(windows) {
        return;
    }

    assert!(
        !software_quick_unlock_allowed(),
        "software wrap must stay off outside vault-core unit tests"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("locked.vault");
    {
        let vault = Vault::create(&path, "correct-horse-battery").unwrap();
        vault
            .add_item(&VaultItem::new(
                "Bank",
                Some("alice".into()),
                "s3cret-password",
            ))
            .unwrap();
        assert!(
            vault.wrap_master_key_for_enclave().is_err(),
            "unlock must not enroll a HOME-derived sidecar"
        );
    }

    // A leftover software-dev sidecar from an older build must not open the vault.
    let blob = WrappedKeyBlob {
        platform: "software-dev".into(),
        ciphertext: vec![0; 64],
    };
    assert!(Vault::save_enclave_blob(&path, &blob).is_err());

    let sidecar = Vault::enclave_sidecar_path(&path);
    std::fs::write(
        &sidecar,
        serde_json::to_vec(&blob).expect("sidecar json"),
    )
    .unwrap();

    let mut vault = Vault::open(&path).unwrap();
    assert!(!vault.is_unlocked());
    assert!(vault.unlock_with_enclave_blob(&blob).is_err());
    assert!(!vault.is_unlocked());
    assert!(vault.list_items().is_err());
}
