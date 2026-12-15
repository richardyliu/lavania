use std::fs::{self, File};
use std::io::Write;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};

use lavania_privacy::portable_vault::{
    export_vault, export_vault_with_scrypt_log2, restore_vault, verify_vault, BUNDLE_MAGIC,
};
use lavania_privacy::{CaptureGuard, PrivacyError, PrivacyGuardConfig, StorageQuotaManager};
use tempfile::TempDir;

#[test]
fn capture_guard_blocks_all_private_browsing_modes_and_browsers() {
    let guard = CaptureGuard::default();

    let private_cases = [
        ("Safari", "com.apple.Safari", "Apple", "apple.com", true),
        (
            "Safari",
            "com.apple.Safari",
            "Start Page — Private",
            "example.com",
            false,
        ),
        (
            "Google Chrome",
            "com.google.Chrome",
            "Docs - Google Chrome (Incognito)",
            "docs.example.com",
            false,
        ),
        (
            "Chromium",
            "org.chromium.Chromium",
            "Incognito Window",
            "example.com",
            false,
        ),
        (
            "Brave Browser",
            "com.brave.Browser",
            "New Private Window - Brave",
            "example.com",
            false,
        ),
        (
            "Arc",
            "company.thebrowser.Browser",
            "Little Arc — Incognito",
            "example.com",
            false,
        ),
        (
            "Microsoft Edge",
            "com.microsoft.edgemac",
            "Search - InPrivate",
            "example.com",
            false,
        ),
        (
            "Vivaldi",
            "com.vivaldi.Vivaldi",
            "Private Tab - Vivaldi",
            "example.com",
            false,
        ),
        (
            "Firefox",
            "org.mozilla.firefox",
            "Mozilla Firefox (Private Browsing)",
            "example.com",
            false,
        ),
        (
            "Zen Browser",
            "app.zen-browser.zen",
            "Private Browsing — Zen",
            "example.com",
            false,
        ),
        (
            "Tor Browser",
            "org.torproject.torbrowser",
            "Search",
            "example.com",
            false,
        ),
    ];

    for (app, bundle, title, domain, is_priv) in private_cases {
        let decision = guard.evaluate(app, bundle, title, domain, is_priv);
        assert!(
            !decision.allowed,
            "expected private browsing block for {app} ({title})"
        );
        assert_eq!(decision.category.as_deref(), Some("private_browsing"));
    }

    let stats = guard.get_skip_stats();
    assert_eq!(stats.skipped_private_browsing, private_cases.len() as u64);
    assert_eq!(stats.total_skipped, private_cases.len() as u64);
}

#[test]
fn capture_guard_presets_banking_wildcards_and_thread_safety() {
    let counts = CaptureGuard::preset_counts();
    assert!(counts.password_managers >= 8);
    assert!(counts.banking_finance >= 15);
    assert!(counts.private_browsing_patterns >= 7);

    let cfg = PrivacyGuardConfig {
        excluded_apps: vec!["com.acme.secret*".to_string(), "NotesApp".to_string()],
        excluded_domains: vec![
            "*.internal.corp".to_string(),
            "wiki.private.local/hr".to_string(),
        ],
        ..PrivacyGuardConfig::default()
    };
    let guard = Arc::new(CaptureGuard::new(cfg));

    // Password managers (8+ presets).
    for (app, bundle) in [
        ("1Password", "com.1password.1password"),
        ("Bitwarden", "com.bitwarden.desktop"),
        ("Passwords", "com.apple.passwords"),
        ("Keychain Access", "com.apple.keychainaccess"),
        ("KeePassXC", "org.keepassxc.keepassxc"),
        ("Dashlane", "com.dashlane.Dashlane"),
        ("LastPass", "com.lastpass.LastPass"),
        ("Enpass", "in.sinew.Enpass-Desktop"),
        ("Proton Pass", "me.proton.pass.electron"),
    ] {
        let dec = guard.evaluate(app, bundle, "Vault", "", false);
        assert!(!dec.allowed, "password manager {app} must be excluded");
        assert_eq!(dec.category.as_deref(), Some("password_manager"));
    }

    // Banking & finance domains + subdomains + Stripe dashboard vs docs distinction + heuristic.
    for (title, url) in [
        ("Dashboard", "https://online.chase.com/accounts"),
        ("Login", "bankofamerica.com"),
        ("Portfolio", "https://digital.fidelity.com/summary"),
        ("Payouts", "https://stripe.com/dashboard/payouts"),
        ("Stripe", "https://dashboard.stripe.com/payments"),
        ("Transfer", "https://wise.com/transactions"),
        ("Wire Transfer Confirmation", "https://custom-bank.example"),
        ("Your Account Balance", "https://creditunion.example"),
    ] {
        let dec = guard.evaluate("Safari", "com.apple.Safari", title, url, false);
        assert!(
            !dec.allowed,
            "banking target {url} ({title}) must be blocked"
        );
        assert_eq!(dec.category.as_deref(), Some("banking_finance"));
    }

    // Stripe docs MUST remain allowed.
    let stripe_docs = guard.evaluate(
        "Safari",
        "com.apple.Safari",
        "Stripe API Reference",
        "https://stripe.com/docs/api",
        false,
    );
    assert!(stripe_docs.allowed);

    // Custom app glob & wildcard domain.
    let custom_app = guard.evaluate("AcmeTool", "com.acme.secrettool", "Main", "", false);
    assert!(!custom_app.allowed);
    assert_eq!(custom_app.category.as_deref(), Some("custom_app"));

    let custom_dom = guard.evaluate(
        "Safari",
        "com.apple.Safari",
        "Admin",
        "https://hr.internal.corp/payroll",
        false,
    );
    assert!(!custom_dom.allowed);
    assert_eq!(custom_dom.category.as_deref(), Some("custom_domain"));

    // Thread-safe concurrent counter increments.
    guard.reset_skip_stats();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = Arc::clone(&guard);
        handles.push(thread::spawn(move || {
            for _ in 0..25 {
                let _ = g.evaluate("1Password", "com.1password.1password", "Vault", "", false);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let stats = guard.get_skip_stats();
    assert_eq!(stats.skipped_category, 200);
    assert_eq!(stats.total_skipped, 200);

    // Persist and reload skip stats cleanly.
    let tmp = TempDir::new().unwrap();
    let stats_file = tmp.path().join("privacy_guard_stats.json");
    guard.save_skip_stats_to(&stats_file).unwrap();
    let fresh = CaptureGuard::default();
    let reloaded = fresh.load_skip_stats_from(&stats_file).unwrap();
    assert_eq!(reloaded, stats);
}

fn write_sized_file(path: &std::path::Path, size: usize, age_days: Option<u64>) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    f.write_all(&vec![b'x'; size]).unwrap();
    if let Some(days) = age_days {
        let old = SystemTime::now() - Duration::from_secs(days * 86_400);
        f.set_modified(old).unwrap();
    }
}

#[test]
fn storage_quota_manager_inspects_prunes_by_priority_and_hard_protects() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Protected files & directories (even with old mtimes!).
    write_sized_file(&root.join("HUMAN.md"), 1200, Some(120));
    write_sized_file(&root.join("memory/work/notes.md"), 2000, Some(120));
    write_sized_file(&root.join("config.toml"), 500, Some(120));
    write_sized_file(&root.join("env"), 300, Some(120));
    write_sized_file(&root.join(".env"), 300, Some(120));
    write_sized_file(&root.join("index.db"), 4000, Some(120));
    write_sized_file(&root.join("index.db-wal"), 1000, Some(120));
    write_sized_file(&root.join("index.db-shm"), 500, Some(120));
    write_sized_file(&root.join("lavania.db"), 4000, Some(120));
    write_sized_file(&root.join("lavania.db-wal"), 1000, Some(120));
    write_sized_file(&root.join("lavania.db-shm"), 500, Some(120));
    write_sized_file(&root.join("models/lfm2-350m.gguf"), 50_000, Some(120));

    // Prunable pools: screenshots, audio, capture buffers.
    let old_shot = root.join("screenshots/old.png");
    let new_shot = root.join("screenshots/new.png");
    let old_audio = root.join("audio/meeting_old.wav");
    let new_audio = root.join("audio/meeting_new.wav");
    let old_cap = root.join("capture-buffer/cap_old.json");
    let new_cap = root.join("capture-buffer/cap_new.json");

    write_sized_file(&old_shot, 10_000, Some(45)); // exceeds 30d retention
    write_sized_file(&new_shot, 10_000, Some(5));
    write_sized_file(&old_audio, 10_000, Some(4));
    write_sized_file(&new_audio, 10_000, Some(2));
    write_sized_file(&old_cap, 10_000, Some(3));
    write_sized_file(&new_cap, 10_000, Some(1));

    // Quota ~ 45 KB so Phase A removes old_shot (10 KB) -> remaining managed = 14_200 + 50_000 = 64_200,
    // then Phase B removes new_shot (10 KB -> 54_200), then old_audio (10 KB -> 44_200 <= quota)!
    let quota_gb = 45_000.0 / (1024.0 * 1024.0 * 1024.0);
    let cfg = PrivacyGuardConfig {
        max_storage_gb: quota_gb,
        retention_days: 30,
        ..PrivacyGuardConfig::default()
    };

    let report = StorageQuotaManager::inspect_storage(root, &cfg).unwrap();
    assert_eq!(report.screenshots_bytes, 20_000);
    assert_eq!(report.audio_bytes, 20_000);
    assert_eq!(report.captures_bytes, 20_000);
    assert_eq!(report.index_db_bytes, 11_000);
    assert_eq!(report.memory_bytes, 3_200);
    assert_eq!(report.models_bytes, 50_000);
    // total_managed_bytes strictly EXCLUDES models_bytes!
    assert_eq!(report.total_managed_bytes, 74_200);

    // Dry run must NOT delete anything.
    let dry = StorageQuotaManager::prune_to_policy(root, &cfg, true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.deleted_files, 3);
    assert_eq!(dry.freed_bytes, 30_000);
    assert!(old_shot.exists());
    assert!(new_shot.exists());
    assert!(old_audio.exists());

    // Live prune: enforces strict priority (old_shot -> new_shot -> old_audio) while keeping new_audio & captures.
    let live = StorageQuotaManager::prune_to_policy(root, &cfg, false).unwrap();
    assert!(!live.dry_run);
    assert_eq!(live.deleted_files, 3);
    assert_eq!(live.freed_bytes, 30_000);
    assert_eq!(live.remaining_bytes, 44_200);
    assert!(!old_shot.exists());
    assert!(!new_shot.exists());
    assert!(!old_audio.exists());
    assert!(new_audio.exists());
    assert!(old_cap.exists());
    assert!(new_cap.exists());

    // Extreme quota (0.00000001 GB) must delete all remaining prunable files but NEVER protected paths!
    let extreme_cfg = PrivacyGuardConfig {
        max_storage_gb: 0.00000001,
        retention_days: 1,
        ..PrivacyGuardConfig::default()
    };
    let _ = StorageQuotaManager::prune_to_policy(root, &extreme_cfg, false).unwrap();
    assert!(!new_audio.exists());
    assert!(!old_cap.exists());
    assert!(!new_cap.exists());

    for protected in [
        "HUMAN.md",
        "memory/work/notes.md",
        "config.toml",
        "env",
        ".env",
        "index.db",
        "index.db-wal",
        "index.db-shm",
        "lavania.db",
        "lavania.db-wal",
        "lavania.db-shm",
        "models/lfm2-350m.gguf",
    ] {
        assert!(
            root.join(protected).exists(),
            "HARD-PROTECTED path {protected} must NEVER be pruned!"
        );
    }
}

#[test]
fn portable_vault_export_verify_tamper_wrong_passphrase_and_restore() {
    let src_dir = TempDir::new().unwrap();
    let src = src_dir.path();
    fs::create_dir_all(src.join("memory/work")).unwrap();
    fs::create_dir_all(src.join("screenshots")).unwrap();

    fs::write(
        src.join("HUMAN.md"),
        "# Human Model\nSovereign local memory.\n",
    )
    .unwrap();
    fs::write(
        src.join("config.toml"),
        "[privacy_guard]\nretention_days = 30\n",
    )
    .unwrap();
    fs::write(
        src.join("memory/work/rust.md"),
        "Rust core migration notes.\n",
    )
    .unwrap();
    fs::write(src.join("lavania.db"), b"SQLITE-FIXTURE-BYTES-0123456789").unwrap();
    // Secrets and transient files that MUST NEVER be exported.
    fs::write(src.join("env"), "OPENAI_API_KEY=must-never-export\n").unwrap();
    fs::write(src.join(".env"), "ANTHROPIC_API_KEY=must-never-export\n").unwrap();
    fs::write(src.join("lavania.db-wal"), b"transient-wal").unwrap();
    fs::write(src.join("screenshots/raw.png"), b"raw-screenshot-bytes").unwrap();

    let archive_dir = TempDir::new().unwrap();
    let archive_path = archive_dir.path().join("backup.lavania-vault");
    let passphrase = "sovereign-strong-passphrase-2026";

    // Short passphrase must be rejected.
    assert!(matches!(
        export_vault(src, &archive_path, "short"),
        Err(PrivacyError::InvalidInput(_))
    ));

    // Export using real LVVAULT1 scrypt + AES-256-GCM format.
    let export_report = export_vault(src, &archive_path, passphrase).unwrap();
    assert!(export_report.verified);
    assert_eq!(export_report.file_count, 4); // HUMAN.md, config.toml, lavania.db, memory/work/rust.md
    assert!(export_report.excluded_secrets.contains(&"env".to_string()));
    assert!(export_report.excluded_secrets.contains(&".env".to_string()));

    let raw_bytes = fs::read(&archive_path).unwrap();
    assert_eq!(&raw_bytes[0..8], BUNDLE_MAGIC);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&archive_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exported vault archive must be 0600");
    }

    // Verify with correct passphrase succeeds.
    let verify_report = verify_vault(&archive_path, passphrase).unwrap();
    assert!(verify_report.verified);
    assert_eq!(verify_report.file_count, 4);

    // Wrong passphrase fails verify and restore without mutating target_root.
    let untouched_target = TempDir::new().unwrap();
    let wrong_verify = verify_vault(&archive_path, "wrong-passphrase-999").unwrap_err();
    assert!(matches!(wrong_verify, PrivacyError::PortableVaultError(_)));
    let wrong_restore = restore_vault(
        &archive_path,
        untouched_target.path(),
        "wrong-passphrase-999",
    )
    .unwrap_err();
    assert!(matches!(wrong_restore, PrivacyError::PortableVaultError(_)));
    assert_eq!(fs::read_dir(untouched_target.path()).unwrap().count(), 0);

    // Tamper detection: flipping 1 byte in ciphertext OR header must fail before touching disk.
    let tampered_ct_path = archive_dir.path().join("tampered_ct.lavania-vault");
    let mut tampered_ct = raw_bytes.clone();
    let last_idx = tampered_ct.len() - 1;
    tampered_ct[last_idx] ^= 0x01;
    fs::write(&tampered_ct_path, &tampered_ct).unwrap();
    assert!(matches!(
        verify_vault(&tampered_ct_path, passphrase),
        Err(PrivacyError::PortableVaultError(_))
    ));
    assert!(matches!(
        restore_vault(&tampered_ct_path, untouched_target.path(), passphrase),
        Err(PrivacyError::PortableVaultError(_))
    ));
    assert_eq!(fs::read_dir(untouched_target.path()).unwrap().count(), 0);

    // Tampering with header byte (authenticated via AAD) must also fail.
    let tampered_hdr_path = archive_dir.path().join("tampered_hdr.lavania-vault");
    let mut tampered_hdr = raw_bytes.clone();
    tampered_hdr[16] ^= 0x80; // flip salt byte
    fs::write(&tampered_hdr_path, &tampered_hdr).unwrap();
    assert!(matches!(
        verify_vault(&tampered_hdr_path, passphrase),
        Err(PrivacyError::PortableVaultError(_))
    ));

    // Full restore round-trip to a clean destination.
    let restore_dir = TempDir::new().unwrap();
    let dst = restore_dir.path().join("restored-lavania");
    let restore_report = restore_vault(&archive_path, &dst, passphrase).unwrap();
    assert!(restore_report.verified);
    assert_eq!(restore_report.file_count, 4);

    assert_eq!(
        fs::read_to_string(dst.join("HUMAN.md")).unwrap(),
        "# Human Model\nSovereign local memory.\n"
    );
    assert_eq!(
        fs::read_to_string(dst.join("config.toml")).unwrap(),
        "[privacy_guard]\nretention_days = 30\n"
    );
    assert_eq!(
        fs::read_to_string(dst.join("memory/work/rust.md")).unwrap(),
        "Rust core migration notes.\n"
    );
    assert_eq!(
        fs::read(dst.join("lavania.db")).unwrap(),
        b"SQLITE-FIXTURE-BYTES-0123456789"
    );

    // Strictly excluded secret and transient files must NOT exist in restored directory!
    assert!(!dst.join("env").exists());
    assert!(!dst.join(".env").exists());
    assert!(!dst.join("lavania.db-wal").exists());
    assert!(!dst.join("screenshots/raw.png").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "restored root dir must be 0700");
        let file_mode = fs::metadata(dst.join("HUMAN.md"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "restored files must be 0600");
    }

    // Also test explicit scrypt cost helper.
    let fast_archive = archive_dir.path().join("fast.lavania-vault");
    let fast_rep = export_vault_with_scrypt_log2(src, &fast_archive, passphrase, 10).unwrap();
    assert_eq!(fast_rep.file_count, 4);
    assert!(verify_vault(&fast_archive, passphrase).unwrap().verified);
}

#[test]
fn capture_guard_respects_disabled_toggles() {
    let cfg = PrivacyGuardConfig {
        exclude_private_browsing: false,
        exclude_password_managers: false,
        exclude_banking_finance: false,
        ..PrivacyGuardConfig::default()
    };
    let guard = CaptureGuard::new(cfg);

    assert!(
        guard
            .evaluate(
                "Safari",
                "com.apple.Safari",
                "Start — Private",
                "chase.com",
                true
            )
            .allowed
    );
    assert!(
        guard
            .evaluate("1Password", "com.1password.1password", "Vault", "", false)
            .allowed
    );
    assert_eq!(guard.get_skip_stats().total_skipped, 0);
}

#[cfg(unix)]
#[test]
fn storage_quota_manager_never_follows_symlinks_into_protected_files() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let human = root.join("HUMAN.md");
    write_sized_file(&human, 1024, Some(90));
    fs::create_dir_all(root.join("screenshots")).unwrap();
    let link = root.join("screenshots/escape.png");
    symlink(&human, &link).unwrap();

    assert!(StorageQuotaManager::is_protected_path(&link, root));
    assert!(StorageQuotaManager::is_protected_path(&human, root));

    let cfg = PrivacyGuardConfig {
        max_storage_gb: 0.00000001,
        retention_days: 1,
        ..PrivacyGuardConfig::default()
    };
    let res = StorageQuotaManager::prune_to_policy(root, &cfg, false).unwrap();
    assert_eq!(res.deleted_files, 0);
    assert!(human.exists());
    assert!(link.symlink_metadata().is_ok());
}
