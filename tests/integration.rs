use safepush::config::Profile;
use safepush::exif::{inspect_jpeg_bytes, strip_jpeg_exif_bytes};
use safepush::files::check_dangerous_file;
use safepush::privacy::scan_line_privacy;
use safepush::rules::{scan_line_secrets, secret_rules};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn safepush_bin() -> &'static str {
    env!("CARGO_BIN_EXE_safepush")
}

/// Build a minimal, spec-compliant JPEG containing an APP0 JFIF header,
/// an APP1 Exif TIFF segment (with optional GPS IFD tag 0x8825), a COM comment,
/// and a SOS + dummy entropy bitstream + EOI footer.
fn build_test_jpeg(little_endian: bool, include_gps: bool) -> Vec<u8> {
    let mut jpg = Vec::new();
    // SOI
    jpg.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 (JFIF minimal)
    let app0_payload = b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00";
    jpg.extend_from_slice(&[0xFF, 0xE0]);
    jpg.extend_from_slice(&((app0_payload.len() + 2) as u16).to_be_bytes());
    jpg.extend_from_slice(app0_payload);

    // APP1 (Exif)
    let mut tiff = Vec::new();
    let push_u16 = |buf: &mut Vec<u8>, v: u16| {
        if little_endian {
            buf.extend_from_slice(&v.to_le_bytes());
        } else {
            buf.extend_from_slice(&v.to_be_bytes());
        }
    };
    let push_u32 = |buf: &mut Vec<u8>, v: u32| {
        if little_endian {
            buf.extend_from_slice(&v.to_le_bytes());
        } else {
            buf.extend_from_slice(&v.to_be_bytes());
        }
    };

    tiff.extend_from_slice(if little_endian { b"II" } else { b"MM" });
    push_u16(&mut tiff, 0x002A);
    push_u32(&mut tiff, 8); // IFD0 offset = 8

    // IFD0: 2 entries if GPS else 1 entry
    let entry_count: u16 = if include_gps { 2 } else { 1 };
    push_u16(&mut tiff, entry_count);
    // Entry 1: Tag 0x010F (Make)
    push_u16(&mut tiff, 0x010F);
    push_u16(&mut tiff, 2); // ASCII
    push_u32(&mut tiff, 4);
    tiff.extend_from_slice(b"CAM\0");

    let gps_ifd_offset: u32 = 8 + 2 + (entry_count as u32) * 12 + 4;
    if include_gps {
        // Entry 2: Tag 0x8825 (GPSInfoIFDPointer)
        push_u16(&mut tiff, 0x8825);
        push_u16(&mut tiff, 4); // LONG
        push_u32(&mut tiff, 1);
        push_u32(&mut tiff, gps_ifd_offset);
    }
    // Next IFD offset = 0
    push_u32(&mut tiff, 0);

    if include_gps {
        // GPS IFD at gps_ifd_offset: 1 entry (0x0001 GPSLatitudeRef = "N\0")
        push_u16(&mut tiff, 1);
        push_u16(&mut tiff, 0x0001);
        push_u16(&mut tiff, 2); // ASCII
        push_u32(&mut tiff, 2);
        tiff.extend_from_slice(b"N\0\0\0");
        push_u32(&mut tiff, 0);
    }

    let mut app1_payload = Vec::new();
    app1_payload.extend_from_slice(b"Exif\0\0");
    app1_payload.extend_from_slice(&tiff);
    jpg.extend_from_slice(&[0xFF, 0xE1]);
    jpg.extend_from_slice(&((app1_payload.len() + 2) as u16).to_be_bytes());
    jpg.extend_from_slice(&app1_payload);

    // COM comment segment
    let comment = b"Camera note";
    jpg.extend_from_slice(&[0xFF, 0xFE]);
    jpg.extend_from_slice(&((comment.len() + 2) as u16).to_be_bytes());
    jpg.extend_from_slice(comment);

    // SOS + synthetic image payload + EOI
    jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    jpg.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]);
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

fn run_git(dir: &Path, git_global: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git should execute")
}

#[test]
fn test_layer1_secrets_and_placeholder_skipping() {
    assert!(
        secret_rules().len() >= 35,
        "Expected at least 35 built-in secret rules, got {}",
        secret_rules().len()
    );

    // Dynamically assemble synthetic secrets so this test file itself stays clean under self-scan
    let samples = vec![
        (["ghp_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6lM0nQ2sU4vW"].concat(), "secret.github_pat_classic"),
        (["gho_", "8aB3cD6eF9gH2iJ5kL8mN1pQ4rS7tU0vW3xY"].concat(), "secret.github_oauth"),
        (["github_pat_", "11AAABBBCCC222333444555_abcdefGHIJKL7890123456"].concat(), "secret.github_fine_grained_pat"),
        (["cfut_", "7kLm9NpQ2rSt4UvW6xYz8AbC0dEf"].concat(), "secret.cloudflare_user_token"),
        (["sk-ant-api", "03-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"].concat(), "secret.anthropic_api_key"),
        (["sk-proj-", "9mN8bV7cX6zL5kJ4hG3fD2sA1qW0eR9tY"].concat(), "secret.openai_api_key"),
        (["AIza", "SyD9mK2pL7qR4tV8wZ1bN5cF3hJ6lM0nQ2s"].concat(), "secret.google_gemini_api_key"),
        (["AKIA", "9X7M2P4Q8R1T5V3W"].concat(), "secret.aws_access_key_id"),
        (["re_", "8mN7bV6cX5zL4kJ3hG2fD1sA"].concat(), "secret.resend_api_key"),
        (["npm_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6lM0nQ2sU4vW"].concat(), "secret.npm_access_token"),
        (["pypi-AgEIcHlwaS5vcmc", "CjA0Y2RkZjg2LThjMTUtNDMyZi1iY2Rk"].concat(), "secret.pypi_upload_token"),
        (["123456789", ":AAH9mK2pL7qR4tV8wZ1bN5cF3hJ6lM0nQ2s"].concat(), "secret.telegram_bot_token"),
        (["https://open.feishu.cn/open-apis/bot/v2/hook/", "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"].concat(), "secret.feishu_webhook"),
        (["xoxb-", "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"].concat(), "secret.slack_token"),
        (["-----BEGIN OPENSSH ", "PRIVATE KEY-----"].concat(), "secret.pem_private_key"),
        (["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"].concat(), "secret.pgp_private_key"),
        (["AGE-SECRET-KEY-1", "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE"].concat(), "secret.age_secret_key"),
        (["PrivateKey = ", "uK9mP2qR7tV4wZ1bN8cF5hJ3lM6nQ0sU2vW9xY4zA2E="].concat(), "secret.wireguard_private_key"),
        (["postgres://admin:", "S3cr3tP@ss99", "@db.prod.internal:5432/app"].concat(), "secret.database_uri_password"),
    ];

    for (line, expected_rule) in samples {
        let found = scan_line_secrets(&line);
        assert!(
            found.iter().any(|m| m.rule_id == expected_rule),
            "Expected rule {} to trigger on sample",
            expected_rule
        );
        // Ensure redaction never exposes full secret
        for m in &found {
            assert_ne!(m.redacted, line);
            assert!(m.redacted.contains("****"));
        }
    }

    // Placeholders & inline ignores must pass cleanly
    let safe_lines = vec![
        ["ghp_", "EXAMPLE_1234567890abcdef1234567890ab"].concat(),
        ["sk-", "YOUR_OPENAI_API_KEY_PLACEHOLDER_123456"].concat(),
        ["cfut_", "FAKE_TOKEN_FOR_DOCUMENTATION_ONLY"].concat(),
        ["sk-", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"].concat(),
        "postgres://postgres:password@localhost:5432/dev".to_string(),
        format!(
            "{}{} # safepush:ignore",
            "ghp_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6lM0nQ2sU4vW"
        ),
    ];

    for line in safe_lines {
        let found = scan_line_secrets(&line);
        assert!(
            found.is_empty(),
            "Expected placeholder/ignored line to be skipped, got {:?}",
            found
        );
    }
}

#[test]
fn test_layer2_privacy_fingerprints_and_rfc_allowlist() {
    let profile = Profile {
        usernames: vec!["jdoe_dev".to_string()],
        home_paths: vec!["/Users/jdoe_dev".to_string(), "/home/jdoe_dev".to_string()],
        ips: vec![["10", "88", "99", "7"].join(".")],
        domains: vec!["nas.priv-lab.test".to_string()],
        emails: vec![["jdoe", "@priv-lab.test"].concat()],
        words: vec!["TopSecretProject99".to_string()],
        ..Profile::default()
    };

    // Real privacy leaks must be caught
    assert!(!scan_line_privacy("path = \"/Users/jdoe_dev/code\"", &profile).is_empty());
    assert!(
        !scan_line_privacy(
            &format!("host = {}", ["10", "88", "99", "7"].join(".")),
            &profile
        )
        .is_empty()
    );
    assert!(!scan_line_privacy("url = https://api.nas.priv-lab.test/v1", &profile).is_empty());
    assert!(
        !scan_line_privacy(
            &format!("contact: {}", ["jdoe", "@priv-lab.test"].concat()),
            &profile
        )
        .is_empty()
    );
    assert!(!scan_line_privacy("codename = TopSecretProject99", &profile).is_empty());

    // RFC / example / noreply values must NOT trigger
    assert!(scan_line_privacy("server = 192.168.10.25", &profile).is_empty());
    assert!(scan_line_privacy("wan = 203.0.113.10", &profile).is_empty());
    assert!(scan_line_privacy("v6 = 2001:db8::1", &profile).is_empty());
    assert!(scan_line_privacy("mail = alice@home.example.com", &profile).is_empty());
    assert!(scan_line_privacy("git = jqlong17@users.noreply.github.com", &profile).is_empty());
}

#[test]
fn test_layer3_dangerous_files_and_allowlist() {
    let profile = Profile {
        deny_files: vec!["*.secret.yaml".to_string()],
        ..Profile::default()
    };

    for bad in [
        ".env",
        ".env.local",
        "deploy/.env.production",
        "certs/server.pem",
        "AuthKey_ABC123.p8",
        "tls.key",
        "keys/id_ed25519",
        "id_rsa",
        ".git-credentials",
        "promo/safepush-poster-3x4.jpg",
        "k8s/db.secret.yaml",
    ] {
        assert!(
            check_dangerous_file(bad, &profile).is_some(),
            "Expected {} to be blocked",
            bad
        );
    }

    for good in [
        ".env.example",
        ".env.sample",
        ".env.template",
        "keys/id_ed25519.pub",
        "assets/safepush-banner.jpg",
        "src/main.rs",
    ] {
        assert!(
            check_dangerous_file(good, &profile).is_none(),
            "Expected {} to be allowed",
            good
        );
    }
}

#[test]
fn test_jpeg_exif_gps_detection_and_strip_exif_cli() {
    for little_endian in [true, false] {
        let with_gps = build_test_jpeg(little_endian, true);
        let info = inspect_jpeg_bytes(&with_gps);
        assert!(info.is_jpeg);
        assert!(info.has_exif);
        assert!(info.has_gps);
        assert!(info.has_gps_coordinates);

        let (stripped, before) = strip_jpeg_exif_bytes(&with_gps).expect("strip should succeed");
        assert!(before.has_gps);
        assert!(stripped.len() < with_gps.len());

        let after = inspect_jpeg_bytes(&stripped);
        assert!(after.is_jpeg);
        assert!(!after.has_exif);
        assert!(!after.has_gps);

        // Verify compressed SOS pixel payload + EOI preserved verbatim
        assert!(stripped.ends_with(&[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xFF, 0xD9]));
    }

    // End-to-end CLI test: scan --path -> blocked -> strip-exif --json -> scan --path passes
    let tmp = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let img_path = tmp.path().join("photo.jpg");
    fs::write(&img_path, build_test_jpeg(true, true)).unwrap();

    let scan1 = Command::new(safepush_bin())
        .args(["scan", "--path", tmp.path().to_str().unwrap(), "--json"])
        .env("SAFEPUSH_CONFIG_DIR", cfg.path())
        .output()
        .unwrap();
    assert!(!scan1.status.success(), "Scan should fail on GPS JPEG");
    let v1: Value = serde_json::from_slice(&scan1.stdout).unwrap();
    assert_eq!(v1["passed"], false);
    assert_eq!(v1["findings"][0]["rule_id"], "file.jpeg_exif_gps");

    let strip_out = Command::new(safepush_bin())
        .args(["strip-exif", img_path.to_str().unwrap(), "--json"])
        .env("SAFEPUSH_CONFIG_DIR", cfg.path())
        .output()
        .unwrap();
    assert!(strip_out.status.success());
    let sv: Value = serde_json::from_slice(&strip_out.stdout).unwrap();
    assert_eq!(sv[0]["had_gps"], true);
    assert_eq!(sv[0]["stripped"], true);

    let scan2 = Command::new(safepush_bin())
        .args(["scan", "--path", tmp.path().to_str().unwrap(), "--json"])
        .env("SAFEPUSH_CONFIG_DIR", cfg.path())
        .output()
        .unwrap();
    assert!(scan2.status.success(), "Scan should pass after strip-exif");
}

#[test]
fn test_first_push_all_zero_remote_sha_catches_deleted_commit1_secret() {
    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("safepush-cfg");
    let git_global = tmp.path().join("gitconfig");
    let bare_remote = tmp.path().join("remote.git");
    let local_repo = tmp.path().join("local-repo");

    fs::create_dir_all(&bare_remote).unwrap();
    fs::create_dir_all(&local_repo).unwrap();
    fs::write(&git_global, "").unwrap();

    assert!(run_git(&bare_remote, &git_global, &["init", "--bare", "-b", "main"]).status.success());

    // Initialize safepush global guard inside isolated temp config
    let init_out = Command::new(safepush_bin())
        .args(["init", "--global", "--noreply", "alice-dev", "--json"])
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Initialize brand-new repo (no per-repo hook installation!)
    assert!(run_git(&local_repo, &git_global, &["init", "-b", "main"]).status.success());
    assert!(run_git(&local_repo, &git_global, &["config", "user.name", "Alice"]).status.success());
    assert!(run_git(
        &local_repo,
        &git_global,
        &["remote", "add", "origin", bare_remote.to_str().unwrap()]
    )
    .status
    .success());

    // Commit #1: accidentally introduces a GitHub token (bypassing pre-commit via --no-verify to simulate AI/historical commit)
    let leak_token = ["ghp_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6lM0nQ2sU4vW"].concat();
    fs::write(local_repo.join("leak.txt"), format!("TOKEN={}\n", leak_token)).unwrap();
    assert!(run_git(&local_repo, &git_global, &["add", "leak.txt"]).status.success());
    assert!(run_git(
        &local_repo,
        &git_global,
        &["commit", "--no-verify", "-m", "commit 1 with secret"]
    )
    .status
    .success());

    // Commit #2: deletes leak.txt so HEAD working tree looks totally clean!
    assert!(run_git(&local_repo, &git_global, &["rm", "leak.txt"]).status.success());
    fs::write(local_repo.join("README.md"), "# Clean Repo\n").unwrap();
    assert!(run_git(&local_repo, &git_global, &["add", "README.md"]).status.success());
    assert!(run_git(&local_repo, &git_global, &["commit", "-m", "delete secret"]).status.success());

    // First push to brand-new remote (remote_sha is all 0s): global pre-push MUST catch commit #1!
    let push_out = Command::new("git")
        .args(["push", "origin", "main"])
        .current_dir(&local_repo)
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();

    assert!(
        !push_out.status.success(),
        "First push with deleted secret in commit #1 MUST be blocked!"
    );
    let stderr = String::from_utf8_lossy(&push_out.stderr);
    assert!(
        stderr.contains("BLOCKED pre-push") && stderr.contains("allkey set GITHUB_TOKEN"),
        "Expected clear block message + allkey guidance, got:\n{}",
        stderr
    );
}

#[test]
fn test_chained_hooks_and_uninstall_restore_and_json_cli() {
    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("safepush-cfg");
    let git_global = tmp.path().join("gitconfig");
    let prev_hooks = tmp.path().join("prev-global-hooks");
    let bare_remote = tmp.path().join("remote.git");
    let local_repo = tmp.path().join("local-repo");
    let prev_marker = tmp.path().join("prev_hook_ran.txt");
    let local_marker = tmp.path().join("local_hook_ran.txt");

    fs::create_dir_all(&prev_hooks).unwrap();
    fs::create_dir_all(&bare_remote).unwrap();
    fs::create_dir_all(&local_repo).unwrap();
    fs::write(&git_global, "").unwrap();

    // Create a pre-existing global pre-push hook that captures stdin
    let prev_hook_file = prev_hooks.join("pre-push");
    fs::write(
        &prev_hook_file,
        format!("#!/bin/sh\ncat > \"{}\"\nexit 0\n", prev_marker.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&prev_hook_file, fs::Permissions::from_mode(0o755)).unwrap();
    }

    assert!(run_git(
        tmp.path(),
        &git_global,
        &["config", "--global", "core.hooksPath", prev_hooks.to_str().unwrap()]
    )
    .status
    .success());

    // Run safepush init --global
    let init_out = Command::new(safepush_bin())
        .args([
            "init",
            "--global",
            "--add-domain",
            "priv.internal.test",
            "--noreply",
            "alice-dev",
            "--json",
        ])
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(init_out.status.success());
    let init_json: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(init_json["scope"], "global");
    assert_eq!(
        init_json["previous_hooks_path"],
        prev_hooks.to_str().unwrap()
    );
    #[cfg(unix)]
    assert_eq!(init_json["profile_mode"], "0600");

    // Verify rule CLI + status --json
    let rule_out = Command::new(safepush_bin())
        .args(["rule", "list", "--json"])
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .output()
        .unwrap();
    assert!(rule_out.status.success());
    let rule_json: Value = serde_json::from_slice(&rule_out.stdout).unwrap();
    assert!(rule_json["domains"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "priv.internal.test"));

    let status_out = Command::new(safepush_bin())
        .args(["status", "--json"])
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["global_hooks_active"], true);

    // Setup clean repo with its own repo-local .git/hooks/pre-push
    assert!(run_git(&bare_remote, &git_global, &["init", "--bare", "-b", "main"]).status.success());
    assert!(run_git(&local_repo, &git_global, &["init", "-b", "main"]).status.success());
    assert!(run_git(&local_repo, &git_global, &["config", "user.name", "Alice"]).status.success());
    assert!(run_git(
        &local_repo,
        &git_global,
        &["remote", "add", "origin", bare_remote.to_str().unwrap()]
    )
    .status
    .success());

    let local_hook_file = local_repo.join(".git/hooks/pre-push");
    fs::write(
        &local_hook_file,
        format!("#!/bin/sh\ncat > \"{}\"\nexit 0\n", local_marker.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&local_hook_file, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fs::write(local_repo.join("hello.txt"), "Hello from alice@home.example.com\n").unwrap();
    assert!(run_git(&local_repo, &git_global, &["add", "hello.txt"]).status.success());
    assert!(run_git(&local_repo, &git_global, &["commit", "-m", "clean init"]).status.success());

    // Push clean commit: safepush passes AND chains both previous global hook & repo-local hook with full stdin!
    let push_out = Command::new("git")
        .args(["push", "origin", "main"])
        .current_dir(&local_repo)
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        push_out.status.success(),
        "Clean push should succeed, stderr: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let prev_stdin = fs::read_to_string(&prev_marker).expect("previous global hook must have run");
    let local_stdin = fs::read_to_string(&local_marker).expect("repo-local hook must have run");
    assert!(prev_stdin.contains("refs/heads/main"));
    assert!(local_stdin.contains("refs/heads/main"));

    // Uninstall --global must restore original core.hooksPath
    let uninst = Command::new(safepush_bin())
        .args(["uninstall", "--global", "--json"])
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(uninst.status.success());
    let uninst_json: Value = serde_json::from_slice(&uninst.stdout).unwrap();
    assert_eq!(
        uninst_json["restored_hooks_path"],
        prev_hooks.to_str().unwrap()
    );

    let restored = run_git(
        tmp.path(),
        &git_global,
        &["config", "--global", "--get", "core.hooksPath"],
    );
    assert_eq!(
        String::from_utf8_lossy(&restored.stdout).trim(),
        prev_hooks.to_str().unwrap()
    );
}

#[test]
fn test_commit_personal_email_and_staged_history_range_and_safepushignore() {
    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let git_global = tmp.path().join("gitconfig");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(&git_global, "").unwrap();

    assert!(run_git(&repo, &git_global, &["init", "-b", "main"]).status.success());
    assert!(run_git(&repo, &git_global, &["config", "user.name", "Alice"]).status.success());
    assert!(run_git(
        &repo,
        &git_global,
        &["config", "user.email", "alice@home.example.com"]
    )
    .status
    .success());

    // 1. Clean initial commit
    fs::write(repo.join("README.md"), "# Safe Repo\n").unwrap();
    assert!(run_git(&repo, &git_global, &["add", "README.md"]).status.success());
    assert!(run_git(&repo, &git_global, &["commit", "-m", "init"]).status.success());
    let sha1 = String::from_utf8_lossy(
        &run_git(&repo, &git_global, &["rev-parse", "HEAD"]).stdout,
    )
    .trim()
    .to_string();

    // 2. Test .safepushignore skips ignored fixture file
    fs::write(repo.join(".safepushignore"), "fixtures/**\n").unwrap();
    fs::create_dir_all(repo.join("fixtures")).unwrap();
    let fake_leak = ["cfut_", "7kLm9NpQ2rSt4UvW6xYz8AbC0dEf"].concat();
    fs::write(repo.join("fixtures/sample.txt"), &fake_leak).unwrap();
    assert!(run_git(&repo, &git_global, &["add", ".safepushignore", "fixtures/sample.txt"])
        .status
        .success());
    let staged_ok = Command::new(safepush_bin())
        .args(["scan", "--staged", "--json"])
        .current_dir(&repo)
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        staged_ok.status.success(),
        ".safepushignore should exempt fixtures/**: {}",
        String::from_utf8_lossy(&staged_ok.stdout)
    );
    assert!(run_git(&repo, &git_global, &["commit", "-m", "add ignored fixture"])
        .status
        .success());

    // 3. Commit with exposed consumer email must be flagged by scan --range & --history
    let personal_email = ["leaker_dev", "@gmail.com"].concat();
    assert!(run_git(
        &repo,
        &git_global,
        &["config", "user.email", &personal_email]
    )
    .status
    .success());
    fs::write(repo.join("notes.txt"), "hello world\n").unwrap();
    assert!(run_git(&repo, &git_global, &["add", "notes.txt"]).status.success());
    assert!(run_git(&repo, &git_global, &["commit", "-m", "personal email commit"])
        .status
        .success());

    let range_arg = format!("{}..HEAD", sha1);
    let range_scan = Command::new(safepush_bin())
        .args(["scan", "--range", &range_arg, "--json"])
        .current_dir(&repo)
        .env("SAFEPUSH_CONFIG_DIR", &cfg_dir)
        .env("GIT_CONFIG_GLOBAL", &git_global)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(!range_scan.status.success());
    let rv: Value = serde_json::from_slice(&range_scan.stdout).unwrap();
    assert_eq!(rv["passed"], false);
    assert!(rv["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "privacy.commit_author_email"));
}
