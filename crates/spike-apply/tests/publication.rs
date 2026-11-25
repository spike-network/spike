//! Snapshots, source fingerprints and client policy publication.
#![cfg(unix)]

mod common;

use std::fs::{self};
use std::os::unix::fs::MetadataExt;

use common::*;

#[test]
fn profile_source_fingerprint_tracks_local_includes_and_installed_modules() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("etc/profiles/includes")).unwrap();
    fs::create_dir_all(fixture.path("state-root/modules")).unwrap();
    fs::write(
        fixture.path("etc/profiles/example.conf"),
        "#!include includes/mock.list\n[Module]\nMock = https://example.test/mock.sgmodule\n",
    )
    .unwrap();
    let include = fixture.path("etc/profiles/includes/mock.list");
    fs::write(&include, "DOMAIN,example.test,DIRECT\n").unwrap();
    let module = fixture.path("state-root/modules/Mock.sgmodule");
    fs::write(&module, "# mock-module\n").unwrap();
    let fingerprint = || {
        let output = fixture.command(&["source-fingerprint"]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout.len(), 65);
        output.stdout
    };
    let initial = fingerprint();
    fs::write(
        fixture.path("etc/profiles/inactive.conf"),
        "# mock-inactive\n",
    )
    .unwrap();
    assert_eq!(fingerprint(), initial);
    fs::remove_file(&include).unwrap();
    let without_include = fingerprint();
    assert_ne!(without_include, initial);
    fs::write(module, "# mock-changed\n").unwrap();
    assert_ne!(fingerprint(), without_include);
}

#[test]
fn client_policy_publication_checks_digest_before_switching_effective_profile() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    fs::create_dir(fixture.path("etc")).unwrap();
    let module = fixture.path("mock.sgmodule");
    let profile = fixture.path("mock.conf");
    let digest = hex::encode(Sha256::digest(b"# mock-module\n"));
    fs::write(&module, "# mock-module\n").unwrap();
    fs::write(&profile, format!("# spike-client-policy-store-version: 1\n# spike-client-policy-sha256: {digest}\n[Module]\nSpike-LAN-Client-Policies-{digest} = .spike-client-policies-v1/{digest}.sgmodule\n")).unwrap();
    let args = [
        "client-policy-activate",
        profile.to_str().unwrap(),
        module.to_str().unwrap(),
    ];
    assert!(fixture.command(&args).status.success());
    let effective = fs::read(fixture.path("etc/effective.conf")).unwrap();
    assert_eq!(effective, fs::read(&profile).unwrap());
    assert_eq!(
        fs::read(fixture.path(&format!("etc/.spike-client-policies-v1/{digest}.sgmodule")))
            .unwrap(),
        b"# mock-module\n"
    );
    fs::write(&module, "# mock-other\n").unwrap();
    assert_eq!(fixture.command(&args).status.code(), Some(1));
    assert_eq!(
        fs::read(fixture.path("etc/effective.conf")).unwrap(),
        effective
    );
}

#[test]
fn concurrent_client_policy_publishers_share_legacy_capacity_and_reuse() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let etc = fixture.path("etc");
    fs::create_dir(&etc).unwrap();
    let first = fixture.path("first.sgmodule");
    let second = fixture.path("second.sgmodule");
    fs::write(&first, "# mock-first\n[Rule]\n").unwrap();
    fs::write(&second, "# mock-second\n[Rule]\n").unwrap();
    let seed = fixture.path("seed.sgmodule");
    fs::write(&seed, "# mock-seed\n[Rule]\n").unwrap();
    let publish = |module: &std::path::Path| {
        fixture.prepare_command(&[
            "client-policy-publish",
            module.to_str().unwrap(),
            etc.to_str().unwrap(),
        ])
    };
    let initial = publish(&seed).output().unwrap();
    assert!(initial.status.success());
    let cache = etc.join(".spike-client-policies");
    let retained = cache.join(format!(
        "{}.sgmodule",
        String::from_utf8(initial.stdout).unwrap().trim()
    ));
    let metadata = retained.metadata().unwrap();
    for n in 0..62 {
        let text = format!("# mock-retained-{n}\n[Rule]\n");
        let digest = hex::encode(Sha256::digest(&text));
        fs::write(cache.join(format!("{digest}.sgmodule")), text).unwrap();
    }
    let launch = |module: &std::path::Path| {
        publish(module)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let one = launch(&first);
    let two = launch(&second);
    let outputs = [
        one.wait_with_output().unwrap(),
        two.wait_with_output().unwrap(),
    ];
    assert_eq!(
        outputs
            .iter()
            .filter(|output| output.status.success())
            .count(),
        1
    );
    let refused = outputs
        .iter()
        .find(|output| !output.status.success())
        .unwrap();
    assert!(String::from_utf8_lossy(&refused.stderr).contains("capacity reached"));
    assert!(publish(&seed).output().unwrap().status.success());
    assert_eq!(retained.metadata().unwrap().ino(), metadata.ino());
    assert_eq!(
        retained.metadata().unwrap().modified().unwrap(),
        metadata.modified().unwrap()
    );
    let names: Vec<_> = fs::read_dir(cache)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        names
            .iter()
            .filter(|name| name.to_string_lossy().ends_with(".sgmodule"))
            .count(),
        64
    );
    assert!(
        !names
            .iter()
            .any(|name| name.to_string_lossy().starts_with(".publish."))
    );
}

#[test]
fn client_policy_publishers_retry_fixed_stages_without_replacing_lock_inodes() {
    let fixture = Fixture::new();
    let etc = fixture.path("etc");
    let publication = etc.join(".spike-publication");
    let store = etc.join(".spike-client-policies");
    for (directory, lock, stage) in [
        (&publication, "writer.lock", ".pending-initialization"),
        (&store, ".publisher.lock", ".pending-initialization"),
    ] {
        fs::create_dir_all(directory).unwrap();
        fs::write(directory.join(lock), "").unwrap();
        fs::write(directory.join(stage), "mock-partial").unwrap();
    }
    fs::write(store.join(".publish.pending"), "mock-abandoned").unwrap();
    fs::write(publication.join(".pending-module"), "mock-abandoned").unwrap();
    fs::write(publication.join(".pending-main"), "mock-abandoned").unwrap();
    let module = fixture.path("policy.sgmodule");
    fs::write(&module, "[Rule]\nSRC-IP,192.0.2.8/32,DIRECT\n").unwrap();
    let profile = fixture.path("candidate.conf");
    fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let publisher = store.join(".publisher.lock").metadata().unwrap().ino();
    let writer = publication.join("writer.lock").metadata().unwrap().ino();
    assert!(
        fixture
            .command(&[
                "client-policy-publish",
                module.to_str().unwrap(),
                etc.to_str().unwrap(),
            ])
            .status
            .success()
    );
    let activate = [
        "client-policy-activate",
        profile.to_str().unwrap(),
        module.to_str().unwrap(),
    ];
    let effective = etc.join("effective.conf");
    fs::create_dir(&effective).unwrap();
    assert!(!fixture.command(&activate).status.success());
    assert!(effective.is_dir());
    assert!(!publication.join(".pending-main").exists());
    fs::remove_dir(&effective).unwrap();
    assert!(fixture.command(&activate).status.success());

    assert_eq!(fs::read(&effective).unwrap(), fs::read(&profile).unwrap());
    assert_eq!(
        fs::read(etc.join(".client-policy.current.sgmodule")).unwrap(),
        fs::read(&module).unwrap()
    );
    assert_eq!(
        store.join(".publisher.lock").metadata().unwrap().ino(),
        publisher
    );
    assert_eq!(
        publication.join("writer.lock").metadata().unwrap().ino(),
        writer
    );
    for (directory, expected_count) in [(&store, 3), (&publication, 2)] {
        assert_eq!(fs::read_dir(directory).unwrap().count(), expected_count);
    }
}

#[test]
fn client_policy_activation_tolerates_non_utf8_effective_profile() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    fixture.script(
        "mock-binary",
        r#"printf '%s\n' '{"ok":true,"features":{"client_policy_read_lease":1}}'"#,
    );
    let etc = fixture.path("etc");
    fs::create_dir(&etc).unwrap();
    // Previous effective.conf contains non-UTF-8 bytes in a comment.
    fs::write(
        etc.join("effective.conf"),
        b"# \xff\xfe mock\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();

    let module = fixture.path("mock.sgmodule");
    let profile = fixture.path("mock.conf");
    let digest = hex::encode(Sha256::digest(b"# mock-module\n"));
    fs::write(&module, b"# mock-module\n").unwrap();
    let mut profile_bytes = format!(
        "# spike-client-policy-store-version: 1\n# spike-client-policy-sha256: {digest}\n# "
    )
    .into_bytes();
    profile_bytes.extend_from_slice(b"\xff\xfe non-utf8\n[Module]\n");
    profile_bytes.extend_from_slice(
        format!(
            "Spike-LAN-Client-Policies-{digest} = .spike-client-policies-v1/{digest}.sgmodule\n"
        )
        .as_bytes(),
    );
    fs::write(&profile, &profile_bytes).unwrap();

    let output = fixture.command(&[
        "client-policy-activate",
        profile.to_str().unwrap(),
        module.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(etc.join("effective.conf")).unwrap(), profile_bytes);
}
