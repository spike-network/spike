use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn main() {
    println!("cargo:rerun-if-env-changed=SPIKE_BUILD_GIT_COMMIT");
    let commit = std::env::var("SPIKE_BUILD_GIT_COMMIT").ok().or_else(|| {
        for name in [
            Some("HEAD".to_owned()),
            git(&["symbolic-ref", "-q", "HEAD"]),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(path) = git(&["rev-parse", "--git-path", &name]) {
                println!("cargo:rerun-if-changed={path}");
            }
        }
        git(&["rev-parse", "--verify", "HEAD"])
    });
    let revision = commit
        .as_deref()
        .and_then(|id| id.get(..8))
        .filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or("local");
    println!("cargo:rustc-env=SPIKE_APPLY_REVISION={revision}");
}
