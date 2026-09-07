//! Minimal standalone SIP003 process used by the interop suite.
//!
//! This deliberately uses only the standard library so the ignored Docker
//! test can compile it with the active `rustc` and exercise the real child
//! process/environment contract.

use std::env;
use std::fs;
use std::io;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("missing {name}"))
}

fn main() {
    let remote_host = required("SS_REMOTE_HOST");
    let remote_port = required("SS_REMOTE_PORT").parse::<u16>().unwrap();
    let local_host = required("SS_LOCAL_HOST");
    let local_port = required("SS_LOCAL_PORT").parse::<u16>().unwrap();
    let options = env::var("SS_PLUGIN_OPTIONS").unwrap_or_default();

    if let Some(marker) = options
        .split(';')
        .find_map(|option| option.strip_prefix("marker="))
    {
        fs::write(
            marker,
            format!(
                "remote={remote_host}:{remote_port}\nlocal={local_host}:{local_port}\noptions={options}\n"
            ),
        )
        .unwrap();
    }

    let listener = TcpListener::bind((local_host.as_str(), local_port)).unwrap();
    for local in listener.incoming() {
        let local = local.unwrap();
        let remote_host = remote_host.clone();
        thread::spawn(move || {
            let remote = TcpStream::connect((remote_host.as_str(), remote_port)).unwrap();
            relay(local, remote).unwrap();
        });
    }
}

fn relay(mut local: TcpStream, mut remote: TcpStream) -> io::Result<()> {
    let mut local_reader = local.try_clone()?;
    let mut remote_writer = remote.try_clone()?;
    let upload = thread::spawn(move || {
        let result = io::copy(&mut local_reader, &mut remote_writer);
        let _ = remote_writer.shutdown(Shutdown::Write);
        result
    });
    io::copy(&mut remote, &mut local)?;
    let _ = local.shutdown(Shutdown::Write);
    upload
        .join()
        .map_err(|_| io::Error::other("SIP003 upload thread panicked"))??;
    Ok(())
}
