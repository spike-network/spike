//! Runtime stdout and stderr, read line by line as they are written so a test
//! can wait for the log line that marks a lifecycle phase.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

pub struct RuntimeOutput {
    lines: Receiver<String>,
    seen: String,
}

impl RuntimeOutput {
    /// Forwards every line of `pipes` from a reader thread per pipe.
    pub fn capture(pipes: Vec<Box<dyn Read + Send>>) -> Self {
        let (sender, lines) = mpsc::channel();
        for pipe in pipes {
            let sender = sender.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    if sender.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Self {
            lines,
            seen: String::new(),
        }
    }

    /// Blocks until a line containing `needle` arrives; the watchdog only
    /// bounds a runtime that never logs it.
    pub fn wait_for(&mut self, needle: &str) {
        loop {
            match self.lines.recv_timeout(Duration::from_secs(10)) {
                Ok(line) => {
                    let found = line.contains(needle);
                    self.seen.push_str(&line);
                    self.seen.push('\n');
                    if found {
                        return;
                    }
                }
                Err(error) => panic!("runtime never logged {needle:?}: {error}\n{}", self.seen),
            }
        }
    }

    /// Everything the runtime wrote, once every pipe has closed.
    pub fn finish(&mut self) -> String {
        loop {
            match self.lines.recv_timeout(Duration::from_secs(10)) {
                Ok(line) => {
                    self.seen.push_str(&line);
                    self.seen.push('\n');
                }
                Err(RecvTimeoutError::Disconnected) => return std::mem::take(&mut self.seen),
                Err(RecvTimeoutError::Timeout) => {
                    panic!("runtime output stayed open:\n{}", self.seen)
                }
            }
        }
    }
}
