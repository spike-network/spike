//! Console output captured while the script editor evaluates a script.

#[derive(Debug, Default)]
#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(crate) struct EditorLogs {
    pub(super) messages: Vec<String>,
    bytes: usize,
    pub(super) truncated: bool,
}

impl EditorLogs {
    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub(super) fn push(&mut self, message: &str) {
        if self.messages.len() >= 128 || self.bytes >= 64 * 1024 {
            self.truncated = true;
            return;
        }
        let available = (64 * 1024 - self.bytes).min(4096);
        let mut end = message.len().min(available);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        self.truncated |= end != message.len();
        self.bytes += end;
        self.messages.push(message[..end].into());
    }
}
