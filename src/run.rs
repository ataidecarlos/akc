use std::io::{self, Read, Write};

use zeroize::{Zeroize, Zeroizing};

struct Mask {
    value: Zeroizing<Vec<u8>>,
    replacement: Vec<u8>,
}

pub struct Masker {
    masks: Vec<Mask>,
    pending: Zeroizing<Vec<u8>>,
}

impl Masker {
    pub fn new(secrets: &[(String, Zeroizing<Vec<u8>>)]) -> Self {
        let mut masks = Vec::new();
        for (name, value) in secrets {
            let long_enough = match std::str::from_utf8(value) {
                Ok(text) => text.chars().count() >= 8,
                Err(_) => value.len() >= 8,
            };
            if !long_enough {
                continue;
            }
            masks.push(Mask {
                value: Zeroizing::new(value.to_vec()),
                replacement: format!("[{name} hidden]").into_bytes(),
            });
        }
        masks.sort_by(|a, b| {
            b.value
                .len()
                .cmp(&a.value.len())
                .then_with(|| a.replacement.cmp(&b.replacement))
        });
        Self {
            masks,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    fn find(&self, slice: &[u8]) -> Option<usize> {
        self.masks
            .iter()
            .position(|mask| slice.starts_with(&mask.value))
    }

    fn is_proper_prefix_of_secret(&self, slice: &[u8]) -> bool {
        !slice.is_empty()
            && self
                .masks
                .iter()
                .any(|mask| mask.value.len() > slice.len() && mask.value.starts_with(slice))
    }

    fn consume_pending(&mut self, output: &mut Vec<u8>, hold_possible_prefix: bool) {
        if self.masks.is_empty() {
            output.append(&mut self.pending);
            return;
        }
        let mut i = 0usize;
        while i < self.pending.len() {
            if hold_possible_prefix && self.is_proper_prefix_of_secret(&self.pending[i..]) {
                break;
            }
            if let Some(index) = self.find(&self.pending[i..]) {
                output.extend_from_slice(&self.masks[index].replacement);
                i += self.masks[index].value.len();
                continue;
            }
            output.push(self.pending[i]);
            i += 1;
        }
        if i > 0 {
            let rest = self.pending.split_off(i);
            let mut consumed = std::mem::replace(&mut self.pending, Zeroizing::new(rest));
            consumed.zeroize();
        }
    }

    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) {
        self.pending.extend_from_slice(input);
        self.consume_pending(out, true);
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.consume_pending(out, false);
        self.pending.zeroize();
    }
}

impl Drop for Masker {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

pub fn copy_masked<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    mut masker: Masker,
) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    let mut output = Vec::new();
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        output.clear();
        masker.push(&buffer[..read], &mut output);
        buffer[..read].zeroize();
        if !output.is_empty() {
            writer.write_all(&output)?;
            writer.flush()?;
        }
    }
    output.clear();
    masker.finish(&mut output);
    if !output.is_empty() {
        writer.write_all(&output)?;
    }
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets() -> Vec<(String, Zeroizing<Vec<u8>>)> {
        vec![
            (
                "API_TOKEN".into(),
                Zeroizing::new(b"fake-super-secret-value".to_vec()),
            ),
            ("SHORT".into(), Zeroizing::new(b"tiny".to_vec())),
            ("OTHER".into(), Zeroizing::new(b"fake-super".to_vec())),
        ]
    }

    #[test]
    fn replaces_values_and_leaves_short_values_alone() {
        let mut masker = Masker::new(&secrets());
        let mut out = Vec::new();
        masker.push(b"token=fake-super-secret-value short=tiny", &mut out);
        masker.finish(&mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "token=[API_TOKEN hidden] short=tiny"
        );
    }

    #[test]
    fn replaces_a_value_split_across_two_writes_and_across_many_splits() {
        let mut masker = Masker::new(&secrets());
        let mut out = Vec::new();
        masker.push(b"before fake-sup", &mut out);
        masker.push(b"er-secret-value after", &mut out);
        masker.finish(&mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "before [API_TOKEN hidden] after"
        );

        for chunk_size in 1..=8 {
            let mut masker = Masker::new(&secrets());
            let input = b"x fake-super-secret-value y fake-super z";
            let mut out = Vec::new();
            for chunk in input.chunks(chunk_size) {
                masker.push(chunk, &mut out);
            }
            masker.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "x [API_TOKEN hidden] y [OTHER hidden] z",
                "chunk size {chunk_size}"
            );
        }
    }

    #[test]
    fn releases_output_immediately_unless_it_could_be_a_secret_prefix() {
        let mut masker = Masker::new(&secrets());
        let mut out = Vec::new();
        masker.push(b"ready on :3000\nnext ", &mut out);
        assert_eq!(
            String::from_utf8(out.clone()).unwrap(),
            "ready on :3000\nnext "
        );
        out.clear();
        masker.push(b"fa", &mut out);
        assert!(out.is_empty(), "held possible secret prefix");
        masker.push(b"ke-", &mut out);
        assert!(out.is_empty(), "still could be the secret");
        masker.push(b"other\n", &mut out);
        assert_eq!(String::from_utf8(out).unwrap(), "fake-other\n");
        assert!(masker.pending.is_empty());
    }

    #[test]
    fn copy_masked_reads_and_writes() {
        let input: &[u8] = b"prefix fake-super-secret-value suffix";
        let mut out = Vec::new();
        copy_masked(input, &mut out, Masker::new(&secrets())).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "prefix [API_TOKEN hidden] suffix"
        );
    }
}
