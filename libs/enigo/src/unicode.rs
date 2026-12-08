//! UTF-16 Unicode key-event encoding and batching helpers for atomic input injection.

/// Maximum number of `KEYEVENTF_UNICODE` down/up events submitted in a single
/// `SendInput` batch. Must be even and at least 4 so a surrogate pair (4 events)
/// is never split across batches.
pub const MAX_UNICODE_SEND_INPUT_BATCH: usize = 256;

/// A single UTF-16 code unit key transition (`key_up == false` for press, `true` for release).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnicodeKeyEvent {
    /// UTF-16 code unit (BMP scalar or high/low surrogate).
    pub code_unit: u16,
    /// `false` for key down, `true` for key up.
    pub key_up: bool,
}

/// Encode a UTF-8 string into ordered UTF-16 key down/up events suitable for
/// atomic `SendInput` injection on Windows.
///
/// - BMP characters produce `[down, up]` (2 events).
/// - Non-BMP characters (surrogate pairs `[high, low]`) produce
///   `[high_down, low_down, high_up, low_up]` (4 events) so Windows receives the
///   complete surrogate pair atomically without leaving stuck surrogate key-downs.
pub fn encode_utf16_key_events(sequence: &str) -> Vec<UnicodeKeyEvent> {
    let mut events = Vec::with_capacity(sequence.len().saturating_mul(2));
    let mut buf = [0u16; 2];
    for ch in sequence.chars() {
        let units = ch.encode_utf16(&mut buf);
        if units.len() == 1 {
            events.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: false,
            });
            events.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: true,
            });
        } else {
            events.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: false,
            });
            events.push(UnicodeKeyEvent {
                code_unit: units[1],
                key_up: false,
            });
            events.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: true,
            });
            events.push(UnicodeKeyEvent {
                code_unit: units[1],
                key_up: true,
            });
        }
    }
    events
}

/// Split UTF-16 key events for `sequence` into atomic batches of at most
/// `max_events_per_batch` events without ever splitting a character's down/up
/// sequence or a 4-event surrogate pair across batches.
pub fn batch_utf16_key_events(
    sequence: &str,
    max_events_per_batch: usize,
) -> Vec<Vec<UnicodeKeyEvent>> {
    if sequence.is_empty() {
        return Vec::new();
    }
    let limit = max_events_per_batch.max(4);
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut buf = [0u16; 2];

    for ch in sequence.chars() {
        let units = ch.encode_utf16(&mut buf);
        let needed = units.len() * 2;
        if !current.is_empty() && current.len() + needed > limit {
            batches.push(std::mem::take(&mut current));
        }
        if units.len() == 1 {
            current.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: false,
            });
            current.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: true,
            });
        } else {
            current.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: false,
            });
            current.push(UnicodeKeyEvent {
                code_unit: units[1],
                key_up: false,
            });
            current.push(UnicodeKeyEvent {
                code_unit: units[0],
                key_up: true,
            });
            current.push(UnicodeKeyEvent {
                code_unit: units[1],
                key_up: true,
            });
        }
    }

    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_sequence_produces_no_events_or_batches() {
        assert!(encode_utf16_key_events("").is_empty());
        assert!(batch_utf16_key_events("", MAX_UNICODE_SEND_INPUT_BATCH).is_empty());
    }

    #[test]
    fn ascii_and_chinese_cjk_bmp_encoded_in_order() {
        let text = "你好世界abc，。！";
        let events = encode_utf16_key_events(text);
        let expected_units: Vec<u16> = text.encode_utf16().collect();
        assert_eq!(events.len(), expected_units.len() * 2);

        for (i, &unit) in expected_units.iter().enumerate() {
            assert_eq!(
                events[i * 2],
                UnicodeKeyEvent {
                    code_unit: unit,
                    key_up: false,
                }
            );
            assert_eq!(
                events[i * 2 + 1],
                UnicodeKeyEvent {
                    code_unit: unit,
                    key_up: true,
                }
            );
        }

        // Typical IME phrase must be injected in one single atomic SendInput batch.
        let batches = batch_utf16_key_events(text, MAX_UNICODE_SEND_INPUT_BATCH);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0], events);
    }

    #[test]
    fn surrogate_pairs_emit_complete_down_and_up_events() {
        // CJK Extension B (U+20000) and Emoji (U+1F600) both require UTF-16 surrogate pairs.
        let text = "𠀀😀";
        let events = encode_utf16_key_events(text);
        let units: Vec<u16> = text.encode_utf16().collect();
        assert_eq!(units.len(), 4);
        assert_eq!(
            events,
            vec![
                UnicodeKeyEvent {
                    code_unit: units[0],
                    key_up: false,
                },
                UnicodeKeyEvent {
                    code_unit: units[1],
                    key_up: false,
                },
                UnicodeKeyEvent {
                    code_unit: units[0],
                    key_up: true,
                },
                UnicodeKeyEvent {
                    code_unit: units[1],
                    key_up: true,
                },
                UnicodeKeyEvent {
                    code_unit: units[2],
                    key_up: false,
                },
                UnicodeKeyEvent {
                    code_unit: units[3],
                    key_up: false,
                },
                UnicodeKeyEvent {
                    code_unit: units[2],
                    key_up: true,
                },
                UnicodeKeyEvent {
                    code_unit: units[3],
                    key_up: true,
                },
            ]
        );
    }

    #[test]
    fn batching_never_splits_bmp_or_surrogate_pairs() {
        // "你" (2 events) + "😀" (4 events) + "好" (2 events) + "𠀀" (4 events) = 12 events.
        // With max_events_per_batch = 4:
        // Batch 1: "你" (2) — "😀" needs 4, so "😀" starts Batch 2.
        // Batch 2: "😀" (4)
        // Batch 3: "好" (2) — "𠀀" needs 4, so "𠀀" starts Batch 4.
        // Batch 4: "𠀀" (4)
        let text = "你😀好𠀀";
        let batches = batch_utf16_key_events(text, 4);
        assert_eq!(batches.len(), 4);
        assert_eq!(batches[0].len(), 2);
        assert_eq!(batches[1].len(), 4);
        assert_eq!(batches[2].len(), 2);
        assert_eq!(batches[3].len(), 4);

        for batch in &batches {
            let downs = batch.iter().filter(|e| !e.key_up).count();
            let ups = batch.iter().filter(|e| e.key_up).count();
            assert_eq!(downs, ups, "every batch must have balanced down/up events");
        }

        let flattened: Vec<UnicodeKeyEvent> = batches.into_iter().flatten().collect();
        assert_eq!(flattened, encode_utf16_key_events(text));
    }

    #[test]
    fn fast_chinese_phrase_burst_fits_in_single_atomic_batch() {
        let phrase: String = "微软拼音输入法流畅不吞字测试".repeat(9); // 126 chars -> 252 events <= 256
        let batches = batch_utf16_key_events(&phrase, MAX_UNICODE_SEND_INPUT_BATCH);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), phrase.chars().count() * 2);
    }
}
