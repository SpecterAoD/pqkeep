use super::{visible, visible_json};

const HIDDEN: &str = "\u{0}\n\u{1b}\u{7f}\u{9b}\u{ad}\u{61c}\u{180e}\u{200b}\u{200f}\u{2028}\u{202e}\u{2060}\u{2066}\u{2069}\u{206f}\u{feff}\u{fff9}\u{fffb}\u{e0000}\u{e007f}";

#[test]
fn hidden_characters_are_escaped() {
    assert_eq!(visible("a\n\u{1b}[2J"), "a\\n\\u{1b}[2J");
    assert_eq!(visible("a\u{202e}b\u{e0041}"), "a\\u{202e}b\\u{e0041}");
    for c in HIDDEN.chars() {
        assert!(visible(&c.to_string()).is_ascii(), "{c:?}");
    }
}

#[test]
fn ordinary_text_stays() {
    for text in ["bericht ä.txt", "Zoë – 日本語 עברית 😀", "a\\u{202e}"] {
        assert_eq!(visible(text), text);
        assert_eq!(visible_json(text), text);
    }
}

#[test]
fn json_values_stay_the_same() {
    let value = serde_json::Value::from(HIDDEN);
    let json = visible_json(&value.to_string());
    assert!(
        json.is_ascii() && !json.contains(char::is_control),
        "{json:?}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap(),
        value
    );
}
