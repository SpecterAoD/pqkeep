// PQKeep patch (#478): no runtime localization. Messages are the stable Fluent message IDs
// from `i18n/en-US/age.ftl`; this removes the fluent/i18n-embed/rust-embed dependency tree.
// Arguments are still evaluated (by reference) so call sites keep their semantics.

/// Returns the stable age message ID (PQKeep build without localization).
#[doc(hidden)]
#[macro_export]
macro_rules! fl {
    ($message_id:literal) => {{
        ::std::string::String::from($message_id)
    }};

    ($message_id:literal, $($name:ident = $value:expr),* $(,)?) => {{
        $( let _ = &$value; )*
        ::std::string::String::from($message_id)
    }};
}

/// age-localized version of the write! macro.
#[doc(hidden)]
#[macro_export]
macro_rules! wfl {
    ($f:ident, $message_id:literal) => {
        write!($f, "{}", $crate::fl!($message_id))
    };

    ($f:ident, $message_id:literal, $($args:tt)*) => {
        write!($f, "{}", $crate::fl!($message_id, $($args)*))
    };
}

/// age-localized version of the writeln! macro.
#[doc(hidden)]
#[macro_export]
macro_rules! wlnfl {
    ($f:ident, $message_id:literal) => {
        writeln!($f, "{}", $crate::fl!($message_id))
    };

    ($f:ident, $message_id:literal, $($args:tt)*) => {
        writeln!($f, "{}", $crate::fl!($message_id, $($args)*))
    };
}
