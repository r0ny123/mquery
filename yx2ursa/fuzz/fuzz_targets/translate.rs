//! Any rule text, valid or not, has to come back as an answer. A panic
//! anywhere counts as a crash here, even one `translate` would catch and turn
//! into an "every file" query for that rule.
#![no_main]

use libfuzzer_sys::fuzz_target;
use yx2ursa_core::{metadata_only, translate, Options};

fuzz_target!(|data: &[u8]| {
    // The first byte picks the options, the rest is the rule source.
    let Some((&flags, source)) = data.split_first() else {
        return;
    };
    let options = Options {
        relaxed_re: flags & 1 != 0,
        explain: flags & 2 != 0,
        filesize: flags & 4 != 0,
        ..Options::default()
    };
    translate(source, &options);
    metadata_only(source, u64::from(flags) << 8);
});
