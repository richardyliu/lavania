//! Compile-time zero-leak proof: raw strings (`String`, `&str`) and `lavania_privacy::RawText`
//! MUST fail to compile if passed to `CloudClient::send_chat` or `send_to_cloud`.

#[test]
fn raw_text_and_strings_cannot_cross_cloud_egress() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/raw_string_rejected.rs");
    t.compile_fail("tests/ui/raw_text_rejected.rs");
}
