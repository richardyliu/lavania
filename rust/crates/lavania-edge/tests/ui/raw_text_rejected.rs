use lavania_edge::cloud::{send_to_cloud, CloudClient};
use lavania_privacy::RawText;

async fn try_send_raw_text() {
    let client = CloudClient::new_mock();
    let raw = RawText::new("John Doe SSN 123-45-6789");
    let _ = client.send_chat(&raw, "gpt-4o-mini").await;
    let _ = send_to_cloud(&client, &raw, "gpt-4o-mini").await;
}

fn main() {
    let _ = try_send_raw_text();
}
