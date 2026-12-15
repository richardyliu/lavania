use lavania_edge::cloud::{send_to_cloud, CloudClient};

async fn try_send_raw_strings() {
    let client = CloudClient::new_mock();
    let owned_secret = String::from("sk-test-raw-secret-token");
    let _ = client.send_chat(&owned_secret, "gpt-4o-mini").await;

    let borrowed_secret = "sensitive user note";
    let _ = send_to_cloud(&client, borrowed_secret, "gpt-4o-mini").await;
}

fn main() {
    let _ = try_send_raw_strings();
}
