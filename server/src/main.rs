use chacha20poly1305::{ aead::Aead, ChaCha20Poly1305, Key, KeyInit, Nonce };
use dotenvy::dotenv;
use std::env;
use tokio::net::UdpSocket;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenv().ok();

    let secret_key = env
        ::var("SEALVPN_SECRET_KEY")
        .expect("SEALVPN_SECRET_KEY must be set in .env");

    if secret_key.len() != 32 {
        panic!("Secret key must be exactly 32 bytes long!");
    }

    let key = Key::from_slice(secret_key.as_bytes());
    let cipher = ChaCha20Poly1305::new(key);

    let socket = UdpSocket::bind("0.0.0.0:5000").await?;

    println!("SealVPN Server online. Listening for encrypted traffic on port 5000");

    let mut buf = [0; 4096];

    loop {
        let (len, addr) = socket.recv_from(&mut buf).await?;
        let received_data = &buf[..len];

        if received_data.len() < 28 {
            println!("Received malformed packet. Dropping.");
            continue;
        }

        let (nonce_bytes, ciphertext) = received_data.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        match cipher.decrypt(nonce, ciphertext) {
            Ok(plaintext) => {
                println!(
                    "SUCCESS! Decrypted {} bytes of pure IP traffic from {}",
                    plaintext.len(),
                    addr
                );
            }
            Err(_) => {
                println!("ALERT: Decryption failed (Wrong key or tampered data) from {}", addr);
            }
        }
    }
}
