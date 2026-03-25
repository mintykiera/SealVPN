use chacha20poly1305::{ ChaCha20Poly1305, Key, aead::{ Aead, AeadCore, KeyInit, OsRng } };
use dotenvy::dotenv;
use etherparse::{ NetSlice, SlicedPacket };
use std::env;
use std::io::Read;
use std::net::UdpSocket;
use tun::Configuration;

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

    let mut config = Configuration::default();
    config.address((10, 0, 0, 1)).netmask((255, 255, 255, 0)).up();

    println!("Creating TUN device...");
    let mut dev = tun::create(&config)?;

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    let server_address = "127.0.0.1:5000";

    println!("SealVPN Client online. Encrypting and sending to {}", server_address);

    let mut buf = [0; 4096];

    loop {
        let amount = dev.read(&mut buf)?;
        let raw_data = &buf[..amount];

        if let Ok(packet) = SlicedPacket::from_ip(raw_data) {
            if let Some(NetSlice::Ipv4(ipv4_slice)) = packet.net {
                let dest = ipv4_slice.header().destination_addr();

                if dest.to_string() == "10.0.0.2" {
                    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);

                    let ciphertext = cipher.encrypt(&nonce, raw_data).expect("Encryption failed!");

                    let mut payload = nonce.to_vec();
                    payload.extend_from_slice(&ciphertext);

                    socket.send_to(&payload, server_address)?;
                    println!(
                        "Encrypted and sent {} bytes (Original packet was {} bytes)",
                        payload.len(),
                        amount
                    );
                }
            }
        }
    }
}
