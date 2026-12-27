//! For wallets: encrypts to the network's published key.
use secp256k1::{ecdh::SharedSecret, PublicKey, SecretKey};

pub fn transaction_key(network_pk: &PublicKey, own: &SecretKey) -> [u8; 32] {
    SharedSecret::new(network_pk, own).secret_bytes()
}
