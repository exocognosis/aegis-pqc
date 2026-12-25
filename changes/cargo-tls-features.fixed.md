- The scanner now reports TLS that a Rust crate switches on through Cargo features, such as `tokio-tungstenite` with
  `native-tls` or `reqwest` with its default features. These sites were missing from the inventory and the CBOM.
