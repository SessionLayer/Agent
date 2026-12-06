/// The one place the `ring` provider is constructed.
///
/// rustls 0.23.48 deprecates `ring::default_provider` because `ring` offers no
/// post-quantum key exchange. The Agent is `ring`-only by design (one TLS
/// backend in the tree, both ends of the plane first-party), so the
/// deprecation is acknowledged here, once, rather than at every call site.
/// Moving to a post-quantum-capable provider is a deliberate backend change,
/// not a dependency bump.
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
}

pub fn install_ring_provider() -> bool {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return false;
    }
    ring_provider().install_default().is_ok()
}

pub fn crypto_provider_installed() -> bool {
    rustls::crypto::CryptoProvider::get_default().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installing_the_provider_is_idempotent_and_leaves_one_installed() {
        let _ = install_ring_provider();
        assert!(crypto_provider_installed());
        let _ = install_ring_provider();
        assert!(crypto_provider_installed());
    }
}
