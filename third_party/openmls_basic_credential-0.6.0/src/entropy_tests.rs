use super::{generate_pcurve_key, CryptoError, OsRngAdapter, SigningKey};
use p256::elliptic_curve::rand_core::TryRng;

#[test]
fn signing_keys_have_zeroizing_drop_guarantees() {
    fn requires_zeroizing_drop<T: zeroize::ZeroizeOnDrop>() {}
    requires_zeroizing_drop::<SigningKey>();
    requires_zeroizing_drop::<p384::ecdsa::SigningKey>();
    requires_zeroizing_drop::<ed25519_dalek::SigningKey>();
    requires_zeroizing_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>();
    requires_zeroizing_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
    requires_zeroizing_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>();
    requires_zeroizing_drop::<tls_codec::SecretVLBytes>();
}

struct TestRng {
    partial_failure: Option<usize>,
    calls: usize,
}

impl rand_core::CryptoRng for TestRng {}

impl rand_core::RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        panic!("adapter must use the fallible entropy method")
    }

    fn next_u64(&mut self) -> u64 {
        panic!("adapter must use the fallible entropy method")
    }

    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("adapter must use the fallible entropy method")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), rand_core::Error> {
        self.calls += 1;
        if let Some(count) = self.partial_failure {
            let count = count.min(dst.len());
            dst[..count].fill(1);
            return Err(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into());
        }
        dst.fill(1);
        Ok(())
    }
}

#[test]
fn entropy_failure_never_returns_a_pcurve_key() {
    for partial in [0, 1, 16, 31, 32, 47, 48] {
        let mut rng = TestRng {
            partial_failure: Some(partial),
            calls: 0,
        };
        assert!(matches!(
            generate_pcurve_key::<SigningKey>(&mut rng),
            Err(CryptoError::InsufficientRandomness)
        ));
        assert_eq!(rng.calls, 1);
        rng.calls = 0;
        assert!(matches!(
            generate_pcurve_key::<p384::ecdsa::SigningKey>(&mut rng),
            Err(CryptoError::InsufficientRandomness)
        ));
        assert_eq!(rng.calls, 1);
    }
}

#[test]
fn adapter_propagates_failures_for_every_method() {
    let mut adapter = OsRngAdapter(TestRng {
        partial_failure: Some(1),
        calls: 0,
    });
    assert!(adapter.try_next_u32().is_err());
    assert!(adapter.try_next_u64().is_err());
    assert!(adapter.try_fill_bytes(&mut [0; 64]).is_err());
    assert_eq!(adapter.0.calls, 3);
}

#[test]
fn adapter_preserves_successful_bytes_and_pcurve_generation() {
    let mut rng = TestRng {
        partial_failure: None,
        calls: 0,
    };
    let mut adapter = OsRngAdapter(&mut rng);
    assert_eq!(adapter.try_next_u32().unwrap(), 0x0101_0101);
    assert_eq!(adapter.try_next_u64().unwrap(), 0x0101_0101_0101_0101);
    let mut bytes = [0; 64];
    adapter.try_fill_bytes(&mut bytes).unwrap();
    assert_eq!(bytes, [1; 64]);
    assert_eq!(rng.calls, 3);
    let key: SigningKey = generate_pcurve_key(&mut rng).unwrap();
    assert_eq!(key.to_bytes().as_slice(), &[1; 32]);
    let key: p384::ecdsa::SigningKey = generate_pcurve_key(&mut rng).unwrap();
    assert_eq!(key.to_bytes().as_slice(), &[1; 48]);
}
