use std::collections::HashMap;

use uuid::Uuid;

pub const DEVELOPMENT_TEST_CIK_ID: Uuid = Uuid::from_u128(0x33ec8436_5a0e_4f0d_b1ce_3f29c3955039);

// The well-known /lt key used by MakePkg for development-test packages.
// Microsoft documents that these packages are not cryptographically protected.
const DEVELOPMENT_TEST_CIK: [u8; 32] = [
    0x21, 0x75, 0x87, 0xb8, 0xe3, 0x19, 0x45, 0x9c, 0xba, 0x2e, 0xf2, 0x6f, 0x8d, 0xe6, 0x8e, 0xa8,
    0x9a, 0xb6, 0xdc, 0x0f, 0xbc, 0x11, 0x42, 0xd0, 0x9f, 0x44, 0x98, 0xb0, 0xbe, 0xe2, 0x24, 0x96,
];

pub fn parse_cik(bytes: &[u8], package_key_ids: &HashMap<u16, Uuid>) -> Result<[u8; 32], String> {
    if bytes.len() != 48 {
        return Err(format!(
            "invalid CIK file length: expected 48 bytes, got {}",
            bytes.len()
        ));
    }

    let guid_bytes: [u8; 16] = bytes[..16].try_into().expect("validated length");
    let cik_id = Uuid::from_bytes_le(guid_bytes);
    if package_key_ids.get(&0) != Some(&cik_id) {
        return Err(format!(
            "CIK GUID {cik_id} does not match the package's required encryption key GUID"
        ));
    }

    Ok(bytes[16..].try_into().expect("validated length"))
}

pub fn development_test_cik(package_key_ids: &HashMap<u16, Uuid>) -> Result<[u8; 32], String> {
    if package_key_ids.get(&0) != Some(&DEVELOPMENT_TEST_CIK_ID) {
        return Err("package does not use the well-known development-test CIK".to_owned());
    }
    Ok(DEVELOPMENT_TEST_CIK)
}

#[cfg(test)]
mod tests {
    use super::{DEVELOPMENT_TEST_CIK_ID, development_test_cik, parse_cik};
    use std::collections::HashMap;
    use uuid::Uuid;

    #[test]
    fn loads_matching_xodus_cik() {
        let id = Uuid::parse_str("33ec8436-5a0e-4f0d-b1ce-3f29c3955039").unwrap();
        let mut bytes = Vec::from(id.to_bytes_le());
        bytes.extend_from_slice(&[0x5a; 32]);

        let key = parse_cik(&bytes, &HashMap::from([(0, id)])).unwrap();
        assert_eq!(key, [0x5a; 32]);
    }

    #[test]
    fn rejects_wrong_guid_without_exposing_key() {
        let expected = Uuid::new_v4();
        let supplied = Uuid::new_v4();
        let secret = [0xa7; 32];
        let mut bytes = Vec::from(supplied.to_bytes_le());
        bytes.extend_from_slice(&secret);

        let error = parse_cik(&bytes, &HashMap::from([(0, expected)])).unwrap_err();
        assert!(error.contains(&supplied.to_string()));
        assert!(!error.as_bytes().windows(secret.len()).any(|v| v == secret));
    }

    #[test]
    fn rejects_invalid_length() {
        let error = parse_cik(&[0u8; 47], &HashMap::new()).unwrap_err();
        assert!(error.contains("expected 48 bytes"));
    }

    #[test]
    fn loads_development_test_cik_only_for_matching_package() {
        let key = development_test_cik(&HashMap::from([(0, DEVELOPMENT_TEST_CIK_ID)])).unwrap();
        assert_eq!(key.len(), 32);

        let wrong = Uuid::new_v4();
        let error = development_test_cik(&HashMap::from([(0, wrong)])).unwrap_err();
        assert!(error.contains("does not use"));
        assert!(!error.contains(&key.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    }
}
