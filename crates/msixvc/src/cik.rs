use std::collections::HashMap;

use uuid::Uuid;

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

#[cfg(test)]
mod tests {
    use super::parse_cik;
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
}
