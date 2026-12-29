use arkhe_os_verify::trust::jwks::JwksCache;
use arkhe_os_verify::trust::jwt::JwtToken;

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

#[test]
fn test_parse_valid_jwt() {
    // header: {"alg":"RS256","typ":"JWT"} -> eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9
    // claims: {"iss":"https://token.actions.githubusercontent.com","sub":"repo:arkhe/os"} -> eyJpc3MiOiJodHRwczovL3Rva2VuLmFjdGlvbnMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwic3ViIjoicmVwbzphcmtoZS9vcyJ9
    let token_str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL3Rva2VuLmFjdGlvbnMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwic3ViIjoicmVwbzphcmtoZS9vcyJ9.c2lnbmF0dXJl";

    let token = JwtToken::parse(token_str).expect("Valid JWT should parse successfully");
    assert_eq!(token.header.alg, "RS256");
    assert_eq!(
        token.claims.iss.as_deref(),
        Some("https://token.actions.githubusercontent.com")
    );
    assert_eq!(token.claims.sub.as_deref(), Some("repo:arkhe/os"));
}

#[test]
fn test_jwt_rejects_duplicate_keys_in_header_and_claims() {
    let valid_header = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let valid_claims = base64url_encode(br#"{"iss":"https://example.org","sub":"arkhe"}"#);
    let dup_header = base64url_encode(br#"{"alg":"RS256","typ":"JWT","crit":"a","crit":"b"}"#);
    let dup_claims = base64url_encode(
        br#"{"iss":"https://example.org","sub":"good","role":"user","role":"admin"}"#,
    );

    let token_dup_header = format!("{dup_header}.{valid_claims}.c2ln");
    assert!(
        JwtToken::parse(&token_dup_header).is_err(),
        "JWT com chave duplicada no header deve ser rejeitado em modo fail-closed"
    );

    let token_dup_claims = format!("{valid_header}.{dup_claims}.c2ln");
    assert!(
        JwtToken::parse(&token_dup_claims).is_err(),
        "JWT com chave duplicada em claims deve ser rejeitado em modo fail-closed"
    );
}

#[test]
fn test_jwks_rejects_duplicate_keys() {
    let mut cache = JwksCache::new("https://example.org".to_string());
    let dup_jwks = r#"{
        "keys": [
            { "kty": "RSA", "kid": "k1", "use": "sig", "use": "enc" }
        ]
    }"#;
    assert!(
        cache.load_jwks_json(dup_jwks).is_err(),
        "JWKS com chave duplicada deve ser rejeitado em modo fail-closed"
    );
}
