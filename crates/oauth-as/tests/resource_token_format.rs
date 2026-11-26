// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Matthew Jackson

//! Choosing the access token format per RFC 8707 resource (`ServerConfig::resource_token_formats`).
//!
//! The deployment this exists for runs an opaque-token API in the same process as the AS (it can
//! look a token up, and an opaque token is revocable the moment the AS stops honouring it) next to
//! a resource server in another service that must validate offline and therefore needs an RFC 9068
//! JWT. Through 1.1 the format was one server-wide setting, so such a deployment had to give one of
//! the two the wrong format, or run two `AuthorizationServer`s over one store and route `/token`
//! between them by peeking at the form body.
//!
//! What is checked here: each resource gets the format named for it, a token with no resource and
//! a token whose resources disagree get the server-wide format (today's behaviour), the refresh
//! grant follows the same rule as the code grant, and the key set and `jwks_uri` this server
//! publishes cover every key it can sign with, not only the server-wide one.

#![cfg(feature = "jwt-p256")]

mod support;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;

use oauth_as::jwt::{AccessTokenFormat, EcdsaP256Key, JwtConfig};
use oauth_as::server::UserApproval;
use oauth_as::{
    AuthorizationRequest, AuthorizationServer, ClientId, MemoryStorage, ServerConfig, TokenRequest,
    TokenResponse,
};
use support::{public_client, ManualClock, PUBLIC_REDIRECT, RFC7636_VERIFIER};

const LOCAL: &str = "https://app.example/mcp";
const EXTERNAL: &str = "https://api.other.example";

fn jwt(kid: &str, jwks_uri: &str) -> AccessTokenFormat {
    let key = EcdsaP256Key::try_generate(kid).expect("test key entropy");
    AccessTokenFormat::Jwt(Box::new(
        JwtConfig::new(key, "https://default-audience.example").with_jwks_uri(jwks_uri),
    ))
}

fn config() -> ServerConfig {
    ServerConfig::new("https://as.example", "https://as.example/device")
}

async fn server(cfg: ServerConfig) -> AuthorizationServer<MemoryStorage, ManualClock> {
    let srv = AuthorizationServer::with_clock(cfg, MemoryStorage::new(), ManualClock::at_epoch());
    srv.register_client(public_client()).await.unwrap();
    srv
}

/// A full authorization code flow for the public client, naming `resources`.
async fn code_flow(
    srv: &AuthorizationServer<MemoryStorage, ManualClock>,
    resources: &[&str],
) -> TokenResponse {
    let challenge = oauth_as::pkce::code_challenge_s256(RFC7636_VERIFIER);
    let mut pairs = vec![
        ("response_type", "code".to_string()),
        ("client_id", "public-app".to_string()),
        ("redirect_uri", PUBLIC_REDIRECT.to_string()),
        ("scope", "read".to_string()),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256".to_string()),
    ];
    pairs.extend(resources.iter().map(|r| ("resource", r.to_string())));
    let validated = srv
        .validate_authorization_request(&AuthorizationRequest::from_pairs(pairs))
        .await
        .unwrap();
    let code = srv
        .issue_authorization_code(UserApproval::granted(&validated, "user-1"))
        .await
        .unwrap()
        .code;
    srv.token(TokenRequest::AuthorizationCode {
        client_id: ClientId::new("public-app"),
        client_secret: None,
        code,
        redirect_uri: Some(PUBLIC_REDIRECT.to_string()),
        code_verifier: Some(RFC7636_VERIFIER.to_string()),
    })
    .await
    .unwrap()
}

/// The JWS header and payload when `token` is a compact JWS, `None` when it is opaque. Decoded
/// here rather than asked of the code under test.
fn jws(token: &str) -> Option<(Value, Value)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let decode = |p: &str| serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap();
    Some((decode(parts[0]), decode(parts[1])))
}

/// Opaque server-wide, JWT for the external resource only: the shape this exists for.
#[tokio::test]
async fn a_resource_named_jwt_gets_a_jwt_and_the_others_stay_opaque() {
    let mut cfg = config();
    cfg.resource_token_formats = Some(
        vec![(
            EXTERNAL.to_string(),
            jwt("external-kid", "https://as.example/jwks"),
        )]
        .into(),
    );
    let srv = server(cfg).await;

    let external = code_flow(&srv, &[EXTERNAL]).await;
    let (header, claims) = jws(&external.access_token).expect("the external resource gets a JWT");
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["kid"], "external-kid");
    assert_eq!(claims["aud"], EXTERNAL);

    for resources in [&[LOCAL][..], &[][..]] {
        let token = code_flow(&srv, resources).await.access_token;
        assert!(
            jws(&token).is_none(),
            "{resources:?} is not named, so it gets the server-wide opaque format: {token}"
        );
    }

    // Persisted either way: introspection sees both, as it does for a server-wide JWT.
    for token in [&external.access_token] {
        assert!(srv.introspect(token).await.unwrap().is_some());
    }
}

/// The reverse: JWT server-wide, opaque for the in-process resource, which then gets a token that
/// leaks no claims and is revoked the moment the AS forgets it.
#[tokio::test]
async fn a_resource_named_opaque_opts_out_of_a_server_wide_jwt() {
    let mut cfg = config();
    cfg.access_token_format = jwt("default-kid", "https://as.example/jwks");
    cfg.resource_token_formats = Some(vec![(LOCAL.to_string(), AccessTokenFormat::Opaque)].into());
    let srv = server(cfg).await;

    let local = code_flow(&srv, &[LOCAL]).await.access_token;
    assert!(jws(&local).is_none(), "LOCAL is named opaque: {local}");
    let (header, claims) = jws(&code_flow(&srv, &[EXTERNAL]).await.access_token)
        .expect("EXTERNAL is not named, so it gets the server-wide JWT");
    assert_eq!(header["kid"], "default-kid");
    assert_eq!(claims["aud"], EXTERNAL);
}

/// A token for several resources is ONE token, so it has one format. When the resources agree it
/// is theirs; when they disagree it is the server-wide one, which is what the token would have
/// been before per-resource formats existed. Picking either side's choice would hand one resource
/// a format it was configured not to receive.
#[tokio::test]
async fn resources_that_disagree_fall_back_to_the_server_wide_format() {
    let other_external = "https://api.third.example";
    let mut cfg = config();
    let shared = jwt("shared-kid", "https://as.example/jwks");
    cfg.resource_token_formats = Some(
        vec![
            (EXTERNAL.to_string(), shared.clone()),
            (other_external.to_string(), shared),
        ]
        .into(),
    );
    let srv = server(cfg).await;

    let agree = code_flow(&srv, &[EXTERNAL, other_external]).await;
    let (_, claims) = jws(&agree.access_token).expect("both name the same JWT format");
    assert_eq!(claims["aud"], serde_json::json!([EXTERNAL, other_external]));

    let disagree = code_flow(&srv, &[EXTERNAL, LOCAL]).await.access_token;
    assert!(
        jws(&disagree).is_none(),
        "EXTERNAL says JWT and LOCAL is unnamed (opaque), so the server-wide opaque wins"
    );
}

/// The refresh grant issues for the chain's resource set, so it picks the format the code grant
/// did. A resource server that validates JWTs offline must not start receiving opaque tokens the
/// first time its client refreshes.
#[tokio::test]
async fn a_refreshed_token_keeps_its_resource_format() {
    let mut cfg = config();
    cfg.resource_token_formats = Some(
        vec![(
            EXTERNAL.to_string(),
            jwt("external-kid", "https://as.example/jwks"),
        )]
        .into(),
    );
    let srv = server(cfg).await;
    let first = code_flow(&srv, &[EXTERNAL]).await;
    let refreshed = srv
        .token(TokenRequest::RefreshToken {
            client_id: ClientId::new("public-app"),
            client_secret: None,
            refresh_token: first
                .refresh_token
                .expect("the client has the refresh grant"),
            scope: None,
        })
        .await
        .unwrap();
    let (_, claims) = jws(&refreshed.access_token).expect("still a JWT after refresh");
    assert_eq!(claims["aud"], EXTERNAL);
}

/// RFC 8414 section 2 and RFC 9068 section 4: a server that signs tokens publishes the keys a
/// resource server needs to check them. With the signer named only per resource, the server-wide
/// format is opaque, and the key set and `jwks_uri` must still be there, or the external resource
/// cannot verify a single token it is sent. Keys shared by several resources appear once.
#[tokio::test]
async fn the_key_set_and_jwks_uri_cover_every_per_resource_signer() {
    let shared = jwt("shared-kid", "https://as.example/jwks");
    let mut cfg = config();
    cfg.resource_token_formats = Some(
        vec![
            (EXTERNAL.to_string(), shared.clone()),
            ("https://api.third.example".to_string(), shared),
            (
                "https://api.fourth.example".to_string(),
                jwt("fourth-kid", "https://as.example/jwks"),
            ),
            (LOCAL.to_string(), AccessTokenFormat::Opaque),
        ]
        .into(),
    );
    let srv = server(cfg).await;

    let kids: Vec<String> = serde_json::to_value(srv.jwks().expect("a key set is published"))
        .unwrap()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(kids, ["shared-kid", "fourth-kid"]);
    assert_eq!(srv.jwks_uri(), Some("https://as.example/jwks"));
    assert_eq!(
        srv.metadata().jwks_uri.as_deref(),
        Some("https://as.example/jwks")
    );

    // And the control: nothing signs, so nothing is published.
    let mut opaque = config();
    opaque.resource_token_formats =
        Some(vec![(LOCAL.to_string(), AccessTokenFormat::Opaque)].into());
    let srv = server(opaque).await;
    assert!(srv.jwks().is_none());
    assert!(srv.metadata().jwks_uri.is_none());
}

/// A signer named for one resource is held to the checks the server-wide signer already is: an
/// algorithm this server's allow list refuses (or its crypto provider cannot verify) fails
/// CONSTRUCTION, rather than surfacing as a `server_error` on the first token for that resource.
#[test]
fn a_per_resource_signer_with_a_refused_algorithm_fails_construction() {
    use oauth_as::jwt::{AlgAllowList, JwsAlg};
    let mut cfg = config();
    cfg.jws_alg_allow_list = AlgAllowList::only(&[JwsAlg::Ps256]);
    cfg.resource_token_formats = Some(
        vec![(
            EXTERNAL.to_string(),
            jwt("es256-kid", "https://as.example/jwks"),
        )]
        .into(),
    );
    let built = AuthorizationServer::with_clock_and_crypto(
        cfg,
        MemoryStorage::new(),
        ManualClock::at_epoch(),
        oauth_as::crypto::default_provider().expect("a backend is compiled in"),
    );
    assert!(
        built.is_err(),
        "ES256 is outside the allow list, so the server must refuse to start"
    );
}
