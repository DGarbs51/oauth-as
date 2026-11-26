// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Matthew Jackson

//! The per-client policy seam (`AuthorizationServer::with_client_policy`): whether one client may
//! omit PKCE, and whether one client's refresh grants rotate.
//!
//! Both are DOWNGRADES a host opts into per client, so most of this file is about what the seam
//! must NOT be able to do. OAuth 2.1 section 7.5.1 lets a CONFIDENTIAL client skip PKCE when it
//! has other protection against code injection; it never lets a public client skip it. RFC 9700
//! section 2.2.2 lets a refresh token skip rotation only when it is sender-constrained, which a
//! confidential client's authentication provides and a public client has nothing to provide. A
//! host's policy that asks for either downgrade on a public client is therefore ignored, and the
//! server behaves exactly as it does with no policy installed.

mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use oauth_as::server::UserApproval;
use oauth_as::{
    AuthorizationCodeRecord, AuthorizationError, AuthorizationRequest, AuthorizationServer, Client,
    ClientId, ClientPolicy, ErrorCode, MemoryStorage, PkcePolicy, RefreshRotation, ScopeSet,
    ServerConfig, TokenRequest, TokenResponse,
};
use support::{
    confidential_client, other_confidential_client, public_client, ManualClock,
    CONFIDENTIAL_REDIRECT, CONFIDENTIAL_SECRET, OTHER_CONFIDENTIAL_SECRET, OTHER_REDIRECT,
    PUBLIC_REDIRECT, RFC7636_VERIFIER,
};

/// A host policy whose answers the test can change between requests. `only` limits it to one
/// client id, so a test can show the policy is per client and not a server-wide switch.
#[derive(Clone, Default)]
struct Switches {
    only: Option<&'static str>,
    pkce_optional: Arc<AtomicBool>,
    rotation: Arc<Mutex<Option<RefreshRotation>>>,
}

impl Switches {
    fn applies_to(&self, client: &Client) -> bool {
        self.only.map_or(true, |id| client.client_id.as_str() == id)
    }
    fn set_pkce_optional(&self, optional: bool) {
        self.pkce_optional.store(optional, Ordering::SeqCst);
    }
    fn set_rotation(&self, rotation: Option<RefreshRotation>) {
        *self.rotation.lock().unwrap() = rotation;
    }
}

impl ClientPolicy for Switches {
    fn pkce(&self, client: &Client) -> PkcePolicy {
        if self.applies_to(client) && self.pkce_optional.load(Ordering::SeqCst) {
            PkcePolicy::Optional
        } else {
            PkcePolicy::Required
        }
    }
    fn refresh_rotation(&self, client: &Client) -> Option<RefreshRotation> {
        if self.applies_to(client) {
            *self.rotation.lock().unwrap()
        } else {
            None
        }
    }
}

async fn server(
    config: ServerConfig,
    policy: &Switches,
    clients: Vec<Client>,
) -> AuthorizationServer<MemoryStorage, ManualClock> {
    let srv =
        AuthorizationServer::with_clock(config, MemoryStorage::new(), ManualClock::at_epoch())
            .with_client_policy(Box::new(policy.clone()));
    for c in clients {
        srv.register_client(c).await.unwrap();
    }
    srv
}

fn config() -> ServerConfig {
    ServerConfig::new("https://as.example", "https://as.example/device")
}

/// An authorization request from `client_id` with the PKCE parameters given, and nothing else
/// that could be refused.
fn authorize(
    client_id: &str,
    redirect_uri: &str,
    pkce: &[(&'static str, &str)],
) -> AuthorizationRequest<'static> {
    let mut pairs = vec![
        ("response_type", "code".to_string()),
        ("client_id", client_id.to_string()),
        ("redirect_uri", redirect_uri.to_string()),
        ("scope", "read".to_string()),
        ("state", "s".to_string()),
    ];
    pairs.extend(pkce.iter().map(|(k, v)| (*k, v.to_string())));
    AuthorizationRequest::from_pairs(pairs)
}

fn s256() -> Vec<(&'static str, String)> {
    vec![
        (
            "code_challenge",
            oauth_as::pkce::code_challenge_s256(RFC7636_VERIFIER),
        ),
        ("code_challenge_method", "S256".to_string()),
    ]
}

fn redeem_confidential(code: String, verifier: Option<&str>) -> TokenRequest {
    TokenRequest::AuthorizationCode {
        client_id: ClientId::new("confidential-app"),
        client_secret: Some(CONFIDENTIAL_SECRET.to_string()),
        code,
        redirect_uri: Some(CONFIDENTIAL_REDIRECT.to_string()),
        code_verifier: verifier.map(str::to_string),
    }
}

async fn code_for(
    srv: &AuthorizationServer<MemoryStorage, ManualClock>,
    request: &AuthorizationRequest<'_>,
) -> String {
    let validated = srv
        .validate_authorization_request(request)
        .await
        .expect("the authorization request must validate");
    srv.issue_authorization_code(UserApproval::granted(&validated, "user-1"))
        .await
        .unwrap()
        .code
}

fn is_redirected_invalid_request(result: &Result<impl std::fmt::Debug, AuthorizationError>) {
    match result {
        Err(AuthorizationError::Redirect(r)) => {
            assert_eq!(r.error.error, ErrorCode::InvalidRequest, "{result:?}")
        }
        other => panic!("expected a redirected invalid_request, got {other:?}"),
    }
}

// ------------------------------------------------------------------------------------- PKCE

/// The `legacy` case the seam exists for: a confidential OAuth 2.0 client that never sends PKCE
/// completes the code flow when, and only when, the host's policy says it may.
#[tokio::test]
async fn optional_pkce_lets_a_confidential_client_redeem_without_a_challenge() {
    let policy = Switches::default();
    policy.set_pkce_optional(true);
    let srv = server(config(), &policy, vec![confidential_client()]).await;

    let request = authorize("confidential-app", CONFIDENTIAL_REDIRECT, &[]);
    let validated = srv.validate_authorization_request(&request).await.unwrap();
    assert!(
        validated.code_challenge.is_empty(),
        "no challenge was sent, so none is recorded"
    );
    let code = code_for(&srv, &request).await;
    let issued = srv
        .token(redeem_confidential(code, None))
        .await
        .expect("an optional-PKCE confidential client redeems without a verifier");
    assert!(!issued.access_token.is_empty());
}

/// Optional means the client may OMIT PKCE, not that a challenge it does send is decorative. A
/// code issued against a challenge is redeemable only with its verifier, exactly as with no
/// policy installed.
#[tokio::test]
async fn optional_pkce_still_verifies_a_challenge_that_was_sent() {
    let policy = Switches::default();
    policy.set_pkce_optional(true);
    let srv = server(config(), &policy, vec![confidential_client()]).await;
    let pkce = s256();
    let pkce: Vec<_> = pkce.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let request = authorize("confidential-app", CONFIDENTIAL_REDIRECT, &pkce);
    let code = code_for(&srv, &request).await;

    for verifier in [
        None,
        Some("a-different-verifier-that-is-long-enough-to-be-valid-0123"),
    ] {
        let refused = srv
            .token(redeem_confidential(code.clone(), verifier))
            .await
            .expect_err("a sent challenge must still be verified");
        assert_eq!(refused.error, ErrorCode::InvalidGrant, "{verifier:?}");
    }
    srv.token(redeem_confidential(code, Some(RFC7636_VERIFIER)))
        .await
        .expect("the right verifier still redeems");
}

/// `plain` is refused for every client under every policy: RFC 7636 section 4.2 makes it the
/// method a challenge observer can redeem, and OAuth 2.1 removes it. A challenge with no method
/// is `plain` by RFC 7636 section 4.3's default, so it is refused too rather than read as "no
/// PKCE".
#[tokio::test]
async fn optional_pkce_still_refuses_plain_and_a_methodless_challenge() {
    let policy = Switches::default();
    policy.set_pkce_optional(true);
    let srv = server(config(), &policy, vec![confidential_client()]).await;
    let challenge = oauth_as::pkce::code_challenge_s256(RFC7636_VERIFIER);
    for pkce in [
        vec![
            ("code_challenge", RFC7636_VERIFIER),
            ("code_challenge_method", "plain"),
        ],
        vec![("code_challenge", challenge.as_str())],
        vec![("code_challenge_method", "S256")],
    ] {
        let request = authorize("confidential-app", CONFIDENTIAL_REDIRECT, &pkce);
        is_redirected_invalid_request(&srv.validate_authorization_request(&request).await);
    }
}

/// THE CONFIDENTIAL-ONLY RULE, enforced here rather than left to the host. A policy that answers
/// `Optional` for EVERY client (the easy mistake) must not reach a public client: OAuth 2.1
/// section 7.5.1 gives a public client no other protection against code injection, so PKCE is the
/// only thing between an intercepted code and a token.
#[tokio::test]
async fn optional_pkce_on_a_public_client_is_ignored() {
    let policy = Switches::default();
    policy.set_pkce_optional(true);
    let srv = server(config(), &policy, vec![public_client()]).await;
    let request = authorize("public-app", PUBLIC_REDIRECT, &[]);
    is_redirected_invalid_request(&srv.validate_authorization_request(&request).await);
}

/// The default answer of the trait, and the absence of any policy, are both "required", for
/// confidential clients too: installing a policy changes nothing until it says otherwise.
#[tokio::test]
async fn required_is_the_default_for_a_confidential_client() {
    struct Silent;
    impl ClientPolicy for Silent {}
    let srv =
        AuthorizationServer::with_clock(config(), MemoryStorage::new(), ManualClock::at_epoch())
            .with_client_policy(Box::new(Silent));
    srv.register_client(confidential_client()).await.unwrap();
    let request = authorize("confidential-app", CONFIDENTIAL_REDIRECT, &[]);
    is_redirected_invalid_request(&srv.validate_authorization_request(&request).await);
}

/// RFC 9700 section 4.8.2, the PKCE downgrade attack: a code issued WITHOUT a challenge is
/// redeemed by a request that DOES carry a verifier. The verifier proves nothing (there is no
/// challenge to check it against), and a token endpoint that accepts it is one an attacker who
/// stripped the challenge from the front channel can satisfy with any string at all.
#[tokio::test]
async fn a_verifier_for_a_code_issued_without_a_challenge_is_refused() {
    let policy = Switches::default();
    policy.set_pkce_optional(true);
    let srv = server(config(), &policy, vec![confidential_client()]).await;
    let code = code_for(
        &srv,
        &authorize("confidential-app", CONFIDENTIAL_REDIRECT, &[]),
    )
    .await;
    let refused = srv
        .token(redeem_confidential(code, Some(RFC7636_VERIFIER)))
        .await
        .expect_err("a verifier with no recorded challenge is the downgrade signature");
    assert_eq!(refused.error, ErrorCode::InvalidGrant);
}

/// The token endpoint asks the policy again rather than trusting the code: a host that moves a
/// client back to `Required` between authorization and redemption has said that client must use
/// PKCE, and a code minted without it is not redeemed on the strength of the old answer. That is
/// also what keeps a hand-built record with an empty challenge from redeeming for a client the
/// policy never relaxed.
#[tokio::test]
async fn the_token_endpoint_rechecks_the_policy() {
    let policy = Switches::default();
    policy.set_pkce_optional(true);
    let srv = server(config(), &policy, vec![confidential_client()]).await;
    let code = code_for(
        &srv,
        &authorize("confidential-app", CONFIDENTIAL_REDIRECT, &[]),
    )
    .await;
    policy.set_pkce_optional(false);
    let refused = srv
        .token(redeem_confidential(code, None))
        .await
        .expect_err("the client is no longer allowed to skip PKCE");
    assert_eq!(refused.error, ErrorCode::InvalidGrant);
}

/// Storage: the policy adds no member to any record. A code issued without PKCE is an ordinary
/// [`AuthorizationCodeRecord`] whose challenge is empty, so it serializes to exactly the members
/// a PKCE code does, and a record written before this seam existed decodes unchanged. A node
/// without this change that is handed such a record compares the presented verifier against an
/// empty challenge, which never matches: the mixed-version failure is a refusal, never a pass.
#[test]
fn a_code_without_pkce_has_the_same_persisted_shape() {
    let at = std::time::UNIX_EPOCH;
    let scope = ScopeSet::parse("read").unwrap();
    let with = AuthorizationCodeRecord::new(
        "c1",
        ClientId::new("confidential-app"),
        CONFIDENTIAL_REDIRECT,
        scope.clone(),
        "user-1",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        at,
    );
    let without = AuthorizationCodeRecord::new(
        "c2",
        ClientId::new("confidential-app"),
        CONFIDENTIAL_REDIRECT,
        scope,
        "user-1",
        "",
        at,
    );
    let keys = |r: &AuthorizationCodeRecord| {
        let v = serde_json::to_value(r).unwrap();
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&with), keys(&without));
    let json = serde_json::to_string(&without).unwrap();
    let back: AuthorizationCodeRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back, without);
}

// --------------------------------------------------------------------------- refresh rotation

async fn mint(
    srv: &AuthorizationServer<MemoryStorage, ManualClock>,
    client_id: &str,
    secret: Option<&str>,
    redirect: &str,
) -> TokenResponse {
    support::mint_code_token(srv, client_id, secret, redirect, "read", "user-1").await
}

fn refresh(client_id: &str, secret: Option<&str>, token: &str) -> TokenRequest {
    TokenRequest::RefreshToken {
        client_id: ClientId::new(client_id),
        client_secret: secret.map(str::to_string),
        refresh_token: token.to_string(),
        scope: None,
    }
}

/// A per-client `Reuse` keeps THAT client's refresh token alive across redemptions, while a
/// second client on the same server still rotates and still detects reuse. The server-wide
/// default is untouched.
#[tokio::test]
async fn per_client_reuse_does_not_rotate_and_leaves_other_clients_rotating() {
    let policy = Switches {
        only: Some("confidential-app"),
        ..Switches::default()
    };
    policy.set_rotation(Some(RefreshRotation::Reuse));
    let srv = server(
        config(),
        &policy,
        vec![confidential_client(), other_confidential_client()],
    )
    .await;

    let rt = mint(
        &srv,
        "confidential-app",
        Some(CONFIDENTIAL_SECRET),
        CONFIDENTIAL_REDIRECT,
    )
    .await
    .refresh_token
    .unwrap();
    for _ in 0..2 {
        let again = srv
            .token(refresh("confidential-app", Some(CONFIDENTIAL_SECRET), &rt))
            .await
            .expect("Reuse redeems the same token again");
        assert_eq!(again.refresh_token.as_deref(), Some(rt.as_str()));
    }

    let other = mint(
        &srv,
        "other-app",
        Some(OTHER_CONFIDENTIAL_SECRET),
        OTHER_REDIRECT,
    )
    .await
    .refresh_token
    .unwrap();
    let rotated = srv
        .token(refresh(
            "other-app",
            Some(OTHER_CONFIDENTIAL_SECRET),
            &other,
        ))
        .await
        .unwrap();
    assert_ne!(rotated.refresh_token.as_deref(), Some(other.as_str()));
    let reuse = srv
        .token(refresh(
            "other-app",
            Some(OTHER_CONFIDENTIAL_SECRET),
            &other,
        ))
        .await
        .expect_err("the other client still rotates, so its old token is reuse");
    assert_eq!(reuse.error, ErrorCode::InvalidGrant);
}

/// The override goes both ways: a server run in FAPI 2.0's no-rotation posture can still rotate
/// one client's tokens.
#[tokio::test]
async fn per_client_rotate_overrides_a_server_wide_reuse() {
    let policy = Switches::default();
    policy.set_rotation(Some(RefreshRotation::Rotate));
    let srv = server(
        config().with_refresh_rotation(RefreshRotation::Reuse),
        &policy,
        vec![confidential_client()],
    )
    .await;
    let rt = mint(
        &srv,
        "confidential-app",
        Some(CONFIDENTIAL_SECRET),
        CONFIDENTIAL_REDIRECT,
    )
    .await
    .refresh_token
    .unwrap();
    let next = srv
        .token(refresh("confidential-app", Some(CONFIDENTIAL_SECRET), &rt))
        .await
        .unwrap();
    assert_ne!(next.refresh_token.as_deref(), Some(rt.as_str()));
    let reuse = srv
        .token(refresh("confidential-app", Some(CONFIDENTIAL_SECRET), &rt))
        .await
        .expect_err("rotated, so the old token is reuse");
    assert_eq!(reuse.error, ErrorCode::InvalidGrant);
}

/// THE CONFIDENTIAL-ONLY RULE for rotation. RFC 9700 section 2.2.2: a public client's refresh
/// token MUST be sender-constrained or rotated, and a bearer token held by a client with no
/// credential is neither unless it rotates. A per-client `Reuse` on a public client is ignored, so
/// the second presentation of a rotated-away token is still detected as reuse.
#[tokio::test]
async fn per_client_reuse_on_a_public_client_is_ignored() {
    let policy = Switches::default();
    policy.set_rotation(Some(RefreshRotation::Reuse));
    let srv = server(config(), &policy, vec![public_client()]).await;
    let rt = mint(&srv, "public-app", None, PUBLIC_REDIRECT)
        .await
        .refresh_token
        .unwrap();
    let next = srv.token(refresh("public-app", None, &rt)).await.unwrap();
    assert_ne!(
        next.refresh_token.as_deref(),
        Some(rt.as_str()),
        "a public client's token rotates whatever the policy says"
    );
    let reuse = srv
        .token(refresh("public-app", None, &rt))
        .await
        .expect_err("and the old one is reuse");
    assert_eq!(reuse.error, ErrorCode::InvalidGrant);
}

/// A policy can now CHANGE for one client while its tokens are live, which a server-wide setting
/// fixed at construction never did. A token that was rotated away while the client rotated is
/// evidence of theft, and moving the client to `Reuse` afterwards must not turn that evidence
/// back into a working credential. It is still detected as reuse and still revokes the family.
#[tokio::test]
async fn switching_a_client_to_reuse_does_not_revive_a_spent_token() {
    let policy = Switches::default();
    let srv = server(config(), &policy, vec![confidential_client()]).await;
    let rt = mint(
        &srv,
        "confidential-app",
        Some(CONFIDENTIAL_SECRET),
        CONFIDENTIAL_REDIRECT,
    )
    .await
    .refresh_token
    .unwrap();
    let successor = srv
        .token(refresh("confidential-app", Some(CONFIDENTIAL_SECRET), &rt))
        .await
        .unwrap()
        .refresh_token
        .unwrap();

    policy.set_rotation(Some(RefreshRotation::Reuse));
    let reuse = srv
        .token(refresh("confidential-app", Some(CONFIDENTIAL_SECRET), &rt))
        .await
        .expect_err("a spent token stays spent");
    assert_eq!(reuse.error, ErrorCode::InvalidGrant);
    let revoked = srv
        .token(refresh(
            "confidential-app",
            Some(CONFIDENTIAL_SECRET),
            &successor,
        ))
        .await
        .expect_err("and its family was revoked, as RFC 9700 section 4.14.2 requires");
    assert_eq!(revoked.error, ErrorCode::InvalidGrant);
}
