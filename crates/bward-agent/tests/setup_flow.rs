//! End-to-end test of the Plan B1 flow against MockBackend:
//! 1) NeedsSetup is true
//! 2) SetupConfig writes config
//! 3) Login with "correct" returns MfaRequired
//! 4) SubmitMfa with "000000" and trust_device=true unlocks
//! 5) ListItems returns 3 fixture items

use std::sync::Arc;

use bward_agent::session::{Activity, ConfigSource, Shared, SharedActivity, SharedBackend, serve};
use bward_core::{Backend, BackendState, MfaMethod, mock::MockBackend};
use bward_ipc::{Request, Response, read_message, write_message};
use tempfile::TempDir;
use tokio::io::duplex;

fn shared() -> SharedBackend {
    let boxed: Box<dyn Backend> = Box::new(MockBackend::new());
    Arc::new(Shared::new(boxed))
}

fn activity() -> SharedActivity {
    Arc::new(Activity::new())
}

#[tokio::test]
async fn full_setup_login_mfa_flow_against_mock() {
    let tmp = TempDir::new().unwrap();
    let backend = shared();
    let config = ConfigSource::new(tmp.path().join("config.toml"));
    let act = activity();

    let (mut client, mut server) = duplex(16 * 1024);
    let task = tokio::spawn({
        let backend = backend.clone();
        let config = config.clone();
        let act = act.clone();
        async move { serve(&mut server, backend, config, act).await.unwrap() }
    });

    // 1) NeedsSetup → true
    write_message(&mut client, &Request::NeedsSetup)
        .await
        .unwrap();
    let resp: Response = read_message(&mut client).await.unwrap();
    assert!(matches!(
        resp,
        Response::Setup {
            needs_setup: true,
            ..
        }
    ));

    // 2) SetupConfig
    write_message(
        &mut client,
        &Request::SetupConfig {
            server: "https://vault.bitwarden.com".into(),
            email: "me@example.com".into(),
        },
    )
    .await
    .unwrap();
    let resp: Response = read_message(&mut client).await.unwrap();
    assert_eq!(resp, Response::Ok);

    // 3) Login → MfaRequired
    write_message(
        &mut client,
        &Request::Login {
            email: "me@example.com".into(),
            server: "https://vault.bitwarden.com".into(),
            password: "correct".into(),
        },
    )
    .await
    .unwrap();
    let resp: Response = read_message(&mut client).await.unwrap();
    match resp {
        Response::MfaRequired(methods) => assert!(methods.contains(&MfaMethod::Totp)),
        other => panic!("expected MfaRequired, got {other:?}"),
    }

    // 4) SubmitMfa → Unlocked
    write_message(
        &mut client,
        &Request::SubmitMfa {
            code: "000000".into(),
            method: MfaMethod::Totp,
            trust_device: true,
        },
    )
    .await
    .unwrap();
    let resp: Response = read_message(&mut client).await.unwrap();
    assert_eq!(resp, Response::State(BackendState::Unlocked));

    // 5) ListItems → 3
    write_message(&mut client, &Request::ListItems)
        .await
        .unwrap();
    let resp: Response = read_message(&mut client).await.unwrap();
    match resp {
        Response::Items(v) => assert_eq!(v.len(), 3),
        other => panic!("expected Items, got {other:?}"),
    }

    // Cleanup
    drop(client);
    let _ = task.await.unwrap();

    // Verify config file exists with what we wrote.
    let written = bward_core::Config::load_from(&config.path)
        .unwrap()
        .unwrap();
    assert_eq!(written.email, "me@example.com");
}
