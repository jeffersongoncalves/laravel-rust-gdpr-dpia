use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel_rust_gdpr::{
    DataCategory, Field, GdprField, GdprServiceProvider, LegalBasis, ModelSpec,
};
use laravel_rust_gdpr_dpia::{
    Content, GdprDpiaServiceProvider, Risk, RiskLevel, Threat, approve, candidates, draft,
    due_for_review, export, revise,
};
use laravel_rust_gdpr_records::{Activity, GdprRecordsServiceProvider, register};

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("GDPR_DPIA_REVIEW_EVERY", "-1 day"),
        ]))
        .with_providers(|providers| {
            providers.add(
                GdprServiceProvider::new()
                    .model(
                        ModelSpec::new("Patient", "patients")
                            .field(Field::new("diagnosis").category(DataCategory::Special)),
                    )
                    .model(
                        ModelSpec::new("Applicant", "applicants")
                            .field(Field::new("record").category(DataCategory::Criminal)),
                    ),
            );
            providers.add(GdprRecordsServiceProvider);
            providers.add(GdprDpiaServiceProvider);
        })
        .refresh_database()
        .create()
}

#[test]
fn scores_risks() {
    assert_eq!(RiskLevel::score(1, 2).unwrap(), RiskLevel::Low);
    assert_eq!(RiskLevel::score(3, 1).unwrap(), RiskLevel::Medium);
    assert_eq!(RiskLevel::score(2, 3).unwrap(), RiskLevel::High);
    assert!(RiskLevel::score(4, 1).is_err());
}

#[tokio::test]
async fn assessment_lifecycle_and_candidates() {
    app()
        .scope(async || {
            let care = register(Activity {
                name: "Patient care".into(),
                purpose: "Treat patients".into(),
                models: vec!["Patient".into()],
                ..Activity::default()
            })
            .await?;
            register(Activity {
                name: "Background checks".into(),
                purpose: "Screen applicants".into(),
                legal_basis: Some(LegalBasis::LegalObligation),
                models: vec!["Applicant".into(), "Patient".into()],
                ..Activity::default()
            })
            .await?;
            register(Activity {
                name: "Billing".into(),
                purpose: "Invoices".into(),
                legal_basis: Some(LegalBasis::Contract),
                ..Activity::default()
            })
            .await?;

            let found = candidates().await?;
            let names: Vec<_> = found
                .iter()
                .map(|c| (c.activity.name.as_str(), c.reasons.clone()))
                .collect();
            assert_eq!(
                names,
                [
                    (
                        "Background checks",
                        vec!["special_categories", "criminal_data"]
                    ),
                    ("Patient care", vec!["special_categories"])
                ]
            );

            let content = Content {
                title: "Patient records".into(),
                processing_activity_id: Some(care.id),
                ..Content::default()
            };
            let mut dpia = draft(content.clone()).await?;
            assert!(approve(&mut dpia, "DPO").await.is_err(), "no risks yet");
            assert!(
                draft(Content {
                    risks: vec![Risk::new("x", 0, 1)],
                    ..content.clone()
                })
                .await
                .is_err()
            );

            let risks = vec![
                Risk::new("Leak of diagnoses", 2, 3)
                    .threat(Threat::DataDisclosure)
                    .mitigated("Encryption at rest", 1, 3),
            ];
            revise(
                &mut dpia,
                Content {
                    risks: risks.clone(),
                    ..content.clone()
                },
            )
            .await?;
            assert_eq!(dpia.highest_risk(false)?, Some(RiskLevel::High));
            assert_eq!(dpia.highest_risk(true)?, Some(RiskLevel::Medium));
            assert!(!dpia.requires_prior_consultation()?, "medium residual risk");

            approve(&mut dpia, "DPO").await?;
            assert!(dpia.is_approved());
            assert_eq!(
                due_for_review().await?.len(),
                1,
                "review interval of -1 day"
            );
            assert_eq!(candidates().await?.len(), 1, "patient care is assessed now");

            let json = export(&dpia).await?;
            assert_eq!(json["processing_activity"], "Patient care");
            assert_eq!(json["risks"][0]["threat"], "data_disclosure");
            assert_eq!(json["risks"][0]["level"], "high");
            assert_eq!(json["highest_residual_risk"], "medium");
            assert_eq!(json["requires_prior_consultation"], false);

            revise(
                &mut dpia,
                Content {
                    risks,
                    dpo_opinion: Some("Ok".into()),
                    ..content
                },
            )
            .await?;
            assert!(!dpia.is_approved(), "edits send it back to draft");
            assert!(dpia.approved_by.is_none());
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}
