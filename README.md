![Laravel Rust GDPR DPIA](banners/laravel-rust-gdpr-dpia.png)

# Laravel Rust GDPR DPIA

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-gdpr-dpia?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-gdpr-dpia/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-gdpr-dpia/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-gdpr-dpia/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-gdpr-dpia?style=flat-square)](LICENSE.md)

GDPR data protection impact assessments (Art. 35) for [Laravel for Rust](https://laravel.com/rust): describe a processing activity's necessity and proportionality, score its risks (likelihood x impact, 1 to 3, with LINDDUN threats) before and after the measures, record the DPO's advice (Art. 35(2)), approve it and review it periodically. A high residual risk means consulting the supervisory authority before processing (Art. 36(1)). `candidates()` lists the processing activities of [laravel-rust-gdpr-records](https://github.com/jeffersongoncalves/laravel-rust-gdpr-records) that likely need one: special categories (Art. 9) or criminal data (Art. 10), a case of Art. 35(3)(b) on a large scale.

Rust port of [jeffersongoncalves/laravel-gdpr-dpia](https://github.com/jeffersongoncalves/laravel-gdpr-dpia).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.
>
> This crate gives you tooling. It does not make you compliant on its own. Profiling with significant effects and systematic monitoring of public areas (Art. 35(3)(a) and (c)) still need your judgment.

## Installation

```toml
[dependencies]
laravel-rust-gdpr = { git = "https://github.com/jeffersongoncalves/laravel-rust-gdpr" }
laravel-rust-gdpr-records = { git = "https://github.com/jeffersongoncalves/laravel-rust-gdpr-records" }
laravel-rust-gdpr-dpia = { git = "https://github.com/jeffersongoncalves/laravel-rust-gdpr-dpia" }
```

```rust
providers.add(GdprRecordsServiceProvider);
providers.add(laravel_rust_gdpr_dpia::GdprDpiaServiceProvider); // migration + gdpr:dpia
```

| Env | Default | |
|---|---|---|
| `GDPR_DPIA_REVIEW_EVERY` | `1 year` | Next review after approval (any span: `6 months`, `P1Y`) |

## Usage

```rust
use laravel_rust_gdpr_dpia::{self as dpia, Content, Risk, Threat};

let content = Content {
    title: "Patient records".into(),
    processing_activity_id: Some(care.id),
    necessity: Some("Required to treat patients".into()),
    risks: vec![
        Risk::new("Leak of diagnoses", 2, 3)                 // high
            .threat(Threat::DataDisclosure)
            .mitigated("Encryption at rest", 1, 3),          // residual: medium
    ],
    dpo_opinion: Some("Proceed".into()),
    ..Content::default()
};
let mut assessment = dpia::draft(content.clone()).await?;
dpia::approve(&mut assessment, "DPO").await?;              // next_review_at = now + review_every

assessment.highest_risk(true)?;                            // Some(RiskLevel::Medium)
assessment.requires_prior_consultation()?;                 // residual high → Art. 36
dpia::revise(&mut assessment, content).await?;             // any change sends it back to draft
dpia::due_for_review().await?;
dpia::candidates().await?;                                 // activities that need one, with the reasons
dpia::export(&assessment).await?;                          // JSON, each risk with level and residual_level
```

Levels: likelihood x impact of 6 or more is high, 3 or more medium, else low. Candidate reasons: `special_categories`, `criminal_data`.

```bash
your-app gdpr:dpia          # assessments, then the activities still missing one
your-app gdpr:dpia --json
```

## Errors

Every function returns `laravel::Result`: a likelihood or impact outside 1..=3 and approving without any risk are errors. Differences from the PHP package: content changes go through `revise` (no model `updating` hook); it always resets the approval.

## Testing

```bash
cargo test
```

On Windows, run the database tests in Docker (`rust:1`); SQLite paths on `D:\` trip the test database.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
