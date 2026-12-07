//! GDPR data protection impact assessments (DPIA, Art. 35) for Laravel for Rust: describe a
//! processing activity's necessity, score its risks (likelihood x impact, 1 to 3, LINDDUN
//! threats) before and after the measures, record the DPO opinion, approve it and review it
//! periodically; a high residual risk calls for prior consultation of the supervisory authority
//! (Art. 36). [`candidates`] lists the activities that likely need one (Art. 35(3)(b)).

use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::Registrar;
use laravel::db::{Json, col};
use laravel::foundation::ServiceProvider;
use laravel::model::{create, model, update};
use laravel::time::{Span, Timestamp, tz::TimeZone};
use laravel_rust_gdpr::DataCategory;
use laravel_rust_gdpr_records::ProcessingActivity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DRAFT: &str = "draft";
pub const APPROVED: &str = "approved";

/// LINDDUN privacy threat categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Threat {
    Linking,
    Identifying,
    NonRepudiation,
    Detecting,
    DataDisclosure,
    Unawareness,
    NonCompliance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl RiskLevel {
    /// likelihood x impact: 6 or more is high, 3 or more medium, else low.
    ///
    /// # Errors
    ///
    /// When either is outside 1..=3.
    pub fn score(likelihood: u8, impact: u8) -> laravel::Result<Self> {
        if !(1..=3).contains(&likelihood) || !(1..=3).contains(&impact) {
            return Err(laravel::Error::msg(format!(
                "Likelihood and impact go from 1 to 3, got {likelihood} x {impact}."
            )));
        }
        Ok(match likelihood * impact {
            6.. => Self::High,
            3.. => Self::Medium,
            _ => Self::Low,
        })
    }
}

/// A risk as stored. The residual values (after the measures) default to the initial ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Risk {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat: Option<Threat>,
    pub likelihood: u8,
    pub impact: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measures: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_likelihood: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_impact: Option<u8>,
}

impl Risk {
    #[must_use]
    pub fn new(title: impl Into<String>, likelihood: u8, impact: u8) -> Self {
        Self {
            title: title.into(),
            threat: None,
            likelihood,
            impact,
            measures: None,
            residual_likelihood: None,
            residual_impact: None,
        }
    }

    #[must_use]
    pub fn threat(mut self, threat: Threat) -> Self {
        self.threat = Some(threat);
        self
    }

    /// The measures taken and the likelihood and impact left after them.
    #[must_use]
    pub fn mitigated(mut self, measures: impl Into<String>, likelihood: u8, impact: u8) -> Self {
        self.measures = Some(measures.into());
        self.residual_likelihood = Some(likelihood);
        self.residual_impact = Some(impact);
        self
    }

    /// # Errors
    ///
    /// When a likelihood or impact is outside 1..=3.
    pub fn level(&self) -> laravel::Result<RiskLevel> {
        RiskLevel::score(self.likelihood, self.impact)
    }

    /// # Errors
    ///
    /// When a likelihood or impact is outside 1..=3.
    pub fn residual_level(&self) -> laravel::Result<RiskLevel> {
        RiskLevel::score(
            self.residual_likelihood.unwrap_or(self.likelihood),
            self.residual_impact.unwrap_or(self.impact),
        )
    }
}

/// What an assessment says. Changing it after approval sends it back to draft.
#[derive(Debug, Clone, Default)]
pub struct Content {
    pub title: String,
    pub processing_activity_id: Option<i64>,
    pub description: Option<String>,
    pub necessity: Option<String>,
    pub risks: Vec<Risk>,
    pub dpo_opinion: Option<String>,
}

#[model(table = "gdpr_impact_assessments")]
pub struct ImpactAssessment {
    pub id: i64,
    pub title: String,
    pub processing_activity_id: Option<i64>,
    pub description: Option<String>,
    pub necessity: Option<String>,
    pub risks: Option<Json<Vec<Risk>>>,
    pub dpo_opinion: Option<String>,
    /// [`DRAFT`] or [`APPROVED`].
    pub status: String,
    pub approved_at: Option<Timestamp>,
    pub approved_by: Option<String>,
    pub next_review_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ImpactAssessment {
    #[must_use]
    pub fn risk_list(&self) -> &[Risk] {
        self.risks.as_ref().map_or(&[], |risks| risks.0.as_slice())
    }

    /// The highest risk level, after the measures (`residual`) or before. `None` without risks.
    ///
    /// # Errors
    ///
    /// When a stored likelihood or impact is outside 1..=3.
    pub fn highest_risk(&self, residual: bool) -> laravel::Result<Option<RiskLevel>> {
        let mut highest = None;
        for risk in self.risk_list() {
            let level = if residual {
                risk.residual_level()?
            } else {
                risk.level()?
            };
            highest = highest.max(Some(level));
        }
        Ok(highest)
    }

    /// High residual risk after the measures: consult the supervisory authority before
    /// processing (Art. 36(1)).
    ///
    /// # Errors
    ///
    /// When a stored likelihood or impact is outside 1..=3.
    pub fn requires_prior_consultation(&self) -> laravel::Result<bool> {
        Ok(self.highest_risk(true)? == Some(RiskLevel::High))
    }

    #[must_use]
    pub fn is_approved(&self) -> bool {
        self.status == APPROVED
    }

    #[must_use]
    pub fn is_review_due(&self) -> bool {
        self.is_approved() && self.next_review_at.is_some_and(|at| at < Timestamp::now())
    }
}

/// Package config.
#[derive(Debug, Clone)]
pub struct DpiaConfig {
    /// `GDPR_DPIA_REVIEW_EVERY`, default `1 year` (any span: `6 months`, `P1Y`).
    pub review_every: Span,
}

fn validate(risks: &[Risk]) -> laravel::Result<()> {
    for risk in risks {
        risk.level()?;
        risk.residual_level()?;
    }
    Ok(())
}

/// Start an assessment, as a draft.
///
/// # Errors
///
/// When a risk is scored outside 1..=3, or the insert fails.
pub async fn draft(content: Content) -> laravel::Result<ImpactAssessment> {
    validate(&content.risks)?;
    create!(ImpactAssessment {
        title: content.title,
        processing_activity_id: content.processing_activity_id,
        description: content.description,
        necessity: content.necessity,
        risks: Some(Json(content.risks)),
        dpo_opinion: content.dpo_opinion,
        status: DRAFT,
        approved_at: None::<Timestamp>,
        approved_by: None::<String>,
        next_review_at: None::<Timestamp>,
    })
    .await
}

/// Replace the content. An approved assessment goes back to draft: it must be approved again.
///
/// # Errors
///
/// When a risk is scored outside 1..=3, or the update fails.
pub async fn revise(assessment: &mut ImpactAssessment, content: Content) -> laravel::Result<()> {
    validate(&content.risks)?;
    update!(assessment {
        title: content.title,
        processing_activity_id: content.processing_activity_id,
        description: content.description,
        necessity: content.necessity,
        risks: Some(Json(content.risks)),
        dpo_opinion: content.dpo_opinion,
        status: DRAFT.to_owned(),
        approved_at: None,
        approved_by: None,
        next_review_at: None,
    })
    .await
}

/// Approve, with the next review after `review_every`.
///
/// # Errors
///
/// Without any assessed risk, or when the update fails.
pub async fn approve(assessment: &mut ImpactAssessment, by: &str) -> laravel::Result<()> {
    if assessment.risk_list().is_empty() {
        return Err(laravel::Error::msg(format!(
            "Assess at least one risk before approving [{}].",
            assessment.title
        )));
    }
    let every = laravel::config::config()
        .section::<DpiaConfig>()
        .review_every;
    let next = Timestamp::now()
        .to_zoned_datetime(TimeZone::UTC)
        .checked_add(every)?
        .timestamp();
    update!(assessment {
        status: APPROVED.to_owned(),
        approved_at: Some(Timestamp::now()),
        approved_by: Some(by.to_owned()),
        next_review_at: Some(next),
    })
    .await
}

/// Approved assessments past their review date.
///
/// # Errors
///
/// When the query fails.
pub async fn due_for_review() -> laravel::Result<Vec<ImpactAssessment>> {
    ImpactAssessment::query()
        .filter(col("status").eq(APPROVED) & col("next_review_at").lt(Timestamp::now()))
        .order_by(ImpactAssessment::next_review_at.asc())
        .get()
        .await
}

/// A processing activity without an assessment that likely needs one: special categories
/// (`special_categories`, Art. 9) and/or criminal data (`criminal_data`, Art. 10), a case of
/// Art. 35(3)(b) on a large scale. Profiling and systematic monitoring (Art. 35(3)(a) and (c))
/// still need your judgment.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub activity: ProcessingActivity,
    pub reasons: Vec<&'static str>,
}

/// # Errors
///
/// When a query fails.
pub async fn candidates() -> laravel::Result<Vec<Candidate>> {
    let inventory = laravel_rust_gdpr::privacy::inventory();
    let models_in = |category: DataCategory| -> Vec<String> {
        inventory
            .iter()
            .filter(|row| row.get("category").map(String::as_str) == Some(category.as_str()))
            .filter_map(|row| row.get("model").cloned())
            .collect()
    };
    let (special, criminal) = (
        models_in(DataCategory::Special),
        models_in(DataCategory::Criminal),
    );
    let assessed: Vec<i64> = ImpactAssessment::query()
        .get()
        .await?
        .into_iter()
        .filter_map(|assessment| assessment.processing_activity_id)
        .collect();
    let activities = ProcessingActivity::query()
        .order_by(ProcessingActivity::name.asc())
        .get()
        .await?;
    Ok(activities
        .into_iter()
        .filter(|activity| !assessed.contains(&activity.id))
        .filter_map(|activity| {
            let mut reasons = Vec::new();
            let models = activity
                .models
                .as_ref()
                .map(|m| m.0.clone())
                .unwrap_or_default();
            if models.iter().any(|model| special.contains(model)) {
                reasons.push("special_categories");
            }
            if models.iter().any(|model| criminal.contains(model)) {
                reasons.push("criminal_data");
            }
            (!reasons.is_empty()).then_some(Candidate { activity, reasons })
        })
        .collect())
}

/// The assessment as JSON, each risk with its `level` and `residual_level`.
///
/// # Errors
///
/// When the activity query fails or a risk is scored outside 1..=3.
pub async fn export(assessment: &ImpactAssessment) -> laravel::Result<Value> {
    let activity = match assessment.processing_activity_id {
        Some(id) => ProcessingActivity::find(id)
            .await?
            .map(|activity| activity.name),
        None => None,
    };
    let mut risks = Vec::new();
    for risk in assessment.risk_list() {
        let mut value =
            serde_json::to_value(risk).map_err(|e| laravel::Error::msg(e.to_string()))?;
        value["level"] = json!(risk.level()?);
        value["residual_level"] = json!(risk.residual_level()?);
        risks.push(value);
    }
    Ok(json!({
        "title": assessment.title,
        "processing_activity": activity,
        "description": assessment.description,
        "necessity": assessment.necessity,
        "risks": risks,
        "highest_residual_risk": assessment.highest_risk(true)?,
        "requires_prior_consultation": assessment.requires_prior_consultation()?,
        "dpo_opinion": assessment.dpo_opinion,
        "status": assessment.status,
        "approved_at": assessment.approved_at.map(|at| at.to_string()),
        "approved_by": assessment.approved_by,
        "next_review_at": assessment.next_review_at.map(|at| at.to_string()),
    }))
}

/// `gdpr:dpia [--json]`: the assessments, then the activities still missing one.
#[derive(clap::Parser)]
#[command(
    name = "gdpr:dpia",
    about = "List GDPR impact assessments (DPIA) and activities that need one"
)]
pub struct DpiaCommand {
    /// Print every assessment as JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl DpiaCommand {
    async fn handle(self) -> laravel::Result<()> {
        let assessments = ImpactAssessment::query()
            .order_by(ImpactAssessment::title.asc())
            .get()
            .await?;
        if self.json {
            let mut all = Vec::new();
            for assessment in &assessments {
                all.push(export(assessment).await?);
            }
            println!("{:#}", Value::Array(all));
            return Ok(());
        }
        for assessment in &assessments {
            let due = if assessment.is_review_due() {
                " (review due)"
            } else {
                ""
            };
            let highest = assessment.highest_risk(true)?.map_or_else(
                || "-".to_owned(),
                |level| format!("{level:?}").to_lowercase(),
            );
            let next = assessment
                .next_review_at
                .map(|at| at.to_string())
                .unwrap_or_else(|| "-".into());
            println!(
                "#{} {} | {}{due} | {} risk(s) | highest residual {highest} | next review {next}",
                assessment.id,
                assessment.title,
                assessment.status,
                assessment.risk_list().len(),
            );
        }
        for candidate in candidates().await? {
            println!(
                "Needs a DPIA: {} ({})",
                candidate.activity.name,
                candidate.reasons.join(", ")
            );
        }
        Ok(())
    }
}

/// Registers the `gdpr_impact_assessments` migration and `gdpr:dpia`.
pub struct GdprDpiaServiceProvider;

impl ServiceProvider for GdprDpiaServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let review_every = env
            .get::<String>("GDPR_DPIA_REVIEW_EVERY")
            .and_then(|text| text.parse::<Span>().ok())
            .unwrap_or_else(|| Span::new().years(1));
        config.set(DpiaConfig { review_every });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.commands().add::<DpiaCommand>();
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
