//! Discovery and authorization callbacks for native clients. No browser UI.
use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};

use crate::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/public/identity", get(identity))
        .route("/auth/callback", get(callback))
}

async fn identity(State(state): State<AppState>) -> impl IntoResponse {
    // Do not publish the user's private agent name during device discovery.
    Json(serde_json::json!({
        "identity": { "name": "Nexa" },
        "graphql_enabled": state.gateway.is_graphql_enabled()
    }))
}

fn outcome(headers: &HeaderMap, ok: bool) -> Response {
    let language = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(['-', ',', ';']).next())
        .map(str::to_ascii_lowercase);
    let (success, failure) = match language.as_deref() {
        Some("de") => (
            "Fertig. Du kannst diesen Tab schließen und zu Nexa zurückkehren.",
            "Die Anmeldung hat nicht geklappt. Schließe diesen Tab und versuch es in Nexa noch einmal.",
        ),
        Some("es") => (
            "Listo. Puedes cerrar esta pestaña y volver a Nexa.",
            "El inicio de sesión no funcionó. Cierra esta pestaña e inténtalo de nuevo en Nexa.",
        ),
        Some("fr") => (
            "C'est bon. Tu peux fermer cet onglet et revenir dans Nexa.",
            "La connexion n'a pas marché. Ferme cet onglet et réessaie dans Nexa.",
        ),
        Some("it") => (
            "Fatto. Puoi chiudere questa scheda e tornare su Nexa.",
            "L'accesso non è riuscito. Chiudi questa scheda e riprova in Nexa.",
        ),
        Some("ja") => (
            "完了しました。このタブを閉じて Nexa に戻ってください。",
            "ログインできませんでした。このタブを閉じて、Nexa でもう一度お試しください。",
        ),
        Some("ko") => (
            "완료되었습니다. 이 탭을 닫고 Nexa로 돌아가세요.",
            "로그인하지 못했습니다. 이 탭을 닫고 Nexa에서 다시 시도하세요.",
        ),
        Some("nl") => (
            "Klaar. Je kunt dit tabblad sluiten en teruggaan naar Nexa.",
            "Het inloggen is niet gelukt. Sluit dit tabblad en probeer het opnieuw in Nexa.",
        ),
        Some("pt") => (
            "Tudo certo. Você pode fechar esta aba e voltar para a Nexa.",
            "O login não funcionou. Feche esta aba e tente de novo na Nexa.",
        ),
        Some("zh") => (
            "完成。你可以关闭此标签页并回到 Nexa。",
            "登录未成功。请关闭此标签页并在 Nexa 中重试。",
        ),
        _ => (
            "All set. You can close this tab and go back to Nexa.",
            "The sign-in did not work. Close this tab and try again in Nexa.",
        ),
    };
    let (status, text) = if ok {
        (StatusCode::OK, success)
    } else {
        (StatusCode::BAD_REQUEST, failure)
    };
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        text,
    )
        .into_response()
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (Some(code), Some(csrf)) = (query.get("code"), query.get("state")) else {
        return outcome(&headers, false);
    };
    if code.is_empty() || csrf.is_empty() || query.contains_key("error") {
        return outcome(&headers, false);
    }
    // Each service verifies its own pending state and exchanges the code.
    let params = serde_json::json!({"code": code, "state": csrf});
    let services = &state.gateway.services;
    let ok = services
        .provider_setup
        .oauth_complete(params.clone())
        .await
        .is_ok()
        || services.mcp.oauth_complete(params.clone()).await.is_ok()
        || services.channel.oauth_complete(params).await.is_ok();
    outcome(&headers, ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn native_callbacks_are_plain_text_and_never_cached_in_french() -> anyhow::Result<()> {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_LANGUAGE, "fr-FR,fr;q=0.9".parse()?);
        let response = outcome(&headers, true);
        let text = axum::body::to_bytes(response.into_body(), 1024).await?;
        assert!(std::str::from_utf8(&text)?.contains("fermer cet onglet"));
        Ok(())
    }

    #[test]
    fn native_callbacks_are_plain_text_and_never_cached() {
        for ok in [true, false] {
            let response = outcome(&HeaderMap::new(), ok);
            assert_eq!(response.status().is_success(), ok);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
        }
    }
}
