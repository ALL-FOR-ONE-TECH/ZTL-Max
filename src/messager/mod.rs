use actix_web::{get, web, HttpResponse, Responder};
use askama::Template;
use std::collections::HashMap;

pub mod chat_coder;

#[derive(Template)]
#[template(path = "chat.html")]
pub struct ChatTemplate {
    pub file_path: Option<String>,
}

#[get("/chat/viewer")]
pub async fn chat_viewer_page(
    query: web::Query<HashMap<String, String>>,
) -> impl Responder {
    let file_path = query.get("file").cloned();
    let template = ChatTemplate { file_path };
    
    match template.render() {
        Ok(html) => HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(html),
        Err(e) => HttpResponse::InternalServerError().body(format!("Failed to render chat template: {}", e)),
    }
}
